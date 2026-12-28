package python

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

// BuildRunner implements lang.BuildRunner for Python using `python -m py_compile` and `pytest --junitxml`.
type BuildRunner struct {
	runner    proc.Runner
	env       map[string]string
	extraArgs []string
}

// WithConfig returns a copy that adds build.python.extraArgs to its commands.
func (b *BuildRunner) WithConfig(cfg config.BuildConfig) lang.BuildRunner {
	c := *b
	c.extraArgs = cfg.Python.ExtraArgs
	return &c
}

// NewBuildRunner constructs a Python BuildRunner backed by r.
func NewBuildRunner(r proc.Runner) *BuildRunner {
	if r == nil {
		r = proc.NewRunner()
	}
	return &BuildRunner{runner: r}
}

func (*BuildRunner) ID() project.StackKind { return project.StackPython }

// locatePython prefers a project-local virtualenv (.venv / venv) and falls back to python3 / python on PATH.
func locatePython(stackAbsRoot string, env map[string]string, isWindows bool) ([]string, bool) {
	candidates := []string{
		filepath.Join(stackAbsRoot, ".venv", "bin", "python"),
		filepath.Join(stackAbsRoot, "venv", "bin", "python"),
	}
	if isWindows {
		candidates = []string{
			filepath.Join(stackAbsRoot, ".venv", "Scripts", "python.exe"),
			filepath.Join(stackAbsRoot, "venv", "Scripts", "python.exe"),
		}
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return []string{c}, true
		}
	}
	for _, name := range []string{"python3", "python"} {
		if tool, ok := project.LocateTool(name, env, isWindows); ok {
			return tool.Command, true
		}
	}
	return nil, false
}

// Compile runs `python -m py_compile` on changed Python files to catch syntax/indentation errors.
func (b *BuildRunner) Compile(ctx context.Context, stack project.Stack, changedFiles []string) (lang.BuildOutcome, error) {
	pyCmd, ok := locatePython(stack.AbsRoot, lang.EnvOr(b.env), runtime.GOOS == "windows")
	if !ok {
		return lang.BuildOutcome{
			CompileOK:  true,
			Unverified: []string{"python interpreter not found on PATH; py_compile skipped."},
		}, nil
	}

	var targets []string
	for _, f := range changedFiles {
		if !strings.EqualFold(filepath.Ext(f), ".py") {
			continue
		}
		rel := relpath.InStack(stack.RelRoot, f)
		abs := filepath.Join(stack.AbsRoot, filepath.FromSlash(rel))
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			targets = append(targets, rel)
		}
	}
	if len(targets) == 0 {
		return lang.BuildOutcome{CompileOK: true}, nil
	}
	sort.Strings(targets)

	args := append([]string{}, pyCmd...)
	args = append(args, "-m", "py_compile")
	args = append(args, targets...)

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Unverified: []string{fmt.Sprintf("py_compile failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.BuildOutcome{CompileOK: false, Unverified: []string{"py_compile timed out."}}, nil
	}
	if res.ExitCode == 0 {
		return lang.BuildOutcome{CompileOK: true}, nil
	}

	findings := ParsePyCompileOutput(res.Output, stack.AbsRoot, stack.RelRoot)
	if len(findings) == 0 {
		file := relpath.Join(stack.RelRoot, targets[0])
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "Python syntax or compilation error",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "py_compile",
			Language:    "python",
			File:        file,
			Message:     summarizePyFailure(res.Output),
			Remediation: "Fix the Python syntax error reported by py_compile.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, "py-compile-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: findings}, nil
}

// RunAffectedTests executes `pytest --junitxml=...` on affected Python test files.
func (b *BuildRunner) RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts lang.TestOptions) (lang.TestOutcome, error) {
	if strings.EqualFold(opts.Scope, "none") {
		return lang.TestOutcome{}, nil
	}
	env := lang.EnvOr(b.env)
	isWin := runtime.GOOS == "windows"
	var baseCmd []string
	if pyCmd, ok := locatePython(stack.AbsRoot, env, isWin); ok {
		baseCmd = append(append([]string{}, pyCmd...), "-m", "pytest")
	} else if tool, ok := project.LocateTool("pytest", env, isWin); ok {
		baseCmd = append([]string{}, tool.Command...)
	} else {
		return lang.TestOutcome{Unverified: []string{"python/pytest not found; Python tests skipped."}}, nil
	}

	maxFiles := opts.MaxClasses
	if maxFiles <= 0 {
		maxFiles = 20
	}
	var selected []string
	if strings.EqualFold(opts.Scope, "affected") || opts.Scope == "" {
		selected = SelectAffectedPythonTests(stack, changedFiles, maxFiles)
		if len(selected) == 0 {
			return lang.TestOutcome{Unverified: []string{"No affected Python test files matched the edited files."}}, nil
		}
	}

	tmpDir, err := os.MkdirTemp("", "aog-pytest-*")
	if err != nil {
		return lang.TestOutcome{Unverified: []string{fmt.Sprintf("could not create pytest temp dir: %v", err)}}, nil
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	xmlPath := filepath.Join(tmpDir, "results.xml")

	args := append([]string{}, baseCmd...)
	args = append(append(args, "-q", "--tb=short", "--junitxml="+xmlPath), b.extraArgs...)
	args = append(args, selected...)

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.TestOutcome{Unverified: []string{fmt.Sprintf("pytest failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Unverified: []string{"pytest timed out."}}, nil
	}
	// Exit code 5 in pytest means "No tests were collected" (not a failure).
	if res.ExitCode == 5 {
		return lang.TestOutcome{Unverified: []string{"pytest collected no tests for the affected files."}}, nil
	}
	// Missing pytest module in python -m pytest
	if res.ExitCode != 0 && strings.Contains(res.Output, "No module named pytest") {
		return lang.TestOutcome{Unverified: []string{"pytest is not installed in the active Python environment; Python tests skipped."}}, nil
	}

	var findings []model.Finding
	if data, err := os.ReadFile(xmlPath); err == nil {
		findings = append(findings, ParsePytestJUnitXML(data, stack.RelRoot)...)
	}
	if res.ExitCode != 0 && len(findings) == 0 {
		file := relpath.Join(stack.RelRoot, "pytest")
		if len(selected) > 0 {
			file = relpath.Join(stack.RelRoot, selected[0])
		}
		findings = append(findings, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "pytest execution failed",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "pytest",
			Language:    "python",
			File:        file,
			Message:     summarizePyFailure(res.Output),
			Remediation: "Fix the failing pytest test or collection error.",
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, "pytest-failed"),
		})
	}
	return lang.TestOutcome{Findings: lang.RelocateToWorkspace(findings, stack)}, nil
}

// SelectAffectedPythonTests finds affected pytest files (relative to stack.AbsRoot)
// by direct edits, naming conventions (test_<mod>.py / <mod>_test.py), and import references.
func SelectAffectedPythonTests(stack project.Stack, changedFiles []string, maxFiles int) []string {
	if maxFiles <= 0 {
		maxFiles = 20
	}
	selected := make(map[string]bool)
	var changedStems []string
	an := Analyzer{}

	for _, f := range changedFiles {
		if !strings.EqualFold(filepath.Ext(f), ".py") {
			continue
		}
		rel := relpath.InStack(stack.RelRoot, f)
		if an.IsTestFile(rel, &stack) && strings.ToLower(filepath.Base(rel)) != "conftest.py" {
			abs := filepath.Join(stack.AbsRoot, filepath.FromSlash(rel))
			if info, err := os.Stat(abs); err == nil && !info.IsDir() {
				selected[rel] = true
			}
		} else {
			stem := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
			if stem != "" && stem != "__init__" {
				changedStems = append(changedStems, stem)
			}
		}
	}

	if len(changedStems) > 0 && stack.AbsRoot != "" {
		testFiles := collectPythonTestFiles(stack.AbsRoot)
		// 1. Naming convention: test_<stem>.py or <stem>_test.py
		for _, tf := range testFiles {
			lowBase := strings.ToLower(filepath.Base(tf))
			for _, stem := range changedStems {
				ls := strings.ToLower(stem)
				if lowBase == "test_"+ls+".py" || lowBase == ls+"_test.py" {
					selected[tf] = true
				}
			}
		}
		// 2. Import / identifier reference scan
		if len(selected) < maxFiles {
			res := make([]*regexp.Regexp, 0, len(changedStems))
			for _, stem := range changedStems {
				res = append(res, regexp.MustCompile(`\b`+regexp.QuoteMeta(stem)+`\b`))
			}
			for _, tf := range testFiles {
				if len(selected) >= maxFiles {
					break
				}
				if selected[tf] {
					continue
				}
				data, err := os.ReadFile(filepath.Join(stack.AbsRoot, filepath.FromSlash(tf)))
				if err != nil {
					continue
				}
				for _, re := range res {
					if re.Match(data) {
						selected[tf] = true
						break
					}
				}
			}
		}
	}

	out := make([]string, 0, len(selected))
	for k := range selected {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > maxFiles {
		out = out[:maxFiles]
	}
	return out
}

func collectPythonTestFiles(absRoot string) []string {
	var out []string
	skipDirs := map[string]bool{
		".git": true, ".venv": true, "venv": true, "__pycache__": true,
		"node_modules": true, ".pytest_cache": true, ".agentomniguard": true, "dist": true, "build": true,
	}
	_ = filepath.WalkDir(absRoot, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			if path != absRoot && skipDirs[de.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		low := strings.ToLower(de.Name())
		if strings.HasSuffix(low, ".py") && (strings.HasPrefix(low, "test_") || strings.HasSuffix(low, "_test.py")) {
			if rel, err := filepath.Rel(absRoot, path); err == nil {
				out = append(out, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// --- py_compile output parser ---

var (
	rePyFileLine = regexp.MustCompile(`File "([^"]+)", line (\d+)`)
	rePyErrLine  = regexp.MustCompile(`^((?:Syntax|Indentation|Tab)Error:.*)$`)
)

// ParsePyCompileOutput extracts Python syntax/indentation errors from `python -m py_compile` stderr.
func ParsePyCompileOutput(output, stackAbsRoot, stackRelRoot string) []model.Finding {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	var out []model.Finding
	lastFile := ""
	lastLine := 0

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if m := rePyFileLine.FindStringSubmatch(line); m != nil {
			lastFile = relpath.FromTool(m[1], stackAbsRoot, stackRelRoot)
			lastLine, _ = strconv.Atoi(m[2])
			continue
		}
		if m := rePyErrLine.FindStringSubmatch(line); m != nil && lastFile != "" {
			msg := strings.TrimSpace(m[1])
			out = append(out, model.Finding{
				RuleID:      "AOG-COMP-001",
				Title:       "Python syntax error",
				Category:    model.CategoryCompilation,
				Severity:    model.SeverityBlocker,
				Engine:      "py_compile",
				Language:    "python",
				File:        lastFile,
				Line:        lastLine,
				Message:     msg,
				Remediation: "Fix the Python syntax or indentation error at the reported line.",
				Fingerprint: change.ComputeFingerprint("AOG-COMP-001", lastFile, msg),
			})
			lastFile = ""
			lastLine = 0
		}
	}
	return out
}

// --- Pytest JUnit XML parser ---

type pytestSuites struct {
	Suites []pytestSuite `xml:"testsuite"`
}

type pytestSuite struct {
	Name      string           `xml:"name,attr"`
	TestCases []pytestTestCase `xml:"testcase"`
}

type pytestTestCase struct {
	ClassName string         `xml:"classname,attr"`
	Name      string         `xml:"name,attr"`
	File      string         `xml:"file,attr"`
	Line      int            `xml:"line,attr"`
	Failure   *pytestProblem `xml:"failure"`
	Error     *pytestProblem `xml:"error"`
}

type pytestProblem struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

var rePyTraceFileLine = regexp.MustCompile(`(?m)^([^\s:]+\.py):(\d+):`)

// ParsePytestJUnitXML parses pytest's `--junitxml` output (both `<testsuites>` and `<testsuite>` roots).
func ParsePytestJUnitXML(data []byte, stackRelRoot string) []model.Finding {
	var suites []pytestSuite
	var wrapper pytestSuites
	if err := xml.Unmarshal(data, &wrapper); err == nil && len(wrapper.Suites) > 0 {
		suites = wrapper.Suites
	} else {
		var single pytestSuite
		if err := xml.Unmarshal(data, &single); err == nil && len(single.TestCases) > 0 {
			suites = []pytestSuite{single}
		}
	}

	var out []model.Finding
	for _, s := range suites {
		for _, tc := range s.TestCases {
			prob := tc.Failure
			if prob == nil {
				prob = tc.Error
			}
			if prob == nil {
				continue
			}
			file := tc.File
			lineNo := tc.Line
			if file == "" {
				if m := rePyTraceFileLine.FindStringSubmatch(prob.Body); m != nil {
					file = filepath.ToSlash(m[1])
					lineNo, _ = strconv.Atoi(m[2])
				} else if tc.ClassName != "" {
					file = strings.ReplaceAll(tc.ClassName, ".", "/") + ".py"
				} else {
					file = tc.Name
				}
			}
			file = relpath.Join(stackRelRoot, file)
			msg := strings.TrimSpace(prob.Message)
			if msg == "" {
				msg = lang.FailureMessage(prob.Body)
			}
			testID := tc.Name
			if tc.ClassName != "" {
				testID = tc.ClassName + "::" + tc.Name
			}
			out = append(out, model.Finding{
				RuleID:      "AOG-TEST-001",
				Title:       "Failing Python test",
				Category:    model.CategoryTestFailure,
				Severity:    model.SeverityBlocker,
				Engine:      "pytest",
				Language:    "python",
				File:        file,
				Line:        lineNo,
				Message:     fmt.Sprintf("Test %s failed: %s", testID, msg),
				Remediation: "Fix the failing pytest test or production regression.",
				Detail:      map[string]string{"test": testID, "stack": lang.TrimLines(prob.Body, 15)},
				Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, testID),
			})
		}
	}
	return out
}

func summarizePyFailure(out string) string {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "FAILED ") || strings.HasPrefix(t, "ERROR ") || strings.Contains(t, "Error:") {
			return t
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return "Python command failed."
}
