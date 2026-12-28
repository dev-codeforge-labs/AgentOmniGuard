package typescript

import (
	"bufio"
	"context"
	"encoding/json"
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
)

// BuildRunner implements lang.BuildRunner for TypeScript / JavaScript using `tsc --noEmit`
// and Vitest / Jest JSON reporting.
type BuildRunner struct {
	runner    proc.Runner
	env       map[string]string
	extraArgs []string
}

// WithConfig returns a copy that adds build.node.extraArgs to its commands.
func (b *BuildRunner) WithConfig(cfg config.BuildConfig) lang.BuildRunner {
	c := *b
	c.extraArgs = cfg.Node.ExtraArgs
	return &c
}

// NewBuildRunner constructs a TypeScript/JS BuildRunner backed by r.
func NewBuildRunner(r proc.Runner) *BuildRunner {
	if r == nil {
		r = proc.NewRunner()
	}
	return &BuildRunner{runner: r}
}

func (*BuildRunner) ID() project.StackKind { return project.StackTypeScript }

func (b *BuildRunner) effectiveEnv() map[string]string {
	if b.env != nil {
		return b.env
	}
	env := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			env[k] = v
		}
	}
	return env
}

// locateNodeBin checks node_modules/.bin/<name> first (with .cmd on Windows), then falls back to PATH.
func locateNodeBin(stackAbsRoot, name string, env map[string]string, isWindows bool) ([]string, bool) {
	binDir := filepath.Join(stackAbsRoot, "node_modules", ".bin")
	if isWindows {
		for _, ext := range []string{".cmd", ".exe", ".bat"} {
			p := filepath.Join(binDir, name+ext)
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return []string{p}, true
			}
		}
	} else {
		p := filepath.Join(binDir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return []string{p}, true
		}
	}
	if tool, ok := project.LocateTool(name, env, isWindows); ok {
		return tool.Command, true
	}
	return nil, false
}

// Compile runs `tsc --noEmit --pretty false` when tsconfig.json is present, and again for each
// project it references: plain tsc ignores "references", so a Vite-style root checks nothing.
func (b *BuildRunner) Compile(ctx context.Context, stack project.Stack, _ []string) (lang.BuildOutcome, error) {
	// Skip when an Angular workspace uses `ng build` via the Angular runner.
	if stack.HasFramework("angular") {
		return lang.BuildOutcome{CompileOK: true}, nil
	}
	tsconfig := filepath.Join(stack.AbsRoot, "tsconfig.json")
	if _, err := os.Stat(tsconfig); err != nil {
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"No tsconfig.json found; TypeScript type-check skipped."},
		}, nil
	}

	tscCmd, ok := locateNodeBin(stack.AbsRoot, "tsc", b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"tsc not found in node_modules/.bin or PATH; TypeScript type-check skipped."},
		}, nil
	}

	args := append([]string{}, tscCmd...)
	args = append(args, "--noEmit", "--pretty", "false")
	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Notes: []string{fmt.Sprintf("tsc failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.BuildOutcome{CompileOK: false, Notes: []string{"tsc --noEmit timed out."}}, nil
	}
	output, failed := res.Output, res.ExitCode != 0
	configs, notes := referencedProjects(stack.AbsRoot)
	for _, cfg := range configs {
		args := append([]string{}, tscCmd...)
		args = append(args, "-p", cfg, "--noEmit", "--pretty", "false")
		if info, err := os.Stat(filepath.Join(stack.AbsRoot, "node_modules")); err == nil && info.IsDir() {
			// Referenced projects are incremental: keep our build info apart from the project's own.
			args = append(args, "--incremental", "--tsBuildInfoFile", buildInfoFile(cfg))
		}
		res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
		if err != nil {
			notes = append(notes, fmt.Sprintf("tsc -p %s failed to start: %v", cfg, err))
			continue
		}
		if res.TimedOut {
			return lang.BuildOutcome{CompileOK: false, Notes: append(notes, "tsc -p "+cfg+" timed out.")}, nil
		}
		if res.ExitCode != 0 {
			failed = true
			output += "\n" + res.Output
		}
	}
	if !failed {
		return lang.BuildOutcome{CompileOK: true, Notes: notes}, nil
	}

	findings := ParseTscOutput(output, stack.AbsRoot, stack.RelRoot)
	if len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "tsconfig.json")
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "TypeScript compilation error",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "tsc",
			Language:    "typescript",
			File:        file,
			Message:     summarizeTSFailure(output),
			Remediation: "Fix the TypeScript compiler error reported by tsc.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, "tsc-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: findings, Notes: notes}, nil
}

// RunAffectedTests executes Vitest or Jest in JSON mode on affected test files.
func (b *BuildRunner) RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts lang.TestOptions) (lang.TestOutcome, error) {
	if strings.EqualFold(opts.Scope, "none") || stack.HasFramework("angular") {
		return lang.TestOutcome{}, nil
	}

	env := b.effectiveEnv()
	isWin := runtime.GOOS == "windows"
	runnerKind := ""
	var cmd []string
	if stack.HasFramework("vitest") {
		if c, ok := locateNodeBin(stack.AbsRoot, "vitest", env, isWin); ok {
			runnerKind = "vitest"
			cmd = c
		}
	}
	if runnerKind == "" && stack.HasFramework("jest") {
		if c, ok := locateNodeBin(stack.AbsRoot, "jest", env, isWin); ok {
			runnerKind = "jest"
			cmd = c
		}
	}
	if runnerKind == "" {
		if c, ok := locateNodeBin(stack.AbsRoot, "vitest", env, isWin); ok {
			runnerKind = "vitest"
			cmd = c
		} else if c, ok := locateNodeBin(stack.AbsRoot, "jest", env, isWin); ok {
			runnerKind = "jest"
			cmd = c
		}
	}
	if runnerKind == "" {
		return lang.TestOutcome{Notes: []string{"No vitest/jest runner found in node_modules/.bin or PATH; JS/TS tests skipped."}}, nil
	}

	maxFiles := opts.MaxClasses
	if maxFiles <= 0 {
		maxFiles = 20
	}
	var selected []string
	if strings.EqualFold(opts.Scope, "affected") || opts.Scope == "" {
		selected = SelectAffectedTSTests(stack, changedFiles, maxFiles)
		if len(selected) == 0 {
			return lang.TestOutcome{Notes: []string{"No affected JS/TS test files matched the edited files."}}, nil
		}
	}

	tmpDir, err := os.MkdirTemp("", "aog-jstest-*")
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("could not create test output temp dir: %v", err)}}, nil
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	jsonOut := filepath.Join(tmpDir, "results.json")

	args := append([]string{}, cmd...)
	if runnerKind == "vitest" {
		args = append(append(args, "run", "--reporter=json", "--outputFile="+jsonOut), b.extraArgs...)
		args = append(args, selected...)
	} else {
		args = append(append(args, "--json", "--outputFile="+jsonOut, "--ci"), b.extraArgs...)
		args = append(args, selected...)
	}

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("%s failed to start: %v", runnerKind, err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Notes: []string{runnerKind + " timed out."}}, nil
	}

	var findings []model.Finding
	if data, err := os.ReadFile(jsonOut); err == nil {
		findings = append(findings, ParseVitestJestJSON(data, stack.AbsRoot, stack.RelRoot, runnerKind)...)
	}
	if res.ExitCode != 0 && len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "package.json")
		if len(selected) > 0 {
			file = relOrDefault(stack.RelRoot, selected[0])
		}
		findings = append(findings, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       runnerKind + " test failure",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      runnerKind,
			Language:    "typescript",
			File:        file,
			Message:     summarizeTSFailure(res.Output),
			Remediation: fmt.Sprintf("Fix the failing %s test or production regression.", runnerKind),
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, runnerKind+"-failed"),
		})
	}
	return lang.TestOutcome{Findings: findings}, nil
}

// SelectAffectedTSTests maps edited JS/TS files to affected *.test.* / *.spec.* files.
func SelectAffectedTSTests(stack project.Stack, changedFiles []string, maxFiles int) []string {
	if maxFiles <= 0 {
		maxFiles = 20
	}
	an := Analyzer{}
	selected := make(map[string]bool)
	var changedStems []string

	for _, f := range changedFiles {
		if !isTSJSCodeFile(f) {
			continue
		}
		rel := stripStackRelPrefix(f, stack.RelRoot)
		if an.IsTestFile(rel, &stack) {
			abs := filepath.Join(stack.AbsRoot, filepath.FromSlash(rel))
			if info, err := os.Stat(abs); err == nil && !info.IsDir() {
				selected[rel] = true
			}
		} else {
			stem := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
			if stem != "" && stem != "index" {
				changedStems = append(changedStems, stem)
			}
		}
	}

	if len(changedStems) > 0 && stack.AbsRoot != "" {
		testFiles := collectTSTestFiles(stack.AbsRoot)
		for _, tf := range testFiles {
			lowBase := strings.ToLower(filepath.Base(tf))
			for _, stem := range changedStems {
				ls := strings.ToLower(stem)
				if strings.HasPrefix(lowBase, ls+".test.") || strings.HasPrefix(lowBase, ls+".spec.") {
					selected[tf] = true
				}
			}
		}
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

func collectTSTestFiles(absRoot string) []string {
	var out []string
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "dist": true, "build": true,
		".next": true, ".angular": true, "coverage": true, ".agentomniguard": true,
	}
	an := Analyzer{}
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
		if rel, err := filepath.Rel(absRoot, path); err == nil {
			sl := filepath.ToSlash(rel)
			if an.IsTestFile(sl, nil) {
				out = append(out, sl)
			}
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// --- tsc output parser ---

// src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.
var reTscErr = regexp.MustCompile(`^(.+?)\((\d+),(\d+)\):\s*error\s+(TS\d+):\s*(.+)$`)

// ParseTscOutput extracts TypeScript compiler errors from `tsc --noEmit --pretty false`.
func ParseTscOutput(output, stackAbsRoot, stackRelRoot string) []model.Finding {
	scanner := bufio.NewScanner(strings.NewReader(output))
	var out []model.Finding
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := reTscErr.FindStringSubmatch(line); m != nil {
			ln, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			msg := fmt.Sprintf("%s: %s", m[4], strings.TrimSpace(m[5]))
			file := normalizeTSPath(m[1], stackAbsRoot, stackRelRoot)
			out = append(out, model.Finding{
				RuleID:      "AOG-COMP-001",
				Title:       "TypeScript compilation error",
				Category:    model.CategoryCompilation,
				Severity:    model.SeverityBlocker,
				Engine:      "tsc",
				Language:    "typescript",
				File:        file,
				Line:        ln,
				Column:      col,
				Message:     msg,
				Remediation: "Fix the TypeScript type or syntax error reported by tsc.",
				Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, msg),
			})
		}
	}
	return out
}

// --- Vitest / Jest JSON report parser (both share the same JSON schema!) ---

type jsTestReport struct {
	TestResults []struct {
		Name             string `json:"name"`
		Status           string `json:"status"`
		Message          string `json:"message"`
		AssertionResults []struct {
			FullName        string   `json:"fullName"`
			Title           string   `json:"title"`
			Status          string   `json:"status"`
			FailureMessages []string `json:"failureMessages"`
			Location        *struct {
				Line   int `json:"line"`
				Column int `json:"column"`
			} `json:"location"`
		} `json:"assertionResults"`
	} `json:"testResults"`
}

// ParseVitestJestJSON parses Vitest (`--reporter=json`) and Jest (`--json`) reports into AOG-TEST-001 findings.
func ParseVitestJestJSON(data []byte, stackAbsRoot, stackRelRoot, engine string) []model.Finding {
	var rep jsTestReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil
	}
	var out []model.Finding
	for _, suite := range rep.TestResults {
		file := normalizeTSPath(suite.Name, stackAbsRoot, stackRelRoot)
		suiteHadFailedAssertion := false
		for _, ar := range suite.AssertionResults {
			if !strings.EqualFold(ar.Status, "failed") {
				continue
			}
			suiteHadFailedAssertion = true
			testName := ar.FullName
			if testName == "" {
				testName = ar.Title
			}
			lineNo, col := 0, 0
			if ar.Location != nil {
				lineNo = ar.Location.Line
				col = ar.Location.Column
			}
			rawMsg := strings.Join(ar.FailureMessages, "\n")
			summary := firstNonEmptyLine(rawMsg)
			out = append(out, model.Finding{
				RuleID:      "AOG-TEST-001",
				Title:       "Failing JS/TS test",
				Category:    model.CategoryTestFailure,
				Severity:    model.SeverityBlocker,
				Engine:      engine,
				Language:    "typescript",
				File:        file,
				Line:        lineNo,
				Column:      col,
				Message:     fmt.Sprintf("Test %q failed: %s", testName, summary),
				Remediation: fmt.Sprintf("Fix the failing %s test or production regression.", engine),
				Detail:      map[string]string{"test": testName, "stack": trimLines(rawMsg, 15)},
				Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, testName),
			})
		}
		// Suite failed at import/syntax time with no individual assertionResults
		if strings.EqualFold(suite.Status, "failed") && !suiteHadFailedAssertion && strings.TrimSpace(suite.Message) != "" {
			out = append(out, model.Finding{
				RuleID:      "AOG-TEST-001",
				Title:       "Failing JS/TS test suite",
				Category:    model.CategoryTestFailure,
				Severity:    model.SeverityBlocker,
				Engine:      engine,
				Language:    "typescript",
				File:        file,
				Message:     firstNonEmptyLine(suite.Message),
				Remediation: fmt.Sprintf("Fix the test suite error reported by %s.", engine),
				Detail:      map[string]string{"stack": trimLines(suite.Message, 15)},
				Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, "suite-error"),
			})
		}
	}
	return out
}

func firstNonEmptyLine(s string) string {
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(l); t != "" {
			return t
		}
	}
	return "assertion failed"
}

func trimLines(s string, max int) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(lines) > max {
		lines = lines[:max]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func summarizeTSFailure(out string) string {
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if strings.Contains(t, "error TS") || strings.HasPrefix(t, "FAIL ") || strings.HasPrefix(t, "Error:") {
			return t
		}
	}
	return "TypeScript/JS build or test command failed."
}

func normalizeTSPath(raw, stackAbsRoot, stackRelRoot string) string {
	p := strings.TrimSpace(raw)
	if stackAbsRoot != "" {
		if rel, err := filepath.Rel(stackAbsRoot, p); err == nil && !strings.HasPrefix(rel, "..") {
			return relOrDefault(stackRelRoot, filepath.ToSlash(rel))
		}
	}
	return relOrDefault(stackRelRoot, filepath.ToSlash(p))
}

func stripStackRelPrefix(relPath, stackRelRoot string) string {
	p := filepath.ToSlash(filepath.Clean(relPath))
	if stackRelRoot == "" || stackRelRoot == "." {
		return p
	}
	prefix := filepath.ToSlash(filepath.Clean(stackRelRoot)) + "/"
	return strings.TrimPrefix(p, prefix)
}

func relOrDefault(relRoot, file string) string {
	f := filepath.ToSlash(file)
	if relRoot == "" || relRoot == "." {
		return f
	}
	prefix := filepath.ToSlash(relRoot) + "/"
	if strings.HasPrefix(f, prefix) {
		return f
	}
	return filepath.ToSlash(filepath.Join(relRoot, f))
}
