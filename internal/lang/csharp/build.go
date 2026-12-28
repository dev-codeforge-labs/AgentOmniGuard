package csharp

import (
	"bufio"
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
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

// BuildRunner implements lang.BuildRunner for C#/.NET using `dotnet build` and `dotnet test --logger trx`.
type BuildRunner struct {
	runner    proc.Runner
	env       map[string]string
	extraArgs []string
}

// WithConfig returns a copy that adds build.dotnet.extraArgs to its commands.
func (b *BuildRunner) WithConfig(cfg config.BuildConfig) lang.BuildRunner {
	c := *b
	c.extraArgs = cfg.Dotnet.ExtraArgs
	return &c
}

// NewBuildRunner constructs a .NET BuildRunner backed by r.
func NewBuildRunner(r proc.Runner) *BuildRunner {
	if r == nil {
		r = proc.NewRunner()
	}
	return &BuildRunner{runner: r}
}

func (*BuildRunner) ID() project.StackKind { return project.StackCSharp }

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

// Compile runs `dotnet build --no-restore --nologo -v q` with automatic restore retry when needed.
func (b *BuildRunner) Compile(ctx context.Context, stack project.Stack, _ []string) (lang.BuildOutcome, error) {
	tool, ok := project.LocateTool("dotnet", b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"dotnet CLI not found on PATH; C# build skipped."},
		}, nil
	}

	runBuild := func(noRestore bool) (proc.Result, error) {
		args := append([]string{}, tool.Command...)
		args = append(args, "build", "--nologo", "-v", "q")
		if noRestore {
			args = append(args, "--no-restore")
		}
		args = append(args, b.extraArgs...)
		return b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	}

	res, err := runBuild(true)
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Notes: []string{fmt.Sprintf("dotnet build failed to start: %v", err)}}, nil
	}
	if res.ExitCode != 0 && needsDotnetRestore(res.Output) {
		res, err = runBuild(false)
		if err != nil {
			return lang.BuildOutcome{CompileOK: true, Notes: []string{fmt.Sprintf("dotnet build restore retry failed: %v", err)}}, nil
		}
	}
	if res.TimedOut {
		return lang.BuildOutcome{CompileOK: false, Notes: []string{"dotnet build timed out."}}, nil
	}
	if res.ExitCode == 0 {
		return lang.BuildOutcome{CompileOK: true}, nil
	}

	findings := ParseMSBuildOutput(res.Output, stack.AbsRoot, stack.RelRoot)
	if len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "project.csproj")
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "dotnet build failed",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "dotnet",
			Language:    "csharp",
			File:        file,
			Message:     summarizeDotnetFailure(res.Output),
			Remediation: "Fix the C# compiler or MSBuild error.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, "dotnet-build-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: findings}, nil
}

// RunAffectedTests executes `dotnet test --no-build --logger trx` filtered to affected test classes.
func (b *BuildRunner) RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts lang.TestOptions) (lang.TestOutcome, error) {
	if strings.EqualFold(opts.Scope, "none") {
		return lang.TestOutcome{}, nil
	}
	tool, ok := project.LocateTool("dotnet", b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.TestOutcome{Notes: []string{"dotnet CLI not found; C# tests skipped."}}, nil
	}

	maxClasses := opts.MaxClasses
	if maxClasses <= 0 {
		maxClasses = 20
	}
	var filter string
	if strings.EqualFold(opts.Scope, "affected") || opts.Scope == "" {
		names := selectAffectedCSharpTests(changedFiles, maxClasses)
		if len(names) == 0 {
			return lang.TestOutcome{Notes: []string{"No affected C# test classes matched the edited files."}}, nil
		}
		var parts []string
		for _, n := range names {
			parts = append(parts, "FullyQualifiedName~"+n)
		}
		filter = strings.Join(parts, "|")
	}

	tmpDir, err := os.MkdirTemp("", "aog-trx-*")
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("could not create TRX temp dir: %v", err)}}, nil
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	args := append([]string{}, tool.Command...)
	args = append(args, "test", "--no-build", "--nologo", "--results-directory", tmpDir, "--logger", "trx;LogFileName=results.trx")
	if filter != "" {
		args = append(args, "--filter", filter)
	}
	args = append(args, b.extraArgs...)

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("dotnet test failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Notes: []string{"dotnet test timed out."}}, nil
	}

	var findings []model.Finding
	entries, _ := os.ReadDir(tmpDir)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".trx") {
			if data, err := os.ReadFile(filepath.Join(tmpDir, e.Name())); err == nil {
				findings = append(findings, ParseTRX(data, stack.AbsRoot, stack.RelRoot)...)
			}
		}
	}
	if res.ExitCode != 0 && len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "tests.csproj")
		findings = append(findings, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "dotnet test failed",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "dotnet-test",
			Language:    "csharp",
			File:        file,
			Message:     summarizeDotnetFailure(res.Output),
			Remediation: "Fix the failing .NET test or production regression.",
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, "dotnet-test-failed"),
		})
	}
	return lang.TestOutcome{Findings: findings}, nil
}

func selectAffectedCSharpTests(changedFiles []string, maxClasses int) []string {
	seen := make(map[string]bool)
	for _, f := range changedFiles {
		if !strings.EqualFold(filepath.Ext(f), ".cs") {
			continue
		}
		base := strings.TrimSuffix(filepath.Base(f), ".cs")
		if base == "" {
			continue
		}
		if (Analyzer{}).IsTestFile(f, nil) {
			seen[base] = true
		} else {
			seen[base+"Test"] = true
			seen[base+"Tests"] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > maxClasses {
		out = out[:maxClasses]
	}
	return out
}

func needsDotnetRestore(out string) bool {
	return strings.Contains(out, "NETSDK1004") || strings.Contains(out, "project.assets.json") || strings.Contains(out, "NU1100")
}

// --- MSBuild / Roslyn error parser ---

var (
	// C:\repo\Foo.cs(12,34): error CS1002: ; expected [C:\repo\App.csproj]
	reMSBuildErr = regexp.MustCompile(`^(.+?)\((\d+),(\d+)\):\s*error\s+([A-Z]+\d+):\s*(.+?)(?:\s+\[[^\]]+\])?$`)
	// error NU1101: Unable to find package Fake.Lib. No packages exist with this id
	reNuGetUnresolved = regexp.MustCompile(`error\s+NU110[12]:\s*Unable to find package\s+([A-Za-z0-9_.-]+)`)
)

// ParseMSBuildOutput parses Roslyn compiler errors (CS*) and unresolved NuGet packages (NU1101/NU1102).
func ParseMSBuildOutput(output, stackAbsRoot, stackRelRoot string) []model.Finding {
	scanner := bufio.NewScanner(strings.NewReader(output))
	var out []model.Finding
	seenNuGet := make(map[string]bool)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := reNuGetUnresolved.FindStringSubmatch(line); m != nil {
			pkg := strings.TrimRight(m[1], ".,;")
			if !seenNuGet[pkg] {
				seenNuGet[pkg] = true
				file := relOrDefault(stackRelRoot, "project.csproj")
				out = append(out, model.Finding{
					RuleID:      deps.RuleDepUnresolved,
					Title:       "Dependency artifact does not exist",
					Category:    model.CategoryDependency,
					Severity:    model.SeverityBlocker,
					Engine:      "dotnet",
					Language:    "csharp",
					File:        file,
					Message:     fmt.Sprintf("Unresolved NuGet package %s (NU1101/NU1102).", pkg),
					Remediation: "Verify the NuGet package ID and version exist in your configured NuGet feeds.",
					Fingerprint: change.ComputeFingerprint(deps.RuleDepUnresolved, file, pkg),
				})
			}
			continue
		}
		if m := reMSBuildErr.FindStringSubmatch(line); m != nil {
			ln, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			code := m[4]
			msg := fmt.Sprintf("%s: %s", code, strings.TrimSpace(m[5]))
			rel := normalizeCSPath(m[1], stackAbsRoot, stackRelRoot)
			out = append(out, model.Finding{
				RuleID:      "AOG-COMP-001",
				Title:       "C# compilation error",
				Category:    model.CategoryCompilation,
				Severity:    model.SeverityBlocker,
				Engine:      "dotnet",
				Language:    "csharp",
				File:        rel,
				Line:        ln,
				Column:      col,
				Message:     msg,
				Remediation: "Fix the C# compiler error reported by Roslyn/MSBuild.",
				Fingerprint: change.ComputeFingerprint("AOG-COMP-001", rel, msg),
			})
		}
	}
	return out
}

// --- TRX XML parser ---

type trxTestRun struct {
	Results []trxUnitTestResult `xml:"Results>UnitTestResult"`
}

type trxUnitTestResult struct {
	TestName string        `xml:"testName,attr"`
	Outcome  string        `xml:"outcome,attr"`
	Output   trxTestOutput `xml:"Output"`
}

type trxTestOutput struct {
	ErrorInfo struct {
		Message    string `xml:"Message"`
		StackTrace string `xml:"StackTrace"`
	} `xml:"ErrorInfo"`
}

var reCSStackFileLine = regexp.MustCompile(`in\s+((?:[A-Za-z]:)?[^\r\n:]+\.cs):line\s+(\d+)`)

// ParseTRX parses a .NET TRX XML test results file into BLOCKER AOG-TEST-001 findings.
func ParseTRX(data []byte, stackAbsRoot, stackRelRoot string) []model.Finding {
	var run trxTestRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil
	}
	var out []model.Finding
	for _, r := range run.Results {
		if !strings.EqualFold(r.Outcome, "Failed") {
			continue
		}
		msg := strings.TrimSpace(r.Output.ErrorInfo.Message)
		stack := strings.TrimSpace(r.Output.ErrorInfo.StackTrace)
		file := relOrDefault(stackRelRoot, r.TestName)
		lineNo := 0
		inProject := project.Stack{RelRoot: stackRelRoot}
		for i, m := range reCSStackFileLine.FindAllStringSubmatch(stack, -1) {
			frame := normalizeCSPath(m[1], stackAbsRoot, stackRelRoot)
			own := !filepath.IsAbs(frame) && inProject.ContainsFile(frame)
			if i == 0 || own {
				file = frame
				lineNo, _ = strconv.Atoi(m[2])
			}
			if own { // the test itself says more than the code or the library where it failed
				break
			}
		}
		fullMsg := fmt.Sprintf("Test %s failed: %s", r.TestName, msg)
		out = append(out, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Failing .NET test",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "trx",
			Language:    "csharp",
			File:        file,
			Line:        lineNo,
			Message:     fullMsg,
			Remediation: "Fix the failing .NET unit test or production regression.",
			Detail:      map[string]string{"test": r.TestName, "stack": trimLines(stack, 15)},
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, r.TestName),
		})
	}
	return out
}

func trimLines(s string, max int) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(lines) > max {
		lines = lines[:max]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func summarizeDotnetFailure(out string) string {
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if strings.Contains(l, ": error ") {
			return strings.TrimSpace(l)
		}
	}
	return "dotnet command failed."
}

// normalizeCSPath returns the path of a tool from the root of the repository, or as it is when the
// file is somewhere else.
func normalizeCSPath(raw, stackAbsRoot, stackRelRoot string) string {
	p := strings.TrimSpace(raw)
	if stackAbsRoot != "" {
		if rel, err := filepath.Rel(stackAbsRoot, p); err == nil {
			if rel = filepath.Join(filepath.FromSlash(stackRelRoot), rel); !strings.HasPrefix(rel, "..") {
				return filepath.ToSlash(rel)
			}
		}
	}
	return filepath.ToSlash(p)
}

func relOrDefault(relRoot, file string) string {
	if relRoot == "" || relRoot == "." {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(filepath.Join(relRoot, file))
}
