package golang

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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

// BuildRunner implements lang.BuildRunner for Go stacks using `go vet` and `go test -json`.
type BuildRunner struct {
	runner    proc.Runner
	env       map[string]string
	extraArgs []string
}

// WithConfig returns a copy that adds build.go.extraArgs to its commands.
func (b *BuildRunner) WithConfig(cfg config.BuildConfig) lang.BuildRunner {
	c := *b
	c.extraArgs = cfg.Go.ExtraArgs
	return &c
}

// NewBuildRunner constructs a Go BuildRunner backed by r.
func NewBuildRunner(r proc.Runner) *BuildRunner {
	if r == nil {
		r = proc.NewRunner()
	}
	return &BuildRunner{runner: r}
}

func (*BuildRunner) ID() project.StackKind { return project.StackGo }

// maxDependentPatterns bounds the command line; Windows rejects one longer than 32k characters.
const maxDependentPatterns = 300

// packageFlags are the build flags that decide which files are compiled, and whether they take a value.
var packageFlags = map[string]bool{
	"tags": true, "mod": true, "modfile": true, "overlay": true,
	"race": false, "msan": false, "asan": false, "buildvcs": false,
}

// buildFlags picks the options that go vet and go list understand, leaving out those of go test.
func buildFlags(extra []string) []string {
	var out []string
	for i := 0; i < len(extra); i++ {
		name, _, inline := strings.Cut(strings.TrimLeft(extra[i], "-"), "=")
		takesValue, known := packageFlags[name]
		if !known || !strings.HasPrefix(extra[i], "-") {
			continue
		}
		out = append(out, extra[i])
		if takesValue && !inline && i+1 < len(extra) {
			i++
			out = append(out, extra[i])
		}
	}
	return out
}

// Compile runs `go vet` on the edited Go packages (which compiles AND checks vet diagnostics) and
// type-checks the packages that depend on them, where a changed signature shows up.
func (b *BuildRunner) Compile(ctx context.Context, stack project.Stack, changedFiles []string) (lang.BuildOutcome, error) {
	tool, ok := project.LocateTool("go", lang.EnvOr(b.env), runtime.GOOS == "windows")
	if !ok {
		return lang.BuildOutcome{
			CompileOK:  true,
			Unverified: []string{"Go executable not found on PATH; Go vet/compile skipped."},
		}, nil
	}

	pkgs := affectedGoPackages(stack, changedFiles, 20)
	if len(pkgs) == 0 {
		pkgs = []string{"./..."}
	}
	var res proc.Result
	var err error
	if present := presentPackages(stack, pkgs); len(present) > 0 {
		args := append([]string{}, tool.Command...)
		args = append(append(args, "vet"), buildFlags(b.extraArgs)...)
		args = append(args, present...)
		res, err = b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	}
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Unverified: []string{fmt.Sprintf("go vet invocation failed: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.BuildOutcome{CompileOK: false, Unverified: []string{"go vet timed out."}}, nil
	}
	var notes []string
	if res.ExitCode == 0 && pkgs[0] != "./..." {
		deps, err := b.findDependents(ctx, tool.Command, stack, pkgs)
		if err != nil {
			notes = append(notes, fmt.Sprintf("Packages that depend on the edited ones were not checked: %v", err))
		}
		if len(deps.all) > maxDependentPatterns {
			notes = append(notes, fmt.Sprintf("Only %d of the %d packages that depend on the edited ones were checked.", maxDependentPatterns, len(deps.all)))
			deps.all = deps.all[:maxDependentPatterns]
		}
		if len(deps.all) > 0 {
			// Selecting one analyzer keeps the type check but leaves out old vet warnings in
			// packages this session did not edit.
			args := append([]string{}, tool.Command...)
			args = append(append(args, "vet", "-buildtag"), buildFlags(b.extraArgs)...)
			args = append(args, deps.all...)
			res, err = b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
			if err != nil {
				return lang.BuildOutcome{CompileOK: true, Unverified: append(notes, fmt.Sprintf("go vet invocation failed: %v", err))}, nil
			}
			if res.TimedOut {
				return lang.BuildOutcome{CompileOK: false, Unverified: append(notes, "go vet timed out.")}, nil
			}
		}
	}
	if res.ExitCode == 0 {
		return lang.BuildOutcome{CompileOK: true, Unverified: notes}, nil
	}

	findings := ParseGoCompilerOutput(res.Output, stack.RelRoot)
	if len(findings) == 0 {
		file := relpath.Join(stack.RelRoot, "go.mod")
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "Go build/vet failed",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "go-vet",
			Language:    "go",
			File:        file,
			Message:     strings.TrimSpace(res.Output),
			Remediation: "Fix the Go compiler or go vet error reported above.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, "go-vet-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: findings, Unverified: notes}, nil
}

// RunAffectedTests runs `go test -json -count=1` on the edited Go packages and their direct importers.
func (b *BuildRunner) RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts lang.TestOptions) (lang.TestOutcome, error) {
	if strings.EqualFold(opts.Scope, "none") {
		return lang.TestOutcome{}, nil
	}
	tool, ok := project.LocateTool("go", lang.EnvOr(b.env), runtime.GOOS == "windows")
	if !ok {
		return lang.TestOutcome{Unverified: []string{"Go executable not found on PATH; Go tests skipped."}}, nil
	}

	maxPkgs := opts.MaxClasses
	if maxPkgs <= 0 {
		maxPkgs = 20
	}
	var pkgs, notes []string
	if strings.EqualFold(opts.Scope, "all") {
		pkgs = []string{"./..."}
	} else {
		pkgs = affectedGoPackages(stack, changedFiles, maxPkgs)
		if len(pkgs) == 0 {
			return lang.TestOutcome{Unverified: []string{"No affected Go packages matched the edited files."}}, nil
		}
		if pkgs[0] != "./..." {
			deps, err := b.findDependents(ctx, tool.Command, stack, pkgs)
			if err != nil {
				notes = append(notes, fmt.Sprintf("Tests of packages that import the edited ones were not run: %v", err))
			}
			pkgs = append(presentPackages(stack, pkgs), deps.direct...) // edited packages first, so the cap drops importers
			if len(pkgs) == 0 {
				return lang.TestOutcome{Unverified: notes}, nil
			}
			if len(pkgs) > maxPkgs {
				notes = append(notes, fmt.Sprintf("Only %d of the %d affected Go packages were tested (tests.maxClasses).", maxPkgs, len(pkgs)))
				pkgs = pkgs[:maxPkgs]
			}
		}
	}

	args := append([]string{}, tool.Command...)
	// Compile has already vetted the edited packages; old warnings in their importers are not news.
	args = append(append(args, "test", "-json", "-count=1", "-vet=off"), b.extraArgs...)
	args = append(args, pkgs...)

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.TestOutcome{Unverified: []string{fmt.Sprintf("go test failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Unverified: []string{"go test timed out."}}, nil
	}

	findings := ParseGoTestJSON(res.Output, modulePath(stack.AbsRoot), stack.RelRoot)
	if res.ExitCode != 0 && len(findings) == 0 {
		// Fallback: maybe test compilation failed inside go test
		findings = ParseGoCompilerOutput(res.Output, stack.RelRoot)
		if len(findings) == 0 {
			file := relpath.Join(stack.RelRoot, "go.mod")
			findings = append(findings, model.Finding{
				RuleID:      "AOG-TEST-001",
				Title:       "Go test execution failed",
				Category:    model.CategoryTestFailure,
				Severity:    model.SeverityBlocker,
				Engine:      "go-test",
				Language:    "go",
				File:        file,
				Message:     "go test exited with non-zero status.",
				Remediation: "Run 'go test' on the failing package and fix the test or code error.",
				Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, "go-test-failed"),
			})
		}
	}
	return lang.TestOutcome{Findings: findings, Unverified: notes}, nil
}

func affectedGoPackages(stack project.Stack, changedFiles []string, maxPkgs int) []string {
	seen := make(map[string]bool)
	for _, f := range changedFiles {
		nf := filepath.ToSlash(filepath.Clean(f))
		if !strings.EqualFold(filepath.Ext(nf), ".go") {
			if strings.EqualFold(filepath.Base(nf), "go.mod") {
				return []string{"./..."}
			}
			continue
		}
		relToStack := nf
		if stack.RelRoot != "" {
			if !strings.HasPrefix(nf, stack.RelRoot+"/") {
				continue
			}
			relToStack = strings.TrimPrefix(nf, stack.RelRoot+"/")
		}
		dir := filepath.ToSlash(filepath.Dir(relToStack))
		if dir == "." || dir == "" {
			seen["."] = true
		} else {
			seen["./"+dir] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	if len(out) > maxPkgs {
		out = out[:maxPkgs]
	}
	return out
}

// presentPackages leaves out the packages that were deleted or moved away: naming one is an error for
// the go command. Whoever still imports them is found by findDependents.
func presentPackages(stack project.Stack, pkgs []string) []string {
	var out []string
	for _, p := range pkgs {
		if p == "./..." {
			out = append(out, p)
			continue
		}
		entries, _ := os.ReadDir(filepath.Join(stack.AbsRoot, filepath.FromSlash(p)))
		if slices.ContainsFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() && filepath.Ext(e.Name()) == ".go" }) {
			out = append(out, p)
		}
	}
	return out
}

// --- Go compiler / go vet output parser ---

// Matches `path/to/file.go:12:5: undefined: foo` or `path\to\file.go:12: message`; go vet puts
// `vet: ` (`vet.exe: ` on Windows) before type errors.
var reGoDiag = regexp.MustCompile(`^(?:vet(?:\.exe)?:\s+)?([^\s:]+\.go):(\d+):(?:(\d+):)?\s*(.+)$`)

// ParseGoCompilerOutput parses `go build` / `go vet` error diagnostics into BLOCKER findings.
func ParseGoCompilerOutput(output, stackRelRoot string) []model.Finding {
	scanner := bufio.NewScanner(strings.NewReader(output))
	var out []model.Finding
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := reGoDiag.FindStringSubmatch(line); m != nil {
			ln, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			rel := relpath.Join(stackRelRoot, strings.TrimPrefix(filepath.ToSlash(m[1]), "./"))
			msg := strings.TrimSpace(m[4])
			out = append(out, model.Finding{
				RuleID:      "AOG-COMP-001",
				Title:       "Go compilation or vet error",
				Category:    model.CategoryCompilation,
				Severity:    model.SeverityBlocker,
				Engine:      "go-vet",
				Language:    "go",
				File:        rel,
				Line:        ln,
				Column:      col,
				Message:     msg,
				Remediation: "Fix the Go compiler or go vet error at the reported line.",
				Fingerprint: change.ComputeFingerprint("AOG-COMP-001", rel, msg),
			})
		}
	}
	return out
}

// --- `go test -json` NDJSON parser ---

type goTestEvent struct {
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Output  string  `json:"Output"`
	Elapsed float64 `json:"Elapsed"`
}

var reGoTestFileLine = regexp.MustCompile(`([A-Za-z0-9_.-]+_test\.go):(\d+):`)

var reGoModule = regexp.MustCompile(`(?m)^\s*module\s+"?([^\s"]+)`)

func modulePath(moduleDir string) string {
	data, err := os.ReadFile(filepath.Join(moduleDir, "go.mod"))
	if err != nil {
		return ""
	}
	if m := reGoModule.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// ParseGoTestJSON parses `go test -json` output into BLOCKER AOG-TEST-001 findings. Tests name their
// files relative to the folder of their package, which module (the path in go.mod) helps to find.
func ParseGoTestJSON(output, module, stackRelRoot string) []model.Finding {
	packageDir := func(pkg string) string {
		pkg = strings.TrimSuffix(pkg, "_test")
		if dir, ok := strings.CutPrefix(pkg+"/", module+"/"); ok {
			return relpath.Join(stackRelRoot, dir)
		}
		return relpath.Join(stackRelRoot, pkg)
	}
	outputs := make(map[string][]string) // "pkg#test" -> lines
	var failedOrder []string
	failedSet := make(map[string]bool)
	var failedPkgs []string

	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev goTestEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Test != "" {
			key := ev.Package + "#" + ev.Test
			if ev.Action == "output" {
				t := strings.TrimRight(ev.Output, "\r\n")
				if t != "" && !strings.HasPrefix(t, "=== RUN") && !strings.HasPrefix(t, "--- FAIL:") {
					outputs[key] = append(outputs[key], strings.TrimSpace(t))
				}
			} else if ev.Action == "fail" && !failedSet[key] {
				failedSet[key] = true
				failedOrder = append(failedOrder, key)
			}
		} else if ev.Action == "fail" && ev.Package != "" {
			failedPkgs = append(failedPkgs, ev.Package)
		}
	}

	var out []model.Finding
	tested := make(map[string]bool)
	for _, key := range failedOrder {
		pkg, testName, _ := strings.Cut(key, "#")
		// Skip parent test if a subtest `TestFoo/sub` also failed (avoid duplicate noise).
		hasFailedSubtest := false
		for _, other := range failedOrder {
			if strings.HasPrefix(other, key+"/") {
				hasFailedSubtest = true
				break
			}
		}
		if hasFailedSubtest {
			continue
		}

		lines := outputs[key]
		if len(lines) > 15 {
			lines = lines[len(lines)-15:]
		}
		joined := strings.Join(lines, "\n")
		tested[pkg] = true
		file := packageDir(pkg)
		lineNo := 0
		if m := reGoTestFileLine.FindStringSubmatch(joined); m != nil {
			file = relpath.Join(file, m[1])
			lineNo, _ = strconv.Atoi(m[2])
		}
		summary := fmt.Sprintf("Go test %s failed", testName)
		if len(lines) > 0 {
			summary += ": " + lines[len(lines)-1]
		}
		out = append(out, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Failing Go test",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "go-test",
			Language:    "go",
			File:        file,
			Line:        lineNo,
			Message:     summary,
			Remediation: "Fix the failing Go test or production regression.",
			Detail:      map[string]string{"test": key, "output": joined},
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, key),
		})
	}

	for _, p := range failedPkgs { // a package can also fail without any failed test
		if !tested[p] {
			out = append(out, model.Finding{
				RuleID:      "AOG-TEST-001",
				Title:       "Failing Go package",
				Category:    model.CategoryTestFailure,
				Severity:    model.SeverityBlocker,
				Engine:      "go-test",
				Language:    "go",
				File:        packageDir(p),
				Message:     fmt.Sprintf("Package %s failed tests or test build.", p),
				Remediation: "Run 'go test' on the failing package and fix the errors.",
				Fingerprint: change.ComputeFingerprint("AOG-TEST-001", p, "pkg-fail"),
			})
		}
	}
	return out
}
