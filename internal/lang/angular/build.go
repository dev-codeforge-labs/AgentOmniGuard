package angular

import (
	"context"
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

// BuildRunner implements lang.BuildRunner for Angular workspaces using `ng build` and `ng test`.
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

// NewBuildRunner constructs an Angular BuildRunner backed by r.
func NewBuildRunner(r proc.Runner) *BuildRunner {
	if r == nil {
		r = proc.NewRunner()
	}
	return &BuildRunner{runner: r}
}

func (*BuildRunner) ID() project.StackKind { return project.StackAngular }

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

func locateNgBin(stackAbsRoot string, env map[string]string, isWindows bool) ([]string, bool) {
	binDir := filepath.Join(stackAbsRoot, "node_modules", ".bin")
	if isWindows {
		for _, ext := range []string{".cmd", ".exe", ".bat"} {
			p := filepath.Join(binDir, "ng"+ext)
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return []string{p}, true
			}
		}
	} else {
		p := filepath.Join(binDir, "ng")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return []string{p}, true
		}
	}
	if tool, ok := project.LocateTool("ng", env, isWindows); ok {
		return tool.Command, true
	}
	return nil, false
}

// Compile runs `ng build --configuration development` and parses TS* / NG* compiler errors.
func (b *BuildRunner) Compile(ctx context.Context, stack project.Stack, _ []string) (lang.BuildOutcome, error) {
	ngCmd, ok := locateNgBin(stack.AbsRoot, b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"Angular CLI (ng) not found in node_modules/.bin or PATH; ng build skipped."},
		}, nil
	}

	args := append([]string{}, ngCmd...)
	args = append(args, "build", "--configuration", "development")
	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Notes: []string{fmt.Sprintf("ng build failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.BuildOutcome{CompileOK: false, Notes: []string{"ng build timed out."}}, nil
	}
	if res.ExitCode == 0 {
		return lang.BuildOutcome{CompileOK: true}, nil
	}

	findings := ParseNgBuildOutput(res.Output, stack.AbsRoot, stack.RelRoot)
	if len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "angular.json")
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "Angular build error",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "ng",
			Language:    "angular",
			File:        file,
			Message:     summarizeNgFailure(res.Output),
			Remediation: "Fix the Angular / TypeScript compiler error reported by ng build.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, "ng-build-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: findings}, nil
}

// RunAffectedTests executes `ng test --watch=false --browsers=ChromeHeadless` on affected spec files.
func (b *BuildRunner) RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts lang.TestOptions) (lang.TestOutcome, error) {
	if strings.EqualFold(opts.Scope, "none") {
		return lang.TestOutcome{}, nil
	}
	ngCmd, ok := locateNgBin(stack.AbsRoot, b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.TestOutcome{Notes: []string{"Angular CLI (ng) not found; Angular tests skipped."}}, nil
	}

	maxSpecs := opts.MaxClasses
	if maxSpecs <= 0 {
		maxSpecs = 20
	}
	var selected []string
	if strings.EqualFold(opts.Scope, "affected") || opts.Scope == "" {
		selected = SelectAffectedAngularTests(stack, changedFiles, maxSpecs)
		if len(selected) == 0 {
			return lang.TestOutcome{Notes: []string{"No affected Angular *.spec.ts files matched the edited files."}}, nil
		}
	}

	args := append([]string{}, ngCmd...)
	args = append(append(args, "test", "--watch=false", "--browsers=ChromeHeadless"), b.extraArgs...)
	for _, spec := range selected {
		args = append(args, "--include", spec)
	}

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("ng test failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Notes: []string{"ng test timed out."}}, nil
	}
	if res.ExitCode == 0 {
		return lang.TestOutcome{}, nil
	}

	findings := ParseNgTestOutput(res.Output, stack.RelRoot)
	if len(findings) == 0 { // no test ran: the specs themselves may not compile
		findings = ParseNgBuildOutput(res.Output, stack.AbsRoot, stack.RelRoot)
	}
	if len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "angular.json")
		if len(selected) > 0 {
			file = relOrDefault(stack.RelRoot, selected[0])
		}
		findings = append(findings, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Angular test failure",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "ng-test",
			Language:    "angular",
			File:        file,
			Message:     summarizeNgFailure(res.Output),
			Remediation: "Fix the failing Angular spec or component/service regression.",
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, "ng-test-failed"),
		})
	}
	return lang.TestOutcome{Findings: findings}, nil
}

// SelectAffectedAngularTests maps modified Angular .ts / .html files to sibling or referencing *.spec.ts files.
func SelectAffectedAngularTests(stack project.Stack, changedFiles []string, maxSpecs int) []string {
	if maxSpecs <= 0 {
		maxSpecs = 20
	}
	selected := make(map[string]bool)
	var stems []string

	for _, f := range changedFiles {
		rel := stripStackRelPrefix(f, stack.RelRoot)
		low := strings.ToLower(rel)
		if strings.HasSuffix(low, ".spec.ts") {
			if info, err := os.Stat(filepath.Join(stack.AbsRoot, filepath.FromSlash(rel))); err == nil && !info.IsDir() {
				selected[rel] = true
			}
			continue
		}
		if strings.HasSuffix(low, ".ts") || strings.HasSuffix(low, ".html") {
			// Direct sibling spec: orders.component.html or orders.component.ts -> orders.component.spec.ts
			baseNoExt := strings.TrimSuffix(rel, filepath.Ext(rel))
			sibling := baseNoExt + ".spec.ts"
			if info, err := os.Stat(filepath.Join(stack.AbsRoot, filepath.FromSlash(sibling))); err == nil && !info.IsDir() {
				selected[sibling] = true
			}
			stem := filepath.Base(baseNoExt)
			if stem != "" {
				stems = append(stems, stem)
			}
		}
	}

	if len(stems) > 0 && len(selected) < maxSpecs && stack.AbsRoot != "" {
		specs := collectAngularSpecs(stack.AbsRoot)
		res := make([]*regexp.Regexp, 0, len(stems))
		for _, s := range stems {
			res = append(res, regexp.MustCompile(`\b`+regexp.QuoteMeta(s)+`\b`))
		}
		for _, sp := range specs {
			if len(selected) >= maxSpecs {
				break
			}
			if selected[sp] {
				continue
			}
			if data, err := os.ReadFile(filepath.Join(stack.AbsRoot, filepath.FromSlash(sp))); err == nil {
				for _, re := range res {
					if re.Match(data) {
						selected[sp] = true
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
	if len(out) > maxSpecs {
		out = out[:maxSpecs]
	}
	return out
}

func collectAngularSpecs(absRoot string) []string {
	var out []string
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "dist": true, ".angular": true, ".agentomniguard": true,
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
		if strings.HasSuffix(strings.ToLower(de.Name()), ".spec.ts") {
			if rel, err := filepath.Rel(absRoot, path); err == nil {
				out = append(out, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// --- ng build & ng test parsers ---

var (
	// webpack builder: Error: src/app/app.component.html:5:3 - error NG8001: ...
	reNgDashErr  = regexp.MustCompile(`^(?:Error:\s+)?(.+?):(\d+):(\d+)\s*-\s*error\s+((?:TS|NG)\d+):\s*(.+)$`)
	reNgParenErr = regexp.MustCompile(`^(.+?)\((\d+),(\d+)\):\s*error\s+((?:TS|NG)\d+):\s*(.+)$`)
	// esbuild builder (default since Angular 17): the message, a blank line and then the location.
	//   X [ERROR] TS2322: Type 'string' is not assignable to type 'number'. [plugin angular-compiler]
	//       src/app/app.ts:4:2:
	reNgEsbuildMsg    = regexp.MustCompile(`^(?:\S\s+)?\[(ERROR|WARNING)\]\s+(.+)$`)
	reNgEsbuildLoc    = regexp.MustCompile(`^\s+(\S.*?):(\d+):(\d+):$`)
	reNgEsbuildPlugin = regexp.MustCompile(`\s*\[plugin [^\]]+\]$`)
	reANSI            = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	// Karma/Jasmine failure line: Chrome Headless ... FAILED\n\tExpected ...
	reKarmaFail = regexp.MustCompile(`(?m)^(.+?)\s+FAILED\s*$`)
	reSpecLoc   = regexp.MustCompile(`([^\s(]+\.spec\.ts):(\d+):(\d+)`)
)

// ParseNgBuildOutput parses TypeScript (TS*) and Angular template (NG*) compiler errors from `ng build`.
func ParseNgBuildOutput(output, stackAbsRoot, stackRelRoot string) []model.Finding {
	var out []model.Finding
	add := func(rawPath string, line, col int, msg string) {
		file := normalizeNgPath(rawPath, stackAbsRoot, stackRelRoot)
		out = append(out, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "Angular compilation error",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "ng",
			Language:    "angular",
			File:        file,
			Line:        line,
			Column:      col,
			Message:     msg,
			Remediation: "Fix the Angular / TypeScript compiler error reported by ng build.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, msg),
		})
	}
	pending := "" // esbuild error still waiting for its location
	flush := func() {
		if pending != "" {
			add("angular.json", 0, 0, pending)
			pending = ""
		}
	}
	for _, raw := range strings.Split(reANSI.ReplaceAllString(output, ""), "\n") {
		raw = strings.TrimRight(raw, " \t\r")
		line := strings.TrimSpace(raw)
		if m := reNgEsbuildMsg.FindStringSubmatch(line); m != nil {
			flush()
			if m[1] == "ERROR" {
				pending = reNgEsbuildPlugin.ReplaceAllString(m[2], "")
			}
			continue
		}
		if m := reNgEsbuildLoc.FindStringSubmatch(raw); m != nil && pending != "" {
			ln, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			add(m[1], max(ln, 1), col+1, pending) // columns start at 0; so does the first template line
			pending = ""
			continue
		}
		var m []string
		if mm := reNgDashErr.FindStringSubmatch(line); mm != nil {
			m = mm
		} else if mm := reNgParenErr.FindStringSubmatch(line); mm != nil {
			m = mm
		}
		if m != nil {
			ln, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			add(m[1], ln, col, fmt.Sprintf("%s: %s", m[4], strings.TrimSpace(m[5])))
		}
	}
	flush()
	return out
}

// ParseNgTestOutput parses Karma/Jasmine CLI failure output from `ng test --watch=false`.
func ParseNgTestOutput(output, stackRelRoot string) []model.Finding {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	var out []model.Finding
	seen := make(map[string]bool)

	for i, raw := range lines {
		trim := strings.TrimSpace(raw)
		m := reKarmaFail.FindStringSubmatch(trim)
		if m == nil {
			continue
		}
		testName := strings.TrimSpace(m[1])
		if strings.HasPrefix(testName, "TOTAL:") || seen[testName] {
			continue
		}
		seen[testName] = true

		detail := ""
		file := relOrDefault(stackRelRoot, "src/app/app.component.spec.ts")
		lineNo := 0
		for j := i + 1; j < len(lines) && j <= i+8; j++ {
			next := strings.TrimSpace(lines[j])
			if next == "" || reKarmaFail.MatchString(next) {
				break
			}
			if detail == "" {
				detail = next
			}
			if sm := reSpecLoc.FindStringSubmatch(next); sm != nil {
				file = relOrDefault(stackRelRoot, sm[1])
				lineNo, _ = strconv.Atoi(sm[2])
			}
		}
		msg := fmt.Sprintf("Test %q failed", testName)
		if detail != "" {
			msg += ": " + detail
		}
		out = append(out, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Failing Angular test",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "ng-test",
			Language:    "angular",
			File:        file,
			Line:        lineNo,
			Message:     msg,
			Remediation: "Fix the failing Angular spec or component/service regression.",
			Detail:      map[string]string{"test": testName},
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, testName),
		})
	}
	return out
}

func summarizeNgFailure(out string) string {
	for _, l := range strings.Split(reANSI.ReplaceAllString(out, ""), "\n") {
		t := strings.TrimSpace(l)
		if strings.Contains(t, "[ERROR]") || strings.Contains(t, "error NG") || strings.Contains(t, "error TS") || strings.Contains(t, "FAILED") {
			return t
		}
	}
	return "Angular CLI command failed."
}

func normalizeNgPath(raw, stackAbsRoot, stackRelRoot string) string {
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
