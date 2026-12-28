package rust

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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

// BuildRunner implements lang.BuildRunner for Rust using `cargo check --tests --message-format=json`
// and `cargo test`.
type BuildRunner struct {
	runner    proc.Runner
	env       map[string]string
	extraArgs []string
}

// WithConfig returns a copy that adds build.cargo.extraArgs to its commands.
func (b *BuildRunner) WithConfig(cfg config.BuildConfig) lang.BuildRunner {
	c := *b
	c.extraArgs = cfg.Cargo.ExtraArgs
	return &c
}

// NewBuildRunner constructs a Cargo BuildRunner backed by r.
func NewBuildRunner(r proc.Runner) *BuildRunner {
	if r == nil {
		r = proc.NewRunner()
	}
	return &BuildRunner{runner: r}
}

func (*BuildRunner) ID() project.StackKind { return project.StackRust }

// splitExtraArgs separates the options of cargo from those after "--", which are for the test binaries.
func (b *BuildRunner) splitExtraArgs() (cargo, harness []string) {
	if i := slices.Index(b.extraArgs, "--"); i >= 0 {
		return b.extraArgs[:i], b.extraArgs[i+1:]
	}
	return b.extraArgs, nil
}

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

// Compile runs `cargo check --tests --message-format=json` and parses JSON compiler errors and unresolved crates.
func (b *BuildRunner) Compile(ctx context.Context, stack project.Stack, _ []string) (lang.BuildOutcome, error) {
	tool, ok := project.LocateTool("cargo", b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"cargo CLI not found on PATH; Rust build check skipped."},
		}, nil
	}

	args := append([]string{}, tool.Command...)
	// Without --workspace, cargo only checks the root package when the root manifest has one.
	cargoArgs, _ := b.splitExtraArgs()
	args = append(append(args, "check", "--workspace", "--tests", "--message-format=json"), cargoArgs...)
	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Notes: []string{fmt.Sprintf("cargo check failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.BuildOutcome{CompileOK: false, Notes: []string{"cargo check timed out."}}, nil
	}
	if res.ExitCode == 0 {
		return lang.BuildOutcome{CompileOK: true}, nil
	}

	var findings []model.Finding
	findings = append(findings, ParseCargoUnresolvedCrates(res.Output, stack.RelRoot)...)
	findings = append(findings, ParseCargoJSONDiagnostics(res.Output, stack.RelRoot, "cargo", false)...)
	if len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "Cargo.toml")
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "cargo check failed",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "cargo",
			Language:    "rust",
			File:        file,
			Message:     summarizeCargoFailure(res.Output),
			Remediation: "Fix the Rust compilation or Cargo manifest error.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", file, "cargo-check-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: relocateToWorkspace(findings, stack)}, nil
}

// relocateToWorkspace fixes the path of findings in other crates of the workspace. Cargo prints
// paths relative to the workspace root, which lies above the stack when the stack is one member.
func relocateToWorkspace(findings []model.Finding, stack project.Stack) []model.Finding {
	if stack.RelRoot == "" || stack.RelRoot == "." {
		return findings
	}
	for i, f := range findings {
		file, ok := strings.CutPrefix(f.File, stack.RelRoot+"/")
		if !ok || isFile(filepath.Join(stack.AbsRoot, filepath.FromSlash(file))) {
			continue
		}
		abs, rel := stack.AbsRoot, stack.RelRoot
		for rel != "." {
			abs, rel = filepath.Dir(abs), path.Dir(rel)
			if isFile(filepath.Join(abs, filepath.FromSlash(file))) {
				findings[i].File = path.Join(rel, file)
				break
			}
		}
	}
	return findings
}

func isFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// RunAffectedTests runs `cargo test` filtered to affected module/integration test targets.
func (b *BuildRunner) RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts lang.TestOptions) (lang.TestOutcome, error) {
	if strings.EqualFold(opts.Scope, "none") {
		return lang.TestOutcome{}, nil
	}
	tool, ok := project.LocateTool("cargo", b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.TestOutcome{Notes: []string{"cargo CLI not found; Rust tests skipped."}}, nil
	}

	maxFilters := opts.MaxClasses
	if maxFilters <= 0 {
		maxFilters = 20
	}
	args := append([]string{}, tool.Command...)
	cargoArgs, harnessArgs := b.splitExtraArgs()
	args = append(append(args, "test", "--workspace"), cargoArgs...)

	if strings.EqualFold(opts.Scope, "affected") || opts.Scope == "" {
		filters := SelectAffectedRustTestFilters(stack, changedFiles, maxFilters)
		if len(filters) == 0 {
			return lang.TestOutcome{Notes: []string{"No affected Rust test targets matched the edited files."}}, nil
		}
		if len(filters) == 1 {
			args = append(args, filters[0])
		}
		// Multiple filters: pass `--` only when filtering unit tests by single prefix, else run crate tests
	}
	args = append(append(args, "--", "--color=never"), harnessArgs...)

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("cargo test failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Notes: []string{"cargo test timed out."}}, nil
	}
	if res.ExitCode == 0 {
		return lang.TestOutcome{}, nil
	}

	findings := ParseCargoTestOutput(res.Output, stack.RelRoot)
	if len(findings) == 0 {
		file := relOrDefault(stack.RelRoot, "Cargo.toml")
		findings = append(findings, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "cargo test failed",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "cargo-test",
			Language:    "rust",
			File:        file,
			Message:     summarizeCargoFailure(res.Output),
			Remediation: "Fix the failing Rust test or production regression.",
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, "cargo-test-failed"),
		})
	}
	return lang.TestOutcome{Findings: relocateToWorkspace(findings, stack)}, nil
}

// SelectAffectedRustTestFilters derives Rust module/test filter names from modified .rs files.
func SelectAffectedRustTestFilters(stack project.Stack, changedFiles []string, maxFilters int) []string {
	if maxFilters <= 0 {
		maxFilters = 20
	}
	seen := make(map[string]bool)
	for _, f := range changedFiles {
		if !strings.EqualFold(filepath.Ext(f), ".rs") {
			continue
		}
		rel := stripStackRelPrefix(f, stack.RelRoot)
		stem := strings.TrimSuffix(filepath.Base(rel), ".rs")
		if stem == "" || stem == "mod" || stem == "lib" || stem == "main" {
			// Fall back to parent module directory name if available
			parent := filepath.Base(filepath.Dir(rel))
			if parent != "." && parent != "src" && parent != "" {
				seen[parent] = true
			} else {
				seen[""] = true // run crate tests
			}
			continue
		}
		seen[stem] = true
	}
	var out []string
	for k := range seen {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) == 0 && seen[""] {
		// Crate-level edit (lib.rs/main.rs): return wildcard marker to run crate tests
		return []string{"tests"}
	}
	if len(out) > maxFilters {
		out = out[:maxFilters]
	}
	return out
}

// --- Cargo JSON diagnostic parser (cargo check & cargo clippy) ---

type cargoJSONMessage struct {
	Reason  string `json:"reason"`
	Message struct {
		Level   string `json:"level"`
		Message string `json:"message"`
		Code    *struct {
			Code string `json:"code"`
		} `json:"code"`
		Spans []struct {
			FileName    string `json:"file_name"`
			LineStart   int    `json:"line_start"`
			LineEnd     int    `json:"line_end"`
			ColumnStart int    `json:"column_start"`
			IsPrimary   bool   `json:"is_primary"`
		} `json:"spans"`
	} `json:"message"`
}

// ParseCargoJSONDiagnostics parses NDJSON lines emitted by `cargo check --message-format=json`
// or `cargo clippy --message-format=json`.
func ParseCargoJSONDiagnostics(output, stackRelRoot, engine string, includeWarnings bool) []model.Finding {
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var out []model.Finding

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var cm cargoJSONMessage
		if err := json.Unmarshal([]byte(line), &cm); err != nil || cm.Reason != "compiler-message" {
			continue
		}
		lvl := strings.ToLower(cm.Message.Level)
		if lvl != "error" && !(includeWarnings && lvl == "warning") {
			continue
		}
		// Skip summary lines like "aborting due to 2 previous errors"
		if strings.HasPrefix(cm.Message.Message, "aborting due to") || strings.Contains(cm.Message.Message, "warning emitted") {
			continue
		}

		file := relOrDefault(stackRelRoot, "src/lib.rs")
		lineStart, lineEnd, col := 0, 0, 0
		for _, sp := range cm.Message.Spans {
			if sp.IsPrimary || file == relOrDefault(stackRelRoot, "src/lib.rs") {
				file = relOrDefault(stackRelRoot, sp.FileName)
				lineStart = sp.LineStart
				lineEnd = sp.LineEnd
				col = sp.ColumnStart
				if sp.IsPrimary {
					break
				}
			}
		}

		code := ""
		if cm.Message.Code != nil {
			code = cm.Message.Code.Code
		}
		msg := cm.Message.Message
		if code != "" {
			msg = fmt.Sprintf("[%s] %s", code, msg)
		}

		ruleID := "AOG-COMP-001"
		title := "Rust compilation error"
		cat := model.CategoryCompilation
		sev := model.SeverityBlocker
		fix := "Fix the Rust compiler error reported by cargo check."
		if includeWarnings && lvl == "warning" {
			ruleID = "CLIPPY:" + code
			if code == "" {
				ruleID = "CLIPPY:warning"
			}
			title = "Clippy lint"
			cat = model.CategoryReliability
			sev = model.SeverityMajor
			fix = "Address the Clippy diagnostic."
		}

		out = append(out, model.Finding{
			RuleID:      ruleID,
			Title:       title,
			Category:    cat,
			Severity:    sev,
			Engine:      engine,
			Language:    "rust",
			File:        file,
			Line:        lineStart,
			Column:      col,
			EndLine:     lineEnd,
			Message:     msg,
			Remediation: fix,
			Fingerprint: change.ComputeFingerprint(ruleID, file, msg),
		})
	}
	return out
}

var reCargoUnresolved = regexp.MustCompile(`(?i)no matching package named ` + "`([^`]+)`" + ` found`)

// ParseCargoUnresolvedCrates detects missing/hallucinated crates in Cargo output (AOG-DEP-003).
func ParseCargoUnresolvedCrates(output, stackRelRoot string) []model.Finding {
	seen := make(map[string]bool)
	var out []model.Finding
	file := relOrDefault(stackRelRoot, "Cargo.toml")
	for _, m := range reCargoUnresolved.FindAllStringSubmatch(output, -1) {
		pkg := strings.TrimSpace(m[1])
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		out = append(out, model.Finding{
			RuleID:      deps.RuleDepUnresolved,
			Title:       "Dependency artifact does not exist",
			Category:    model.CategoryDependency,
			Severity:    model.SeverityBlocker,
			Engine:      "cargo",
			Language:    "rust",
			File:        file,
			Message:     fmt.Sprintf("Unresolved crate %q in Cargo.toml (no matching package found).", pkg),
			Remediation: "Verify the crate name and version exist on crates.io or your configured registry.",
			Fingerprint: change.ComputeFingerprint(deps.RuleDepUnresolved, file, pkg),
		})
	}
	return out
}

// --- Cargo test output parser ---

var (
	reCargoTestFailed  = regexp.MustCompile(`^test\s+(\S+)\s+\.\.\.\s+FAILED$`)
	reCargoPanicHeader = regexp.MustCompile(`^----\s+(\S+)\s+stdout\s+----$`)
	reCargoPanicLoc    = regexp.MustCompile(`panicked at\s+([^\s:]+?\.rs):(\d+):(\d+):\s*(.*)`)
	reCargoPanicOld    = regexp.MustCompile(`panicked at '([^']*)',\s*([^\s:]+?\.rs):(\d+):(\d+)`)
)

// ParseCargoTestOutput parses `cargo test` stdout/stderr into BLOCKER AOG-TEST-001 findings.
func ParseCargoTestOutput(output, stackRelRoot string) []model.Finding {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")

	// Collect per-test panic details from `---- test_name stdout ----` sections
	type panicInfo struct {
		file string
		line int
		msg  string
		body []string
	}
	panics := make(map[string]*panicInfo)
	var failedOrder []string
	failedSeen := make(map[string]bool)
	curTest := ""

	for _, raw := range lines {
		trim := strings.TrimSpace(raw)
		if m := reCargoTestFailed.FindStringSubmatch(trim); m != nil {
			if !failedSeen[m[1]] {
				failedSeen[m[1]] = true
				failedOrder = append(failedOrder, m[1])
			}
			continue
		}
		if m := reCargoPanicHeader.FindStringSubmatch(trim); m != nil {
			curTest = m[1]
			panics[curTest] = &panicInfo{}
			continue
		}
		if trim == "failures:" {
			curTest = ""
			continue
		}
		if curTest != "" {
			pi := panics[curTest]
			if len(pi.body) < 15 && trim != "" {
				pi.body = append(pi.body, trim)
			}
			if m := reCargoPanicLoc.FindStringSubmatch(trim); m != nil {
				pi.file = filepath.ToSlash(m[1])
				pi.line, _ = strconv.Atoi(m[2])
				if m[4] != "" {
					pi.msg = strings.TrimSpace(m[4])
				}
			} else if m := reCargoPanicOld.FindStringSubmatch(trim); m != nil {
				pi.msg = strings.TrimSpace(m[1])
				pi.file = filepath.ToSlash(m[2])
				pi.line, _ = strconv.Atoi(m[3])
			} else if pi.msg == "" && pi.file != "" && trim != "" && !strings.HasPrefix(trim, "note:") {
				pi.msg = trim
			}
		}
	}

	var out []model.Finding
	for _, name := range failedOrder {
		pi := panics[name]
		file := relOrDefault(stackRelRoot, "src/lib.rs")
		lineNo := 0
		msg := "test failed"
		stack := ""
		if pi != nil {
			if pi.file != "" {
				file = relOrDefault(stackRelRoot, pi.file)
			}
			lineNo = pi.line
			if pi.msg != "" {
				msg = pi.msg
			}
			stack = strings.Join(pi.body, "\n")
		}
		out = append(out, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Failing Rust test",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "cargo-test",
			Language:    "rust",
			File:        file,
			Line:        lineNo,
			Message:     fmt.Sprintf("Test %s failed: %s", name, msg),
			Remediation: "Fix the failing Rust test or production regression.",
			Detail:      map[string]string{"test": name, "stack": stack},
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, name),
		})
	}
	return out
}

func summarizeCargoFailure(out string) string {
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "error:") || strings.HasPrefix(t, "error[") {
			return t
		}
	}
	return "cargo command failed."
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
