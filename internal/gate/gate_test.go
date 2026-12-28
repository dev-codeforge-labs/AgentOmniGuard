package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/safe"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func TestConfigGuardTamperingAndUnrelatedSettingsTolerance(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	paths := state.NewPaths(root)
	if err := paths.EnsureLayout(); err != nil {
		t.Fatal(err)
	}

	projCfg := filepath.Join(root, config.ProjectFileName)
	if err := os.WriteFile(projCfg, []byte("fastGate:\n  enabled: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	claudeSettings := filepath.Join(root, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(claudeSettings), 0o755); err != nil {
		t.Fatal(err)
	}
	origHooks := `{"theme":"dark","hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"agentomniguard hook --agent claude --gate post-edit"}]}]}}`
	if err := os.WriteFile(claudeSettings, []byte(origHooks), 0o644); err != nil {
		t.Fatal(err)
	}

	guard := NewConfigGuard(paths, home)
	guard.EnsureBaseline("s1")

	if len(guard.TamperFindings("s1")) != 0 {
		t.Fatal("expected 0 tamper findings initially")
	}

	// Changing unrelated setting ("theme") must NOT trip AOG-SUP-003.
	unrelated := strings.ReplaceAll(origHooks, `"dark"`, `"light"`)
	if err := os.WriteFile(claudeSettings, []byte(unrelated), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := guard.TamperFindings("s1"); len(got) != 0 {
		t.Fatalf("unrelated theme change should not trigger AOG-SUP-003, got %+v", got)
	}

	// Agent edits agentomniguard.yml to disable fastGate AND removes own hook -> 2 BLOCKERs.
	if err := os.WriteFile(projCfg, []byte("fastGate:\n  enabled: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeSettings, []byte(`{"theme":"light","hooks":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	tampered := guard.TamperFindings("s1")
	if len(tampered) != 2 || tampered[0].RuleID != RuleConfigTampered || tampered[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected 2 BLOCKER AOG-SUP-003 findings, got %+v", tampered)
	}

	// Frozen copy still has enabled: true.
	frozenData, err := os.ReadFile(guard.FrozenProjectFile("s1"))
	if err != nil || !strings.Contains(string(frozenData), "enabled: true") {
		t.Fatalf("frozen config corrupted: err=%v data=%q", err, string(frozenData))
	}

	// Restoring files clears tamper findings.
	_ = os.WriteFile(projCfg, []byte("fastGate:\n  enabled: true\n"), 0o644)
	_ = os.WriteFile(claudeSettings, []byte(origHooks), 0o644)
	if got := guard.TamperFindings("s1"); len(got) != 0 {
		t.Fatalf("expected 0 tamper findings after restore, got %+v", got)
	}
}

type fakeGit struct {
	dirty []string
	head  map[string]string
}

func (f *fakeGit) IsRepo(context.Context) (bool, error) { return true, nil }
func (f *fakeGit) ShowHEAD(_ context.Context, rel string) (string, bool, error) {
	v, ok := f.head[rel]
	return v, ok, nil
}
func (f *fakeGit) DirtyFiles(context.Context) ([]string, error) { return f.dirty, nil }
func (f *fakeGit) IsTracked(_ context.Context, rel string) (bool, error) {
	_, ok := f.head[rel]
	return ok, nil
}

type fakeBuildRunner struct {
	kind         project.StackKind
	compileCalls atomic.Int32
	testCalls    atomic.Int32
	compileErr   bool
}

func (f *fakeBuildRunner) ID() project.StackKind { return f.kind }
func (f *fakeBuildRunner) Compile(_ context.Context, _ project.Stack, _ []string) (lang.BuildOutcome, error) {
	f.compileCalls.Add(1)
	if f.compileErr {
		return lang.BuildOutcome{
			CompileOK: false,
			Findings: []model.Finding{{
				RuleID: "COMPILE", Title: "Compile error", Category: model.CategoryCompilation,
				Severity: model.SeverityCritical, Engine: string(f.kind), File: "backend/main.go", Line: 5,
				Message: "undefined: foo", Fingerprint: "c1",
			}},
		}, nil
	}
	return lang.BuildOutcome{CompileOK: true}, nil
}
func (f *fakeBuildRunner) RunAffectedTests(_ context.Context, _ project.Stack, _ []string, _ lang.TestOptions) (lang.TestOutcome, error) {
	f.testCalls.Add(1)
	return lang.TestOutcome{}, nil
}

func TestPostEditGateBlocksOnConfigSecretAndMigrationEdit(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	if err := paths.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()

	// 1. Secret added to application.yml -> BLOCK
	appYml := filepath.Join(root, "src/main/resources/application.yml")
	if err := os.MkdirAll(filepath.Dir(appYml), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appYml, []byte("spring:\n  datasource:\n    password: superSecretProdPass99\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	git := &fakeGit{head: map[string]string{
		"src/main/resources/application.yml": "spring:\n  datasource:\n    url: jdbc:postgresql://db/app\n",
	}}
	tracker := change.NewTracker(paths, git)
	pg := &PostEditGate{
		Paths:       paths,
		Config:      &cfg,
		Tracker:     tracker,
		Git:         git,
		Registry:    lang.NewRegistry(),
		ConfigGuard: NewConfigGuard(paths, t.TempDir()),
	}

	res := pg.Run(context.Background(), model.HookEvent{
		Agent:     model.AgentClaude,
		Gate:      model.GatePostEdit,
		SessionID: "s-post",
		Cwd:       root,
		Changes:   []model.FileChange{model.NewRewrite(appYml, model.ChangeUpdate)},
	})
	if res.Verdict != model.VerdictBlock || len(res.Blocking) != 1 || res.Blocking[0].RuleID != "AOG-CFG-001" {
		t.Fatalf("expected BLOCK AOG-CFG-001, got verdict=%s blocking=%+v", res.Verdict, res.Blocking)
	}
	if res.FullReportPath == "" {
		t.Error("expected human report file written for non-PASS run")
	}
}

func TestTurnBaselineAndEndOfTurnShellEditAndPolyglotRouting(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	if err := paths.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()

	// Set up polyglot repo: backend-go (Go) + backend-java (Maven)
	goMod := filepath.Join(root, "backend-go/go.mod")
	pomXML := filepath.Join(root, "backend-java/pom.xml")
	preExisting := filepath.Join(root, "backend-go/preexisting.go")
	shellEdited := filepath.Join(root, "backend-go/shell_edit.go")

	for p, body := range map[string]string{
		goMod:       "module example.com/bg\ngo 1.24\n",
		pomXML:      "<project><artifactId>bj</artifactId></project>",
		preExisting: "package bg\nconst u = \"http://localhost:8080\"\n",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	git := &fakeGit{
		dirty: []string{"backend-go/preexisting.go"},
		head:  map[string]string{},
	}

	// 1. TURN_START records preexisting.go as already dirty before the turn.
	NewTurnBaseline(paths, git).Record(context.Background(), "s-eot")

	// 2. Agent writes shell_edit.go via shell (never hits POST_EDIT!), containing an AWS key.
	if err := os.WriteFile(shellEdited, []byte("package bg\nconst k = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git.dirty = []string{"backend-go/preexisting.go", "backend-go/shell_edit.go"}

	reg := lang.NewRegistry()
	goRunner := &fakeBuildRunner{kind: project.StackGo}
	javaRunner := &fakeBuildRunner{kind: project.StackJava}
	reg.RegisterBuildRunner(goRunner)
	reg.RegisterBuildRunner(javaRunner)

	eot := &EndOfTurnGate{
		Paths:       paths,
		Config:      &cfg,
		Tracker:     change.NewTracker(paths, git),
		Git:         git,
		Registry:    reg,
		ConfigGuard: NewConfigGuard(paths, t.TempDir()),
	}

	res := eot.Run(context.Background(), model.HookEvent{
		Agent:     model.AgentCodex,
		Gate:      model.GateEndOfTurn,
		SessionID: "s-eot",
		Cwd:       root,
	})

	// Shell edit caught on very first END_OF_TURN!
	if res.Verdict != model.VerdictBlock || len(res.Blocking) != 1 || res.Blocking[0].RuleID != "AOG-SEC-008" {
		t.Fatalf("expected BLOCK AOG-SEC-008 on shell-edited file, got verdict=%s blocking=%+v advisory=%+v",
			res.Verdict, res.Blocking, res.Advisory)
	}
	// Polyglot routing: Go runner ran, Java runner was untouched!
	if goRunner.compileCalls.Load() != 1 || goRunner.testCalls.Load() != 1 {
		t.Errorf("expected Go runner compile=1 test=1, got %d/%d", goRunner.compileCalls.Load(), goRunner.testCalls.Load())
	}
	if javaRunner.compileCalls.Load() != 0 {
		t.Errorf("Java runner should NOT run when only Go files changed, got %d calls", javaRunner.compileCalls.Load())
	}
	// Pre-existing dirty file must NOT have been blamed on the agent!
	for _, f := range append(res.Blocking, res.Advisory...) {
		if strings.Contains(f.File, "preexisting.go") {
			t.Errorf("pre-existing dirty file should not be reported: %+v", f)
		}
	}
}

type slowAnalyzer struct{}

func (slowAnalyzer) ID() project.StackKind { return project.StackGo }
func (slowAnalyzer) MatchesFile(rel string, _ *project.Stack) bool {
	return strings.HasSuffix(rel, ".go")
}
func (slowAnalyzer) IsTestFile(string, *project.Stack) bool { return false }
func (slowAnalyzer) AnalyzeFile(ctx context.Context, _ lang.FileContext) ([]model.Finding, error) {
	select {
	case <-time.After(300 * time.Millisecond):
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (slowAnalyzer) AnalyzeDiff(context.Context, lang.FileContext) ([]model.Finding, error) {
	return nil, nil
}

func TestFastGateBudgetExhaustionNeverBlocks(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	f := filepath.Join(root, "a.go")
	_ = os.WriteFile(f, []byte("package a\n"), 0o644)

	cfg := config.Default()
	cfg.FastGate.BudgetMillis = 20
	reg := lang.NewRegistry()
	reg.RegisterAnalyzer(slowAnalyzer{})

	pg := &PostEditGate{
		Paths:       paths,
		Config:      &cfg,
		Tracker:     change.NewTracker(paths, nil),
		Registry:    reg,
		ConfigGuard: NewConfigGuard(paths, t.TempDir()),
	}
	res := pg.Run(context.Background(), model.HookEvent{
		Agent:     model.AgentClaude,
		Gate:      model.GatePostEdit,
		SessionID: "s-budget",
		Cwd:       root,
		Changes:   []model.FileChange{model.NewRewrite(f, model.ChangeAdd)},
	})
	if res.Verdict == model.VerdictBlock {
		t.Fatalf("budget exhaustion must never BLOCK, got %+v", res)
	}
	if len(res.Unverified) == 0 || !strings.Contains(res.Unverified[0], "budget") {
		t.Errorf("expected budget exhaustion note, got %v", res.Unverified)
	}
}

type panickingAnalyzer struct{ slowAnalyzer }

func (panickingAnalyzer) AnalyzeFile(context.Context, lang.FileContext) ([]model.Finding, error) {
	panic("boom")
}

func TestPanicInAnalyzerFailsOpen(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	for _, name := range []string{"a.go", "b.txt"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("k = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	reg := lang.NewRegistry()
	reg.RegisterAnalyzer(panickingAnalyzer{})

	findings, _, notes := RunFastPipeline(context.Background(), paths, &cfg, project.Repository{}, reg, []FileUnderCheck{
		{AbsPath: filepath.Join(root, "a.go"), RelPath: "a.go"},
		{AbsPath: filepath.Join(root, "b.txt"), RelPath: "b.txt"},
	})
	if len(notes) != 1 || !strings.Contains(notes[0], "a.go") || !strings.Contains(notes[0], "boom") {
		t.Errorf("expected one note naming the file and the panic, got %v", notes)
	}
	if len(findings) != 1 || findings[0].File != "b.txt" {
		t.Errorf("the other file must still be checked, got %+v", findings)
	}
}

// stuckAnalyzer ignores its context, like the real analyzers do.
type stuckAnalyzer struct {
	slowAnalyzer
	release chan struct{}
}

func (s stuckAnalyzer) AnalyzeFile(context.Context, lang.FileContext) ([]model.Finding, error) {
	<-s.release
	return nil, nil
}

func TestBudgetInterruptsAnAnalyzerThatIsAlreadyRunning(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	var files []FileUnderCheck
	for _, name := range []string{"b.txt", "a.go"} {
		abs := filepath.Join(root, name)
		if err := os.WriteFile(abs, []byte("k = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, FileUnderCheck{AbsPath: abs, RelPath: name})
	}
	cfg := config.Default()
	reg := lang.NewRegistry()
	stuck := stuckAnalyzer{release: make(chan struct{})}
	defer close(stuck.release)
	reg.RegisterAnalyzer(stuck)

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	type result struct {
		findings []model.Finding
		notes    []string
	}
	done := make(chan result, 1)
	go func() {
		findings, _, notes := RunFastPipeline(ctx, paths, &cfg, project.Repository{}, reg, files)
		done <- result{findings, notes}
	}()
	select {
	case r := <-done:
		if len(r.findings) != 1 || r.findings[0].File != "b.txt" {
			t.Errorf("the finished file must keep its findings, got %+v", r.findings)
		}
		if len(r.notes) != 1 || !strings.Contains(r.notes[0], "budget") || !strings.Contains(r.notes[0], "a.go") {
			t.Errorf("expected a note naming the file that was not checked, got %q", r.notes)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the budget did not stop a running analyzer")
	}
}

func TestOnlyChangesToOwnHooksAreTampering(t *testing.T) {
	const ours = `"hooks":{"AfterTool":[{"hooks":[{"command":"aog hook --agent gemini --gate post-edit"}]}]}`
	for _, c := range []struct {
		name, before, after string
		tampered            bool
	}{
		{"file created with only a theme", "", `{"theme":"dark"}`, false},
		{"file without hooks deleted", `{"theme":"dark"}`, "", false},
		{"file with comments and no hooks", "", "{ // mine\n \"theme\": \"dark\" }", false},
		{"theme changed next to our hooks", `{` + ours + `}`, `{"theme":"dark",` + ours + `}`, false},
		{"our hooks removed", `{` + ours + `}`, `{"theme":"dark"}`, true},
		{"file with our hooks deleted", `{` + ours + `}`, "", true},
		{"our hooks broken", `{` + ours + `}`, `{` + ours, true},
		{"our hooks added", "", `{` + ours + `}`, true},
	} {
		root := t.TempDir()
		file := filepath.Join(root, ".gemini", "settings.json")
		_ = os.MkdirAll(filepath.Dir(file), 0o755)
		put := func(content string) {
			_ = os.Remove(file)
			if content != "" {
				_ = os.WriteFile(file, []byte(content), 0o644)
			}
		}
		put(c.before)
		guard := NewConfigGuard(state.NewPaths(root), t.TempDir())
		guard.EnsureBaseline("s")
		put(c.after)
		if got := guard.TamperFindings("s"); (len(got) > 0) != c.tampered {
			t.Errorf("%s: findings = %+v, want tampered = %v", c.name, got, c.tampered)
		}
	}
}

func TestTurningOffAntigravityHooksIsTampering(t *testing.T) {
	const ours = `"agentomniguard":{%s"Stop":[{"command":"aog hook --agent antigravity --gate end-of-turn"}]}`
	on, off := "{"+fmt.Sprintf(ours, "")+"}", "{"+fmt.Sprintf(ours, `"enabled":false,`)+"}"
	for _, c := range []struct {
		name, after string
		tampered    bool
	}{
		{"another hook added", `{"lint":{"Stop":[{"command":"lint"}]},` + on[1:], false},
		{"turned off", off, true},
		{"removed", "{}", true},
	} {
		root := t.TempDir()
		file := filepath.Join(root, ".agents", "hooks.json")
		_ = os.MkdirAll(filepath.Dir(file), 0o755)
		_ = os.WriteFile(file, []byte(on), 0o644)
		guard := NewConfigGuard(state.NewPaths(root), t.TempDir())
		guard.EnsureBaseline("s")
		_ = os.WriteFile(file, []byte(c.after), 0o644)
		if got := guard.TamperFindings("s"); (len(got) > 0) != c.tampered {
			t.Errorf("%s: findings = %+v, want tampered = %v", c.name, got, c.tampered)
		}
	}
}

// partlyStuckAnalyzer finds something in the change and then never ends its other check.
type partlyStuckAnalyzer struct{ stuckAnalyzer }

func (partlyStuckAnalyzer) AnalyzeDiff(context.Context, lang.FileContext) ([]model.Finding, error) {
	return []model.Finding{{RuleID: "AOG-TST-001", Severity: model.SeverityBlocker, File: "a.go", Line: 1, Message: "test removed"}}, nil
}

func TestStuckCheckLosesOnlyItsOwnResult(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	abs := filepath.Join(root, "a.go")
	if err := os.WriteFile(abs, []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	reg := lang.NewRegistry()
	stuck := partlyStuckAnalyzer{stuckAnalyzer{release: make(chan struct{})}}
	defer close(stuck.release)
	reg.RegisterAnalyzer(stuck)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	findings, _, unverified := RunFastPipeline(ctx, paths, &cfg, project.Repository{}, reg, []FileUnderCheck{{AbsPath: abs, RelPath: "a.go"}})
	if len(findings) != 1 || findings[0].RuleID != "AOG-TST-001" {
		t.Errorf("the check that finished must count, got %+v", findings)
	}
	if len(unverified) != 1 || !strings.Contains(unverified[0], "a.go") {
		t.Errorf("the other one must be named, got %q", unverified)
	}
}

func TestBoundedStopsWaitingForAStepThatHangs(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := bounded(ctx, 0, func() (int, error) { <-release; return 1, nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("hang: got %v", err)
	}
	// A step that stops its programs after the deadline still delivers what it knows.
	if v, err := bounded(ctx, 5*time.Second, func() (int, error) { time.Sleep(50 * time.Millisecond); return 7, nil }); v != 7 || err != nil {
		t.Errorf("late result: got %d, %v", v, err)
	}
	if _, err := bounded(context.Background(), 0, func() (int, error) { panic("boom") }); !errors.Is(err, safe.ErrPanic) {
		t.Errorf("panic: got %v", err)
	}
}

type brokenDeepAnalyzer struct{}

func (brokenDeepAnalyzer) Name() string { return "broken-deep" }
func (brokenDeepAnalyzer) Analyze(context.Context, lang.DeepRequest) ([]model.Finding, []string, error) {
	panic("boom")
}

func TestPanicInADeepAnalyzerKeepsTheOtherFindings(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	abs := filepath.Join(root, "b.sql")
	if err := os.WriteFile(abs, []byte("-- AKIAIOSFODNN7EXAMPLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	reg := lang.NewRegistry()
	reg.RegisterDeepAnalyzer(brokenDeepAnalyzer{})
	tracker := change.NewTracker(paths, nil)
	event := model.HookEvent{Agent: model.AgentClaude, Gate: model.GateEndOfTurn, SessionID: "s", Cwd: root,
		Changes: []model.FileChange{model.NewRewrite(abs, model.ChangeAdd)}}
	if _, err := tracker.RecordAfterEdit(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	res := (&EndOfTurnGate{Paths: paths, Config: &cfg, Tracker: tracker, Registry: reg, ConfigGuard: NewConfigGuard(paths, t.TempDir())}).
		Run(context.Background(), event)
	if res.Verdict != model.VerdictBlock || len(res.Unverified) != 1 || !strings.Contains(res.Unverified[0], "broken-deep") {
		t.Errorf("got %s with unverified %q", res.Verdict, res.Unverified)
	}
}

func TestCompilerOverrulesSyntaxErrors(t *testing.T) {
	syn := func(file string) model.Finding {
		return model.Finding{RuleID: "AOG-SYN-001", Severity: model.SeverityBlocker, File: file, Line: 3}
	}
	stacks := []project.Stack{{Kind: project.StackPython, RelRoot: "api"}, {Kind: project.StackJava, RelRoot: "."}}
	other := model.Finding{RuleID: "AOG-SEC-008", File: "api/a.py"}
	kept, unverified := dropRefutedSyntaxErrors([]model.Finding{syn("api/a.py"), syn("tools/b.py"), syn("api/c.js"), other}, stacks, []bool{true, true})
	if len(kept) != 3 || kept[0].File != "tools/b.py" || kept[1].File != "api/c.js" || kept[2].RuleID != "AOG-SEC-008" {
		t.Errorf("only the file that its own compiler accepted may be dropped, kept %+v", kept)
	}
	if len(unverified) != 1 || !strings.Contains(unverified[0], "api/a.py") {
		t.Errorf("it must be named as not fully checked, got %q", unverified)
	}
	if kept, _ := dropRefutedSyntaxErrors([]model.Finding{syn("api/a.py")}, stacks, []bool{false, true}); len(kept) != 1 {
		t.Error("without the word of the compiler the error stays")
	}
}

func TestSyntaxErrorsThatACompilerWillJudgeAreAdviceAfterAnEdit(t *testing.T) {
	var all []model.Finding
	for _, file := range []string{"a.py", "a.ts", "A.java", "a.go", "a.js"} {
		all = append(all, model.Finding{RuleID: "AOG-SYN-001", Severity: model.SeverityBlocker, File: file})
	}
	cfg := config.Default()
	sure, unsure := splitUnsureSyntaxErrors(all, &cfg)
	if len(unsure) != 3 || len(sure) != 2 || sure[0].File != "a.go" || sure[1].File != "a.js" {
		t.Errorf("sure %+v\nunsure %+v", sure, unsure)
	}
	cfg.FastGate.CompileErrors = "block"
	if sure, unsure = splitUnsureSyntaxErrors(all, &cfg); len(sure) != 5 || len(unsure) != 0 {
		t.Errorf("compileErrors: block must keep them all, got %+v", unsure)
	}
}
