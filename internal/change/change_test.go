package change

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func TestNormalizeMessageTableAndIdempotence(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"file URI", "failed at file:///C:/work/App.java", "failed at <path>"},
		{"windows path with line", `error in C:\work\src\App.java:42:10`, "error in <path>:<n>"},
		{"posix path", "cannot read /home/alice/repo/main.go", "cannot read <path>"},
		{"url preserved", "call https://api.example.com/v1/users failed", "call https://api.example.com/v1/users failed"},
		{"iso timestamp", "at 2026-12-24T08:15:02.123Z boom", "at <timestamp> boom"},
		{"clock time", "finished at 10:20:30.500 ok", "finished at <time> ok"},
		{"java source loc", "UserDao.java:88:12 NPE", "UserDao.java:<n> NPE"},
		{"go source loc", "handler.go:45:3 unused", "handler.go:<n> unused"},
		{"ts source loc", "app.component.ts:19 error", "app.component.ts:<n> error"},
		{"bracket loc", "App.java:[14,22] error", "App.java:[<n>,<n>] error"},
		{"line col words", "Error on Line 14 Column 5 (Col 5)", "Error on line <n> column <n> (col <n>)"},
		{"lambda class with hex", "com.acme.Foo$$Lambda$142/0x0000000800c01200", "com.acme.Foo$$Lambda<n>"},
		{"spring cglib proxy", "UserService$$EnhancerBySpringCGLIB$$a1b2c3", "UserService$$<proxy>"},
		{"lambda method keeps name", "lambda$processOrder$7 failed", "lambda$processOrder$<n> failed"},
		{"anon class", "Outer$3 failed", "Outer$<n> failed"},
		{"identity hex", "Object@1a2b3c4d invalid", "Object@<hex> invalid"},
		{"long pointer hex", "ptr 0x7fff1234abcd fault", "ptr 0x<hex> fault"},
		{"short hex literal kept", "mask 0xFF invalid", "mask 0xFF invalid"},
		{"iso duration", "timeout PT30S exceeded", "timeout <duration> exceeded"},
		{"ms duration", "took 125.5 ms total", "took <duration> total"},
		{"whitespace collapse", "a   b\n\tc", "a b c"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeMessage(tc.in)
			if got != tc.want {
				t.Errorf("NormalizeMessage(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
			// Crucial property: normalization MUST be strictly idempotent.
			again := NormalizeMessage(got)
			if again != got {
				t.Errorf("not idempotent for %q: first=%q second=%q", tc.in, got, again)
			}
		})
	}
}

func TestBaselineReconstructor(t *testing.T) {
	// Multi-edit reverse order
	orig := "line1\nfoo()\nline3\nbar()\n"
	cur := "line1\nfooV2()\nline3\nbarV2()\n"
	got, ok := ReconstructBaseline(cur, []model.EditFragment{
		{OldText: "foo()", NewText: "fooV2()"},
		{OldText: "bar()", NewText: "barV2()"},
	})
	if !ok || got != orig {
		t.Fatalf("multi-edit reconstruct = (%q, %v), want (%q, true)", got, ok, orig)
	}

	// CRLF file with LF-normalized fragment
	crlfCur := "a\r\nnewLine\r\nc\r\n"
	gotCRLF, ok := ReconstructBaseline(crlfCur, []model.EditFragment{
		{OldText: "a\noldLine", NewText: "a\nnewLine"},
	})
	if !ok || gotCRLF != "a\r\noldLine\r\nc\r\n" {
		t.Fatalf("CRLF reconstruct = (%q, %v)", gotCRLF, ok)
	}

	// Ambiguous match gives up
	if _, ok := ReconstructBaseline("dup\ndup\n", []model.EditFragment{{OldText: "x", NewText: "dup"}}); ok {
		t.Error("expected ambiguous match to return ok=false")
	}
	// ReplaceAll gives up
	if _, ok := ReconstructBaseline("one", []model.EditFragment{{OldText: "x", NewText: "one", ReplaceAll: true}}); ok {
		t.Error("expected replaceAll to return ok=false")
	}
	// Pure deletion gives up
	if _, ok := ReconstructBaseline("abc", []model.EditFragment{{OldText: "deleted", NewText: ""}}); ok {
		t.Error("expected empty newText to return ok=false")
	}
}

func TestChangedLineRangesAndGlobs(t *testing.T) {
	base := "a\nb\nc\nd\ne\n"
	// Pure deletion of line 3 ("c") marks surrounding lines 2 and 3 in current
	curDel := "a\nb\nd\ne\n"
	lr := ChangedLineRanges(base, curDel)
	if !lr.Contains(2) || !lr.Contains(3) || lr.Contains(1) || lr.Contains(4) {
		t.Errorf("deletion ranges = %+v, want lines 2..3 marked", lr)
	}

	if !MatchGlob("**/generated/**", "src/generated/Foo.java") {
		t.Error("expected **/generated/** to match")
	}
	if !MatchGlob("**/generated/**", "generated/Foo.java") {
		t.Error("expected **/generated/** to match zero leading dirs")
	}
	if MatchGlob("src/*.go", "src/sub/a.go") {
		t.Error("single * must not cross directory boundary")
	}
	if !MatchGlob("src/a?.go", "src/a1.go") {
		t.Error("expected ? to match single char")
	}
}

func TestNewFindingFilterPrefersChangedLines(t *testing.T) {
	fp := ComputeFingerprint("AOG-SEC-001", "a.go", "sql concat")
	cur := []model.Finding{
		{RuleID: "AOG-SEC-001", File: "a.go", Line: 10, Fingerprint: fp},
		{RuleID: "AOG-SEC-001", File: "a.go", Line: 50, Fingerprint: fp},
	}
	// Baseline already had 1 occurrence; line 50 is inside changed range
	got := FilterNewFindings(cur, []model.Fingerprint{fp}, LineRanges{Ranges: []LineRange{{Start: 48, End: 52}}})
	if len(got) != 1 || got[0].Line != 50 {
		t.Fatalf("FilterNewFindings = %+v, want single finding at line 50", got)
	}
}

func TestSuppressionsMultiSyntaxAndAudit(t *testing.T) {
	src := strings.Join([]string{
		"// agentomniguard:ignore AOG-SEC-001 -- validated allowlist",
		"runSql()",
		"# aog:ignore AOG-PY-001",
		"exec()",
		"<!-- agentomniguard:ignore AOG-NG-001 -- sanitized -->",
		"<div [innerHTML]=\"x\"></div>",
		`@SuppressWarnings("agentomniguard:AOG-REL-003") // closed by caller`,
		"void open() {",
		"  stream();",
		"}",
	}, "\n")

	markers := ScanSuppressions(src)
	if len(markers) != 4 {
		t.Fatalf("len(markers) = %d, want 4: %+v", len(markers), markers)
	}
	if !markers[0].Covers("AOG-SEC-001", 2) || markers[0].Reason != "validated allowlist" {
		t.Errorf("marker[0] = %+v", markers[0])
	}
	if !markers[1].Covers("AOG-PY-001", 4) || markers[1].Reason != "" {
		t.Errorf("marker[1] = %+v", markers[1])
	}
	if !markers[2].Covers("AOG-NG-001", 6) || markers[2].Reason != "sanitized" {
		t.Errorf("marker[2] = %+v", markers[2])
	}
	if !markers[3].Covers("AOG-REL-003", 9) || markers[3].Reason != "closed by caller" {
		t.Errorf("marker[3] = %+v", markers[3])
	}

	// Evaluate with allowAgentAdded=true: missing reason on marker[1] triggers AOG-SUP-001 and leaves it inactive
	active, newSups, supFindings := EvaluateSuppressions("test.py", markers, nil, true, LineRanges{})
	if len(active) != 3 || len(newSups) != 4 || len(supFindings) != 1 || supFindings[0].RuleID != RuleSuppressionNoReason {
		t.Fatalf("allow=true: active=%d new=%d findings=%+v", len(active), len(newSups), supFindings)
	}

	// Evaluate with allowAgentAdded=false: emits BLOCKER AOG-SUP-002 and activates NONE of the new markers
	active2, _, supFindings2 := EvaluateSuppressions("test.py", markers, nil, false, LineRanges{})
	if len(active2) != 0 || len(supFindings2) != 4 || supFindings2[0].RuleID != RuleSuppressionAgentAdded {
		t.Fatalf("allow=false: active=%d findings=%+v", len(active2), supFindings2)
	}
}

type stubAnalyzer struct {
	calls int
}

func (s *stubAnalyzer) ID() string { return "stub" }
func (s *stubAnalyzer) Analyze(relPath, content string) ([]model.Finding, error) {
	s.calls++
	var out []model.Finding
	for i, line := range splitLines(content) {
		if strings.Contains(line, "BAD_CALL") {
			out = append(out, model.Finding{
				RuleID:      "AOG-SEC-001",
				Title:       "Bad call",
				Category:    model.CategorySecurity,
				Severity:    model.SeverityBlocker,
				Engine:      "ast",
				File:        relPath,
				Line:        i + 1,
				Message:     "bad call detected",
				Fingerprint: ComputeFingerprint("AOG-SEC-001", relPath, "bad call detected"),
			})
		}
	}
	return out, nil
}

func TestAnalyzeScopedLegacyDirtyAndRemovedSuppression(t *testing.T) {
	paths := state.NewPaths(t.TempDir())
	if err := paths.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	az := &stubAnalyzer{}

	// Legacy file already has BAD_CALL on line 2; agent adds a second BAD_CALL on line 5.
	baseline := "ok1\nBAD_CALL()\nok3\nok4\n"
	current := "ok1\nBAD_CALL()\nok3\nok4\nBAD_CALL()\n"
	res, err := AnalyzeScoped(paths, &cfg, az, "src/App.java", baseline, current)
	if err != nil {
		t.Fatalf("AnalyzeScoped: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Line != 5 {
		t.Fatalf("expected only new finding on line 5, got %+v", res.Findings)
	}

	// Second call with same baseline hits baseline cache (only current analyzed => +1 call, not +2).
	callsBefore := az.calls
	if _, err := AnalyzeScoped(paths, &cfg, az, "src/App.java", baseline, current); err != nil {
		t.Fatal(err)
	}
	if az.calls-callsBefore != 1 {
		t.Errorf("expected baseline cache hit (+1 call), got +%d calls", az.calls-callsBefore)
	}

	// Removing an existing suppression surfaces the previously suppressed finding as new.
	baseSup := "// agentomniguard:ignore AOG-SEC-001 -- legacy\nBAD_CALL()\n"
	curUnsup := "BAD_CALL()\n"
	resUnsup, err := AnalyzeScoped(paths, &cfg, az, "src/Legacy.java", baseSup, curUnsup)
	if err != nil {
		t.Fatal(err)
	}
	if len(resUnsup.Findings) != 1 {
		t.Fatalf("removing suppression should surface finding, got %+v", resUnsup.Findings)
	}
}

func TestTrackerConcurrentUpdatesAndRealGit(t *testing.T) {
	root := t.TempDir()
	// Windows marks git object files read-only; make them writable before TempDir cleanup.
	t.Cleanup(func() {
		_ = filepath.Walk(filepath.Join(root, ".git"), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				_ = os.Chmod(p, 0o666)
			}
			return nil
		})
	})
	paths := state.NewPaths(root)
	if err := paths.EnsureLayout(); err != nil {
		t.Fatal(err)
	}

	// Initialize a real git repo when git is available on PATH.
	hasGit := exec.Command("git", "--version").Run() == nil
	if hasGit {
		runGit := func(args ...string) {
			cmd := exec.Command("git", args...)
			cmd.Dir = root
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
			}
		}
		runGit("init")
		runGit("config", "user.email", "test@example.com")
		runGit("config", "user.name", "Test")
		if err := os.WriteFile(filepath.Join(root, "committed.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("add", "committed.txt")
		runGit("commit", "-m", "init")
		// Modify committed.txt on disk without edit fragments -> Tracker must pull v1 from git HEAD
		if err := os.WriteFile(filepath.Join(root, "committed.txt"), []byte("v2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	gitClient := NewGitClient(proc.NewRunner(), root, 5*time.Second)
	tracker := NewTracker(paths, gitClient)

	if hasGit {
		isRepo, err := gitClient.IsRepo(context.Background())
		if err != nil || !isRepo {
			t.Fatalf("IsRepo = (%v, %v), want (true, nil)", isRepo, err)
		}
		tracked, err := tracker.RecordAfterEdit(context.Background(), model.HookEvent{
			Agent:     model.AgentClaude,
			Gate:      model.GatePostEdit,
			SessionID: "git-sess",
			Cwd:       root,
			Changes:   []model.FileChange{model.NewRewrite(filepath.Join(root, "committed.txt"), model.ChangeUpdate)},
		})
		if err != nil {
			t.Fatalf("RecordAfterEdit git: %v", err)
		}
		if len(tracked) != 1 || tracked[0].Baseline.Source != BaselineGit || tracked[0].Baseline.Text != "v1\n" {
			t.Fatalf("expected git HEAD baseline 'v1\\n', got %+v", tracked)
		}
		dirty, err := gitClient.DirtyFiles(context.Background())
		if err != nil || len(dirty) == 0 {
			t.Fatalf("DirtyFiles = (%v, %v)", dirty, err)
		}
	}

	// Concurrent ledger updates from 12 goroutines must lose zero entries.
	const workers = 12
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			filePath := filepath.Join(root, fmt.Sprintf("f%d.go", i))
			_ = os.WriteFile(filePath, []byte(fmt.Sprintf("package p\n// %d\n", i)), 0o644)
			_, err := tracker.RecordAfterEdit(context.Background(), model.HookEvent{
				Agent:     model.AgentClaude,
				Gate:      model.GatePostEdit,
				SessionID: "concurrent-sess",
				Cwd:       root,
				Changes:   []model.FileChange{model.NewRewrite(filePath, model.ChangeAdd)},
			})
			if err != nil {
				t.Errorf("worker %d failed: %v", i, err)
			}
		}()
	}
	wg.Wait()

	ledger := tracker.LoadLedger("concurrent-sess")
	if len(ledger.Files) != workers {
		t.Fatalf("concurrent ledger has %d files, want %d (lost update!)", len(ledger.Files), workers)
	}

	// ResetBaselines + ClearState
	if err := tracker.ResetBaselines("concurrent-sess"); err != nil {
		t.Fatal(err)
	}
	if len(tracker.LoadLedger("concurrent-sess").Files) != 0 {
		t.Fatal("expected ledger empty after ResetBaselines")
	}
	if err := tracker.ClearState("concurrent-sess", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(paths.SessionDir("concurrent-sess")); !os.IsNotExist(err) {
		t.Fatal("expected session dir removed after ClearState")
	}
}

func TestGitClientInSubfolderOfRepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available on PATH")
	}
	repo := t.TempDir()
	sub := filepath.Join(repo, "back end", "año")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "core.autocrlf=false"}, args...)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write(filepath.Join(sub, "src", "a.go"), "sub\n")
	write(filepath.Join(repo, "src", "a.go"), "root\n")
	git("init", "-q")
	git("add", "-A")
	git("commit", "-qm", "base")
	write(filepath.Join(sub, "src", "a.go"), "sub 2\n")
	write(filepath.Join(sub, "new file.go"), "new\n")
	write(filepath.Join(repo, "src", "a.go"), "root 2\n")

	client := NewGitClient(proc.NewRunner(), sub, 5*time.Second)
	dirty, err := client.DirtyFiles(context.Background())
	sort.Strings(dirty)
	if err != nil || strings.Join(dirty, "|") != "new file.go|src/a.go" {
		t.Errorf("DirtyFiles = %q, %v; want only the project's files, relative to it", dirty, err)
	}
	if text, found, err := client.ShowHEAD(context.Background(), "src/a.go"); err != nil || !found || text != "sub\n" {
		t.Errorf("ShowHEAD = %q, %v, %v; want the project's own file", text, found, err)
	}
	rootDirty, err := NewGitClient(proc.NewRunner(), repo, 5*time.Second).DirtyFiles(context.Background())
	if err != nil || len(rootDirty) != 3 {
		t.Errorf("DirtyFiles at the root = %q, %v; want 3 files", rootDirty, err)
	}
}

func TestSuppressionWithoutReasonHasNoEffect(t *testing.T) {
	paths := state.NewPaths(t.TempDir())
	cfg := config.Default()
	rules := func(baseline, current string) string {
		t.Helper()
		res, err := AnalyzeScoped(paths, &cfg, &stubAnalyzer{}, "a.py", baseline, current)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, f := range res.Findings {
			ids = append(ids, f.RuleID)
		}
		return strings.Join(ids, ",")
	}
	const silent = "# aog:ignore AOG-SEC-001\nBAD_CALL()\n"
	if got := rules("x = 1\n", silent); got != "AOG-SEC-001,AOG-SUP-001" {
		t.Errorf("without a reason: %q", got)
	}
	if got := rules("x = 1\n", "# aog:ignore AOG-SEC-001 -- fixed input\nBAD_CALL()\n"); got != "" {
		t.Errorf("with a reason: %q", got)
	}
	// One that was already there is not the session's doing.
	if got := rules(silent, silent+"y = 2\n"); got != "" {
		t.Errorf("suppression from before the session: %q", got)
	}
}

func TestDirtyFilesWithUnusualNames(t *testing.T) {
	const status = "?? a -> b.go\x00 M \"quoted\".go\x00R  new name.go\x00old name.go\x00C  copy.go\x00source.go\x00 M  lead.go\x00?? \xc3\xb1.go\x00"
	want := []string{"a -> b.go", `"quoted".go`, "new name.go", "old name.go", "copy.go", " lead.go", "ñ.go"}
	if got := parseStatus(status); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// warningGit answers like a git that also complains on stderr.
type warningGit struct{ proc.OSRunner }

func (warningGit) Run(_ context.Context, req proc.Request) (proc.Result, error) {
	const warning = "warning: unable to access '/root/.config/git/attributes': Permission denied\n"
	out := map[string]string{"rev-parse": "\n", "status": "?? a.go\x00", "show": "package a\n"}[req.Command[3]]
	if !req.SplitStderr {
		return proc.Result{Output: warning + out}, nil
	}
	return proc.Result{Output: out, Stderr: warning}, nil
}

func TestGitWarningsStayOutOfPathsAndContent(t *testing.T) {
	git := NewGitClient(warningGit{}, t.TempDir(), 0)
	if dirty, err := git.DirtyFiles(context.Background()); err != nil || !slices.Equal(dirty, []string{"a.go"}) {
		t.Errorf("dirty files: %q, %v", dirty, err)
	}
	if text, ok, err := git.ShowHEAD(context.Background(), "a.go"); err != nil || !ok || text != "package a\n" {
		t.Errorf("baseline: %q, %v, %v", text, ok, err)
	}
}
