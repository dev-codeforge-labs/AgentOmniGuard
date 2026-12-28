package cli

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const quietConfig = "deps:\n  osv:\n    enabled: false\nnotify:\n  sound: false\n  toast: false\n"

// session drives the CLI the way Claude Code does, against a real git repository.
type session struct {
	t      *testing.T
	root   string
	id     string
	config string
}

func newSession(t *testing.T, root string) *session {
	t.Helper()
	for _, tool := range []string{"git", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available on PATH", tool)
		}
	}
	return &session{t: t, root: root, id: "s1"}
}

func (s *session) commitAll(repo string) {
	s.t.Helper()
	runGit(s.t, repo, "init", "-q")
	runGit(s.t, repo, "config", "core.autocrlf", "false")
	runGit(s.t, repo, "add", "-A")
	runGit(s.t, repo, "commit", "-qm", "base")
}

func (s *session) hook(event, extra string) (int, string) {
	s.t.Helper()
	args := []string{"hook", "--agent", "claude"}
	if s.config != "" {
		args = append([]string{"--config", s.config}, args...)
	}
	return s.run(fmt.Sprintf(`{"session_id":%s,"cwd":%s,"hook_event_name":"%s"%s}`,
		jsonQuote(s.id), jsonQuote(s.root), event, extra), args...)
}

func (s *session) prompt() (int, string) { return s.hook("UserPromptSubmit", `,"prompt":"x"`) }
func (s *session) stop() (int, string)   { return s.hook("Stop", "") }
func (s *session) wrote(rel string) (int, string) {
	return s.hook("PostToolUse", `,"tool_name":"Write","tool_input":{"file_path":`+
		jsonQuote(filepath.Join(s.root, filepath.FromSlash(rel)))+`,"content":""}`)
}

func (s *session) run(stdin string, args ...string) (int, string) {
	s.t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, IO{
		Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr,
		Env: map[string]string{"CLAUDE_PROJECT_DIR": s.root}, Cwd: s.root,
	})
	return code, stdout.String() + stderr.String()
}

func (s *session) write(rel, content string) {
	s.t.Helper()
	mustWriteFile(s.t, filepath.Join(s.root, filepath.FromSlash(rel)), content)
}

func (s *session) mustBlock(code int, out string, wants ...string) {
	s.t.Helper()
	if code != 2 {
		s.t.Fatalf("expected BLOCK (exit 2), got exit %d:\n%s", code, out)
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			s.t.Fatalf("expected %q in:\n%s", want, out)
		}
	}
}

func (s *session) mustAllow(code int, out string) {
	s.t.Helper()
	if code != 0 || strings.Contains(out, "AGENTOMNIGUARD BLOCK") || strings.Contains(out, `"continue":false`) {
		s.t.Fatalf("expected no BLOCK/HALT, got exit %d:\n%s", code, out)
	}
}

func goModule(s *session, files map[string]string) {
	s.write("agentomniguard.yml", quietConfig)
	s.write("go.mod", "module example.com/x\n\ngo 1.21\n")
	for rel, content := range files {
		s.write(rel, content)
	}
}

func TestProjectInSubfolderOfGitRepoIsJudgedByItsOwnPaths(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	s := newSession(t, filepath.Join(repo, "backend"))
	testFile := "package x\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {\n\tif A() != 1 {\n\t\tt.Fatal(\"A\")\n\t}\n}\n"
	goModule(s, map[string]string{"a.go": "package x\n\nfunc A() int { return 1 }\n", "a_test.go": testFile})
	mustWriteFile(t, filepath.Join(repo, "other", "o.go"), "package other\n")
	s.commitAll(repo)

	s.prompt()
	s.write("a_test.go", testFile+"\n// a note\n")
	mustWriteFile(t, filepath.Join(repo, "other", "o.go"), "package other\n\nfunc (\n")
	s.mustAllow(s.stop())
	if code, out := s.run("", "check"); code != ExitOK {
		t.Fatalf("check blamed an edited test: exit %d\n%s", code, out)
	}
}

func TestCheckFullJudgesUncommittedChangesEveryTime(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n\nfunc A() int { return 1 }\n"})
	s.commitAll(s.root)
	// The change is already there the first time the command runs, as in a CI job.
	s.write("a.go", "package x\n\nfunc A() int { return undefinedVar }\n")
	for i := 1; i <= 2; i++ {
		if code, out := s.run("", "check", "--full"); code != ExitBlock || !strings.Contains(out, "undefinedVar") {
			t.Fatalf("run %d: expected a BLOCK naming undefinedVar, got exit %d\n%s", i, code, out)
		}
	}
	s.write("a.go", "package x\n\nfunc A() int { return 2 }\n")
	if code, out := s.run("", "check", "--full"); code != ExitOK {
		t.Fatalf("after the fix: exit %d\n%s", code, out)
	}
}

func TestInterruptedTurnIsStillVerified(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n", "sub/mine.go": "package sub\n"})
	s.commitAll(s.root)

	s.prompt()
	s.write("a.go", "package x\n\nfunc A() int { return undefinedVar }\n")
	s.mustAllow(s.wrote("a.go")) // compile errors are only advisory until the end of the turn
	// The user presses Esc: no Stop. They break a file of their own, then send another prompt.
	s.write("sub/mine.go", "package sub\n\nfunc M() int { return userWorkInProgress }\n")
	s.prompt()
	code, out := s.stop()
	s.mustBlock(code, out, "undefinedVar")
	if strings.Contains(out, "userWorkInProgress") {
		t.Errorf("the user's own edit was blamed on the agent:\n%s", out)
	}

	// Once a turn has been verified, later edits by the user are not the agent's.
	s.write("a.go", "package x\n\nfunc A() int { return 1 }\n")
	s.mustAllow(s.stop())
	s.write("a.go", "package x\n\nfunc A() int { return userWorkInProgress }\n")
	s.prompt()
	s.mustAllow(s.stop())
}

func TestProgressWithAnUntouchedFileNeverHalts(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n", "b.go": "package x\n"})
	s.commitAll(s.root)
	s.prompt()
	s.write("b.go", "package x\n\nfunc B() int { return 2 }\n")
	for _, n := range []int{6, 4, 2} {
		src := "package x\n"
		for i := n; i >= 1; i-- { // the errors reported first are the ones that get fixed
			src += fmt.Sprintf("\nfunc F%d() int { return undef%d }\n", i, i)
		}
		s.write("a.go", src)
		code, out := s.stop()
		s.mustBlock(code, out, fmt.Sprintf("undef%d", n), "a.go:3")
		if strings.Contains(out, `"continue":false`) || strings.Contains(out, "Stop repeating") {
			t.Fatalf("%d errors left and going down, but the loop guard fired:\n%s", n, out)
		}
	}
}

func TestTestsThatAlreadyFailedOnlyAdvise(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{
		"p/p.go": "package p\n\nfunc F() int { return 1 }\n",
		"p/p_test.go": "package p\n\nimport \"testing\"\n\n" +
			"func TestLegacy(t *testing.T) { t.Errorf(\"legacy failure\") }\n\n" +
			"func TestF(t *testing.T) {\n\tif F() != 1 {\n\t\tt.Errorf(\"F is %d\", F())\n\t}\n}\n",
	})
	s.commitAll(s.root)

	s.prompt()
	s.write("p/p.go", "package p\n\nfunc F() int { return 1 }\n\nfunc H() int { return 3 }\n")
	s.mustAllow(s.stop())

	s.prompt()
	s.write("p/p.go", "package p\n\nfunc F() int { return 2 }\n")
	code, out := s.stop()
	s.mustBlock(code, out, "1 blocking", "F is 2")

	s.write("agentomniguard.yml", quietConfig+"tests:\n  unrelatedFailures: block\n")
	s.id = "strict"
	s.prompt()
	s.write("p/p.go", "package p\n\nfunc F() int { return 1 }\n\nfunc G() int { return 4 }\n")
	code, out = s.stop()
	s.mustBlock(code, out, "legacy failure")
}

func TestSignatureChangeThatBreaksAnotherPackageBlocks(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{
		"a/a.go": "package a\n\nfunc F() int { return 1 }\n",
		"b/b.go": "package b\n\nimport \"example.com/x/a\"\n\nfunc G() int { return a.F() }\n",
	})
	s.commitAll(s.root)
	s.prompt()
	s.write("a/a.go", "package a\n\nfunc F(n int) int { return n }\n")
	code, out := s.stop()
	s.mustBlock(code, out, "not enough arguments")
}

func TestKillSwitchCreatedMidSessionIsIgnoredAndReported(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n"})
	s.commitAll(s.root)
	marker := filepath.Join(s.root, ".agentomniguard", "disabled")

	s.prompt()
	mustWriteFile(t, marker, "")
	s.write("a.go", "package x\n\nfunc (\n")
	code, out := s.wrote("a.go")
	s.mustBlock(code, out, "AOG-SUP-003", "AOG-SYN-001", ".agentomniguard/disabled")

	// A session that starts with the switch in place is really off, and leaves no state behind.
	s.id = "started-disabled"
	for _, ev := range []func() (int, string){s.prompt, func() (int, string) { return s.wrote("a.go") }, s.stop} {
		if code, out := ev(); code != 0 || out != "" {
			t.Fatalf("expected silence, got exit %d: %s", code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(s.root, ".agentomniguard", "state", s.id)); !os.IsNotExist(err) {
		t.Errorf("a disabled session must not write state (err=%v)", err)
	}
}

func TestExplicitConfigFileIsFrozenForTheSession(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n", "conf/guard.yml": quietConfig + "fastGate:\n  enabled: true\n"})
	s.commitAll(s.root)
	s.config = filepath.Join(s.root, "conf", "guard.yml")

	s.prompt()
	s.write("a.go", "package x\n\nfunc (\n")
	code, out := s.wrote("a.go")
	s.mustBlock(code, out, "AOG-SYN-001")
	s.write("conf/guard.yml", quietConfig+"fastGate:\n  enabled: false\n")
	code, out = s.wrote("a.go")
	s.mustBlock(code, out, "AOG-SYN-001", "AOG-SUP-003", "conf/guard.yml")
}

func TestGoFunctionWithoutBodyDoesNotBlock(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n"})
	s.commitAll(s.root)
	s.write("add.go", "package x\n\nfunc add(a, b int) int\n")
	s.mustAllow(s.wrote("add.go"))
}

func TestReportSettingsAreFollowed(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		s := newSession(t, t.TempDir())
		goModule(s, map[string]string{"a.go": "package x\n"})
		mustWriteFile(t, filepath.Join(s.root, "agentomniguard.yml"),
			fmt.Sprintf("report:\n  sarif: %v\nloop:\n  maxBlockedRuns: 1\ndeps:\n  osv:\n    enabled: false\nnotify:\n  sound: false\n  toast: false\n  terminalBell: %v\n", on, on))
		s.commitAll(s.root)
		s.prompt()
		s.write("a.go", "package x\n\nimport \"database/sql\"\n\nfunc Q(db *sql.DB, id string) (*sql.Rows, error) {\n"+
			"\treturn db.Query(\"SELECT * FROM t WHERE id = \" + id)\n}\n")
		_, out := s.wrote("a.go")
		if !strings.Contains(out, `"continue":false`) {
			t.Fatalf("expected a HALT:\n%s", out)
		}
		if got := strings.Contains(out, "terminalSequence"); got != on {
			t.Errorf("terminalBell %v: bell sent = %v\n%s", on, got, out)
		}
		data, _ := os.ReadFile(filepath.Join(s.root, ".agentomniguard", "reports", "last-report.sarif"))
		if got := strings.Contains(string(data), "AOG-SEC-001"); got != on {
			t.Errorf("sarif %v: report with the finding = %v", on, got)
		}
	}
}

func TestOldSessionsAreDeletedAtTheEndOfTheTurn(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n"})
	s.commitAll(s.root)
	s.prompt()
	old := filepath.Join(s.root, ".agentomniguard", "state", "old")
	mustWriteFile(t, filepath.Join(old, "history.jsonl"), "{}")
	when := time.Now().AddDate(0, 0, -8)
	for _, p := range []string{filepath.Join(old, "history.jsonl"), old} {
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	s.mustAllow(s.stop())
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("a session older than state.retentionDays is still there")
	}
}

func TestSourceFoldersNamedLikeBuildOutputAreChecked(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	const clean = "package build\n"
	goModule(s, map[string]string{"internal/build/q.go": clean})
	s.commitAll(s.root)
	s.prompt()
	s.write("internal/build/q.go", clean+"\nimport \"database/sql\"\n\nfunc Q(db *sql.DB, id string) (*sql.Rows, error) {\n"+
		"\treturn db.Query(\"SELECT * FROM t WHERE id = \" + id)\n}\n")
	code, out := s.wrote("internal/build/q.go")
	s.mustBlock(code, out, "AOG-SEC-001")
	if code, out := s.run("", "check", "internal/build"); code != ExitBlock || !strings.Contains(out, "AOG-SEC-001") {
		t.Errorf("check skipped the folder: exit %d\n%s", code, out)
	}
}
