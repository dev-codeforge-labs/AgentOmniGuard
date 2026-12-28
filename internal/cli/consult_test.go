package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// asCLI makes the test binary behave as agentomniguard, which starts itself for the consultations,
// or as the CLI of the second model.
const asCLI = "AOG_TEST_AS_CLI"

func TestMain(m *testing.M) {
	if os.Getenv(asCLI) != "" && len(os.Args) > 1 {
		if os.Args[1] == "second-model" {
			os.Exit(secondModel(os.Args[2]))
		}
		os.Exit(Run(os.Args[1:], DefaultIO()))
	}
	os.Exit(m.Run())
}

func secondModel(behavior string) int {
	question, _ := io.ReadAll(os.Stdin)
	if behavior == "fail" || os.Getenv(state.DisableEnvVar) != "1" || !strings.Contains(string(question), "AOG-SEC-001") {
		return 1
	}
	fmt.Println("### Solution\nUse a placeholder.")
	return 0
}

// stuckSession repeats the same blocked edit until the second opinion is requested.
func stuckSession(t *testing.T, behavior string) (s *session, again func() (int, string)) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil || strings.Contains(exe, " ") {
		t.Skip("the test binary cannot be used as a consultation command")
	}
	t.Setenv(asCLI, "1")
	s = newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n"})
	s.write("agentomniguard.yml", quietConfig+"consult:\n  enabled: true\n  order: [gemini]\n  commands:\n    gemini: '"+
		exe+" second-model "+behavior+"'\n")
	s.commitAll(s.root)
	s.prompt()

	attempt := 0
	again = func() (int, string) {
		attempt++
		s.write("a.go", fmt.Sprintf("package x\n\nimport \"database/sql\"\n\nfunc Q(db *sql.DB, id string) (*sql.Rows, error) {\n"+
			"\treturn db.Query(\"SELECT * FROM t WHERE id = \" + id)\n}\n// %d\n", attempt))
		return s.wrote("a.go")
	}
	for attempt < 6 {
		code, out := again()
		s.mustBlock(code, out, "AOG-SEC-001")
		if strings.Contains(out, "second opinion has been requested") {
			return s, again
		}
	}
	t.Fatal("no second opinion was requested")
	return nil, nil
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if done() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestStuckAgentReceivesTheSecondOpinion(t *testing.T) {
	s, again := stuckSession(t, "answer")
	handoffs := filepath.Join(s.root, ".agentomniguard", "handoff")
	waitFor(t, "the answer", func() bool {
		_, err := os.Stat(filepath.Join(handoffs, "SOLUTION-s1.md"))
		_, locked := os.Stat(filepath.Join(s.root, ".agentomniguard", "state", "s1", "consult.lock"))
		return err == nil && os.IsNotExist(locked)
	})
	code, out := again()
	s.mustBlock(code, out, "Use a placeholder.")
	if _, err := os.Stat(filepath.Join(s.root, "AI_HANDOFF_CONTEXT.md")); err == nil {
		t.Error("the session was not halted, so there is nothing to hand over to a person")
	}
}

func TestFailedConsultationHaltsInsteadOfWaiting(t *testing.T) {
	s, again := stuckSession(t, "fail")
	waitFor(t, "the failure", func() bool {
		data, _ := os.ReadFile(filepath.Join(s.root, ".agentomniguard", "state", "s1", "escalation.json"))
		return strings.Contains(string(data), "FAILED")
	})
	if _, out := again(); !strings.Contains(out, `"continue":false`) || !strings.Contains(out, "consultation-failed") {
		t.Fatalf("expected a HALT because of the failed consultation, got:\n%s", out)
	}
}
