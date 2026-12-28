package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// agy runs a hook the way Antigravity does: in .agents and with the project only in the payload.
func (s *session) agy(event, fields string) string {
	s.t.Helper()
	root := jsonQuote(s.root)
	var stdout, stderr bytes.Buffer
	code := Run([]string{"hook", "--agent", "antigravity"}, IO{
		Stdin: strings.NewReader(`{"hookEventName":"` + event + `","conversationId":"c1","rootConversationId":"c1","cwd":` + root +
			`,"workspacePaths":[` + root + `]` + fields + `}`),
		Stdout: &stdout, Stderr: &stderr,
		Env: map[string]string{"CLAUDE_PROJECT_DIR": s.t.TempDir()}, // agy was started by another agent
		Cwd: filepath.Join(s.root, ".agents"),
	})
	if code != 0 || stderr.Len() > 0 {
		s.t.Fatalf("%s: exit %d, %s", event, code, stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

func TestAntigravitySession(t *testing.T) {
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n\nfunc F() int { return 1 }\n"})
	s.write("agentomniguard.yml", quietConfig)
	s.write(".agents/hooks.json", "{}")
	s.commitAll(s.root)
	const start, end = `,"invocationNum":0`, `,"terminationReason":"NO_TOOL_CALL","fullyIdle":true`
	wrote := func(rel string) string {
		return s.agy("PostToolUse", `,"result":"Created file.","error":"","toolCall":{"name":"write_file","args":{"Path":`+
			jsonQuote(filepath.Join(s.root, rel))+`}}`)
	}

	if out := s.agy("PreInvocation", start); out != "{}" {
		t.Fatalf("start of the turn: %s", out)
	}
	s.write("q.go", "package x\n\nimport \"database/sql\"\n\nfunc Q(db *sql.DB, id string) (*sql.Rows, error) {\n\treturn db.Query(\"SELECT * FROM t WHERE id = \" + id)\n}\n")
	if out := wrote("q.go"); !strings.HasPrefix(out, `{"overwriteResult":"Created file.\n\n`) || !strings.Contains(out, "AOG-SEC-001") {
		t.Fatalf("the edit must be blocked: %s", out)
	}
	s.write("q.go", "package x\n")
	if out := wrote("q.go"); out != "{}" {
		t.Fatalf("the repaired edit must pass: %s", out)
	}

	// Broken from the shell, which no edit hook sees.
	s.write("a.go", "package x\n\nfunc F() int { return missing }\n")
	if out := s.agy("PreInvocation", `,"invocationNum":4`); out != "{}" { // must not count as the user's work
		t.Fatalf("a later call to the model: %s", out)
	}
	if out := s.agy("Stop", `,"terminationReason":"USER_CANCELED"`); out != "{}" {
		t.Fatalf("a canceled turn must not go on: %s", out)
	}
	if out := s.agy("Stop", end); !strings.HasPrefix(out, `{"decision":"continue","reason":"`) || !strings.Contains(out, "a.go") {
		t.Fatalf("the end must be blocked: %s", out)
	}
	s.write("a.go", "package x\n\nfunc F() int { return 2 }\n")
	if out := s.agy("Stop", end+`,"continuationActive":true`); out != "{}" {
		t.Fatalf("the repaired turn must end: %s", out)
	}
}

// Antigravity shows nothing when a turn ends, so the next one starts with what was left unsaid.
func TestAntigravityTellsNoticesInTheNextTurn(t *testing.T) {
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n"})
	s.write("agentomniguard.yml", quietConfig+"fullGate:\n  budgetSeconds: -1\n")
	s.commitAll(s.root)
	s.agy("PreInvocation", `,"invocationNum":0`)
	s.write("a.go", "package x\n\nfunc F() {}\n")
	if out := s.agy("Stop", `,"terminationReason":"NO_TOOL_CALL"`); out != "{}" {
		t.Fatalf("end: %s", out)
	}
	if out := s.agy("PreInvocation", `,"invocationNum":0`); !strings.Contains(out, "injectSteps") || !strings.Contains(out, "ignoring your configuration") {
		t.Errorf("the notice was lost: %s", out)
	}
	if out := s.agy("PreInvocation", `,"invocationNum":0`); out != "{}" {
		t.Errorf("the notice was repeated: %s", out)
	}
}
