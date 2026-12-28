package antigravity

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// payload has the fields that agy 1.6.4 sends with every event, plus the given ones.
func payload(t *testing.T, event, fields string) map[string]any {
	t.Helper()
	var p map[string]any
	raw := `{"hookEventName":"` + event + `","cwd":"/repo","workspacePaths":["/repo"],"conversationId":"c1",
		"rootConversationId":"c1","modelName":"gemini-4-neon-high","lastUserInput":"x",
		"transcriptPath":"/home/.gemini/antigravity-cli/brain/c1/transcript_full.jsonl"` + fields + `}`
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func ctx() adapter.ParseContext {
	// The hook process runs in .agents, not in the project.
	return adapter.ParseContext{FallbackCwd: "/repo/.agents", Paths: adapter.PathNormalizer{}}
}

func TestParseEdits(t *testing.T) {
	path := filepath.Clean("/repo/a.go")
	ev, err := New().Parse(payload(t, "PostToolUse", `,"stepIdx":5,"error":"","result":"Made 1 replacement.",
		"toolCall":{"id":"1","name":"edit_file","args":{"Path":"/repo/a.go","Target":"two","Replacement":"beta"}}`), ctx())
	if err != nil || ev.Gate != model.GatePostEdit || ev.SessionID != "c1" || ev.ToolResult != "Made 1 replacement." || ev.TranscriptPath == "" {
		t.Fatalf("got %+v, %v", ev, err)
	}
	if len(ev.Changes) != 1 || ev.Changes[0].Path != path || len(ev.Changes[0].Fragments) != 1 ||
		ev.Changes[0].Fragments[0] != (model.EditFragment{OldText: "two", NewText: "beta"}) {
		t.Errorf("changes = %+v", ev.Changes)
	}
	ev, err = New().Parse(payload(t, "PostToolUse", `,"toolCall":{"name":"write_file","args":{"Path":"a.go","Content":"x","Overwrite":true}}`), ctx())
	if err != nil || len(ev.Changes) != 1 || ev.Changes[0].Path != path || len(ev.Changes[0].Fragments) != 0 {
		t.Errorf("write_file: %+v, %v", ev, err)
	}
	ev, err = New().Parse(payload(t, "PostToolUse", `,"error":"target not found","toolCall":{"name":"edit_file","args":{"Path":"a.go"}}`), ctx())
	if err != nil || len(ev.Changes) != 0 {
		t.Errorf("a failed edit changes nothing: %+v, %v", ev, err)
	}
}

func TestOnlyTheTurnOfTheUserStartsAndEnds(t *testing.T) {
	const sub = `,"conversationId":"c2"`
	for _, c := range []struct {
		name, event, fields string
		ignored             bool
	}{
		{"first call", "PreInvocation", `,"invocationNum":0`, false},
		{"later call", "PreInvocation", `,"invocationNum":3`, true},
		{"subagent starts", "PreInvocation", `,"invocationNum":0` + sub, true},
		{"end", "Stop", `,"terminationReason":"NO_TOOL_CALL","fullyIdle":true`, false},
		{"end with a server running", "Stop", `,"terminationReason":"NO_TOOL_CALL","fullyIdle":false`, false},
		{"subagent ends", "Stop", `,"terminationReason":"NO_TOOL_CALL"` + sub, true},
		{"canceled", "Stop", `,"terminationReason":"USER_CANCELED"`, true},
		{"quota used up", "Stop", `,"terminationReason":"ERROR"`, true},
	} {
		_, err := New().Parse(payload(t, c.event, c.fields), ctx())
		if errors.Is(err, adapter.ErrIgnored) != c.ignored || (err != nil && !c.ignored) {
			t.Errorf("%s: %v, want ignored = %v", c.name, err, c.ignored)
		}
	}
	ev, err := New().Parse(payload(t, "PostToolUse", sub+`,"toolCall":{"name":"write_file","args":{"Path":"a.go"}}`), ctx())
	if err != nil || ev.SessionID != "c1" || len(ev.Changes) != 1 {
		t.Errorf("the edit of a subagent belongs to the main session: %+v, %v", ev, err)
	}
}

func TestRender(t *testing.T) {
	block := model.AgentFeedback{Verdict: model.VerdictBlock, Report: "Fix <A>", ToolResult: "Created file."}
	halt := model.AgentFeedback{Verdict: model.VerdictHalt, HaltMessage: "Stuck.", Report: "r", ToolResult: "ok"}
	pass := model.PassFeedback("not verified")
	for _, c := range []struct {
		name     string
		gate     model.GateKind
		feedback model.AgentFeedback
		want     string
	}{
		{"edit passes", model.GatePostEdit, pass, `{}`},
		{"edit blocked", model.GatePostEdit, block, `{"overwriteResult":"Created file.\n\nFix <A>"}`},
		{"end passes", model.GateEndOfTurn, pass, `{}`},
		{"end blocked", model.GateEndOfTurn, block, `{"decision":"continue","reason":"Fix <A>"}`},
		{"halt lets it stop", model.GateEndOfTurn, halt, `{}`},
		{"before an edit", model.GatePreEdit, block, `{}`},
		{"turn starts", model.GateTurnStart, model.PassFeedback(), `{}`},
	} {
		if got := New().Render(c.gate, c.feedback); got.Stdout != c.want+"\n" || got.ExitCode != 0 || got.Stderr != "" {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
	if got := New().Render(model.GatePostEdit, halt).Stdout; !strings.Contains(got, `ok\n\nStuck.\nStop now`) {
		t.Errorf("halt after an edit: %s", got)
	}
	if got := New().Render(model.GateTurnStart, pass).Stdout; !strings.HasPrefix(got, `{"injectSteps":[{"systemMessage":{"systemMessage":"`) || !strings.Contains(got, "not verified") {
		t.Errorf("notice of the previous turn: %s", got)
	}
}
