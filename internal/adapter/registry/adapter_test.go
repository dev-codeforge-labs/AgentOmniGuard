package registry_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter/codex"
	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter/registry"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestPathNormalizerMSYSAndRelative(t *testing.T) {
	win := adapter.PathNormalizer{Windows: true}
	if got := win.ToNativeString("/c/work/app/Main.java"); got != "C:/work/app/Main.java" {
		t.Errorf("MSYS path = %q, want C:/work/app/Main.java", got)
	}
	if got := win.ToNativeString("/cygdrive/d/repo/file.go"); got != "D:/repo/file.go" {
		t.Errorf("Cygwin path = %q, want D:/repo/file.go", got)
	}

	unix := adapter.PathNormalizer{Windows: false}
	if got := unix.ToNativeString("/c/work/app"); got != "/c/work/app" {
		t.Errorf("Unix should not convert MSYS paths: got %q", got)
	}
}

func TestReadPayloadStripsBOMAndRejectsNonObject(t *testing.T) {
	bom := "\xEF\xBB\xBF{\"hook_event_name\":\"Stop\"}"
	obj, _, err := adapter.ReadPayload(strings.NewReader(bom), time.Second)
	if err != nil {
		t.Fatalf("ReadPayload BOM: %v", err)
	}
	if got, _ := adapter.TextField(obj, "hook_event_name"); got != "Stop" {
		t.Errorf("hook_event_name = %q, want Stop", got)
	}

	if _, _, err := adapter.ReadPayload(strings.NewReader("[1,2,3]"), time.Second); err == nil {
		t.Error("expected error for JSON array payload")
	}
}

func TestDetectAgent(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		env     map[string]string
		want    model.AgentKind
		ok      bool
	}{
		{
			name:    "codex apply_patch",
			payload: map[string]any{"hook_event_name": "PostToolUse", "tool_name": "apply_patch"},
			want:    model.AgentCodex,
			ok:      true,
		},
		{
			name:    "codex stop with model",
			payload: map[string]any{"hook_event_name": "Stop", "model": "gpt-5-codex"},
			want:    model.AgentCodex,
			ok:      true,
		},
		{
			name:    "claude post tool use",
			payload: map[string]any{"hook_event_name": "PostToolUse", "tool_use_id": "tu_1"},
			want:    model.AgentClaude,
			ok:      true,
		},
		{
			name:    "gemini after tool",
			payload: map[string]any{"hook_event_name": "AfterTool", "tool_name": "replace"},
			want:    model.AgentGemini,
			ok:      true,
		},
		{
			name:    "gemini before agent (turn start)",
			payload: map[string]any{"hook_event_name": "BeforeAgent"},
			want:    model.AgentGemini,
			ok:      true,
		},
		{
			name:    "antigravity stop",
			payload: map[string]any{"hookEventName": "Stop", "conversationId": "c", "modelName": "gemini-4"},
			want:    model.AgentAntigravity,
			ok:      true,
		},
		{
			name:    "env fallback claude",
			payload: map[string]any{},
			env:     map[string]string{"CLAUDE_PROJECT_DIR": "/repo"},
			want:    model.AgentClaude,
			ok:      true,
		},
		{
			name:    "unknown",
			payload: map[string]any{},
			ok:      false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := adapter.DetectAgent(tc.payload, tc.env)
			if ok != tc.ok || got != tc.want {
				t.Errorf("DetectAgent() = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestClaudeParseAndRenderContracts(t *testing.T) {
	a, err := registry.ForKind(model.AgentClaude)
	if err != nil {
		t.Fatal(err)
	}
	ctx := adapter.ParseContext{
		FallbackCwd: "/repo",
		ReceivedAt:  time.Unix(1700000000, 0),
		Paths:       adapter.PathNormalizer{Windows: false},
	}

	ev, err := a.Parse(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "sess-1",
		"cwd":             "/repo",
		"tool_name":       "Edit",
		"tool_input": map[string]any{
			"file_path":   "src/Main.java",
			"old_string":  "a()",
			"new_string":  "b()",
			"replace_all": false,
		},
	}, ctx)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ev.Gate != model.GatePostEdit || len(ev.Changes) != 1 || ev.Changes[0].Type != model.ChangeUpdate {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if len(ev.Changes[0].Fragments) != 1 || ev.Changes[0].Fragments[0].NewText != "b()" {
		t.Fatalf("unexpected fragments: %+v", ev.Changes[0].Fragments)
	}

	// PASS on Claude = empty stdout, exit 0
	passResp := a.Render(model.GatePostEdit, model.PassFeedback())
	if passResp.ExitCode != 0 || passResp.Stdout != "" || passResp.Stderr != "" {
		t.Errorf("Claude PASS = %+v, want silent exit 0", passResp)
	}

	// BLOCK on Claude = exit 2, report on stderr, notices + bell on stdout JSON
	blockResp := a.Render(model.GatePostEdit, model.AgentFeedback{
		Verdict:     model.VerdictBlock,
		Report:      "BLOCKED: SQL concat <x>",
		UserNotices: []string{"Suppression added"},
		RingBell:    true,
	})
	if blockResp.ExitCode != 2 {
		t.Errorf("Claude BLOCK exit = %d, want 2", blockResp.ExitCode)
	}
	if blockResp.Stderr != "BLOCKED: SQL concat <x>\n" {
		t.Errorf("Claude BLOCK stderr = %q", blockResp.Stderr)
	}
	if !strings.Contains(blockResp.Stdout, `"systemMessage":"Suppression added"`) || !strings.Contains(blockResp.Stdout, `"terminalSequence":"\u0007"`) {
		t.Errorf("Claude BLOCK stdout = %q", blockResp.Stdout)
	}

	// TURN_START always silent PASS
	turnResp := a.Render(model.GateTurnStart, model.AgentFeedback{Verdict: model.VerdictBlock, Report: "ignored"})
	if turnResp.ExitCode != 0 || turnResp.Stdout != "" {
		t.Errorf("Claude TURN_START = %+v, want silent", turnResp)
	}
}

func TestGeminiParseAndRenderContracts(t *testing.T) {
	a, _ := registry.ForKind(model.AgentGemini)
	ctx := adapter.ParseContext{
		FallbackCwd: "/repo",
		ReceivedAt:  time.Unix(1700000000, 0),
		Paths:       adapter.PathNormalizer{Windows: false},
	}

	// Failed tool call yields no changes
	ev, err := a.Parse(map[string]any{
		"hook_event_name": "AfterTool",
		"tool_name":       "write_file",
		"tool_input":      map[string]any{"file_path": "a.go"},
		"tool_response":   map[string]any{"error": "permission denied"},
	}, ctx)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(ev.Changes) != 0 {
		t.Errorf("expected 0 changes on failed tool_response, got %+v", ev.Changes)
	}

	// PASS on Gemini = "{}\n", exit 0
	passResp := a.Render(model.GatePostEdit, model.PassFeedback())
	if passResp.ExitCode != 0 || passResp.Stdout != "{}\n" {
		t.Errorf("Gemini PASS = %+v, want {}\\n", passResp)
	}

	// BLOCK on Gemini = exit 0 + decision:"deny"
	blockResp := a.Render(model.GateEndOfTurn, model.AgentFeedback{
		Verdict: model.VerdictBlock,
		Report:  "Fix <A>",
	})
	if blockResp.ExitCode != 0 || blockResp.Stderr != "" {
		t.Errorf("Gemini BLOCK exit/stderr = %d/%q, want 0/empty", blockResp.ExitCode, blockResp.Stderr)
	}
	want := "{\"decision\":\"deny\",\"reason\":\"Fix <A>\"}\n"
	if blockResp.Stdout != want {
		t.Errorf("Gemini BLOCK stdout = %q, want %q", blockResp.Stdout, want)
	}
}

func TestCodexApplyPatchParserAndRenderContracts(t *testing.T) {
	patch := strings.Join([]string{
		"*** Begin Patch",
		"*** Add File: src/New.go",
		"+package main",
		"*** Update File: src/Old.go",
		"*** Move to: src/Moved.go",
		"@@ func foo()",
		" ctx",
		"-oldLine()",
		"+newLine()",
		"*** Delete File: src/Dead.go",
		"*** End Patch",
	}, "\n")

	ops := codex.ParseApplyPatch(patch)
	if len(ops) != 3 {
		t.Fatalf("len(ops) = %d, want 3: %+v", len(ops), ops)
	}
	if ops[0].Type != model.ChangeAdd || ops[0].Path != "src/New.go" {
		t.Errorf("op[0] = %+v", ops[0])
	}
	if ops[1].Type != model.ChangeMove || ops[1].Path != "src/Old.go" || ops[1].MovedTo != "src/Moved.go" {
		t.Errorf("op[1] = %+v", ops[1])
	}
	if len(ops[1].Fragments) != 1 || ops[1].Fragments[0].OldText != "ctx\noldLine()" || ops[1].Fragments[0].NewText != "ctx\nnewLine()" {
		t.Errorf("op[1] fragments = %+v", ops[1].Fragments)
	}
	if ops[2].Type != model.ChangeDelete || ops[2].Path != "src/Dead.go" {
		t.Errorf("op[2] = %+v", ops[2])
	}

	// Render HALT canonical key order
	a, _ := registry.ForKind(model.AgentCodex)
	haltResp := a.Render(model.GateEndOfTurn, model.AgentFeedback{
		Verdict:     model.VerdictHalt,
		HaltMessage: "Agent stuck",
	})
	if haltResp.ExitCode != 0 {
		t.Errorf("Codex HALT exit = %d, want 0", haltResp.ExitCode)
	}
	want := "{\"continue\":false,\"stopReason\":\"Agent stuck\",\"systemMessage\":\"Agent stuck\"}\n"
	if haltResp.Stdout != want {
		t.Errorf("Codex HALT stdout = %q, want %q", haltResp.Stdout, want)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(haltResp.Stdout), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
}
