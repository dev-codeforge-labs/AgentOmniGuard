// Package antigravity implements the hooks of Google Antigravity: the app, the IDE and the agy CLI.
package antigravity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// Adapter implements https://antigravity.google/docs/hooks. Every answer is JSON with exit code 0:
// Antigravity ignores the hooks that end in any other way.
type Adapter struct{}

var gates = adapter.GateResolver{
	Agent: model.AgentAntigravity,
	Events: map[string]model.GateKind{
		"PreToolUse":    model.GatePreEdit,
		"PostToolUse":   model.GatePostEdit,
		"Stop":          model.GateEndOfTurn,
		"PreInvocation": model.GateTurnStart,
	},
}

// cannotContinue holds the reasons to stop after which the agent must not be told to go on: the
// person canceled the turn, or another one would hit the same limit. The turn stays open, so the
// next one verifies its edits.
var cannotContinue = map[string]bool{
	"ERROR":                     true,
	"USER_CANCELED":             true,
	"MAX_INVOCATIONS":           true,
	"MAX_FORCED_INVOCATIONS":    true,
	"MAX_TOKEN_BUDGET_EXCEEDED": true,
}

func New() Adapter { return Adapter{} }

func (Adapter) Kind() model.AgentKind { return model.AgentAntigravity }

func (Adapter) Parse(payload map[string]any, ctx adapter.ParseContext) (model.HookEvent, error) {
	gate, err := gates.Resolve(payload, ctx)
	if err != nil {
		return model.HookEvent{}, err
	}
	if !gate.ConcernsTools() {
		if err := ignored(payload, gate); err != nil {
			return model.HookEvent{}, err
		}
	}
	cwd := adapter.ResolveCwd(payload, ctx)
	event := model.HookEvent{
		Agent:          model.AgentAntigravity,
		Gate:           gate,
		SessionID:      adapter.SessionID(payload),
		Cwd:            cwd,
		TranscriptPath: adapter.ResolveTranscriptPath(payload, ctx, cwd),
		StopHookActive: adapter.BoolField(payload, "continuationActive"),
		ReceivedAt:     ctx.ReceivedAt,
	}
	if gate.ConcernsTools() {
		call := adapter.MapField(payload, "toolCall")
		event.ToolName, _ = adapter.TextField(call, "name")
		event.ToolResult, _ = adapter.RawTextField(payload, "result")
		if _, failed := adapter.TextField(payload, "error"); !failed {
			event.Changes, err = parseChanges(event.ToolName, adapter.MapField(call, "args"), ctx, cwd)
		}
	}
	return event, err
}

// ignored tells apart the events that neither start nor end a turn of the user.
func ignored(payload map[string]any, gate model.GateKind) error {
	// A subagent shares the session of the conversation that started it, whose end verifies the
	// edits of both.
	id, _ := adapter.TextField(payload, "conversationId")
	if root, ok := adapter.TextField(payload, "rootConversationId"); ok && root != id {
		return fmt.Errorf("%w: %s of a subagent", adapter.ErrIgnored, gate)
	}
	if gate == model.GateTurnStart {
		// It counts the calls to the model since the user's message, also after a Stop hook.
		if n, _ := payload["invocationNum"].(float64); n > 0 {
			return fmt.Errorf("%w: the turn had already started", adapter.ErrIgnored)
		}
		return nil
	}
	if reason, _ := adapter.TextField(payload, "terminationReason"); cannotContinue[reason] {
		return fmt.Errorf("%w: the turn ended with %s", adapter.ErrIgnored, reason)
	}
	return nil
}

func parseChanges(tool string, args map[string]any, ctx adapter.ParseContext, cwd string) ([]model.FileChange, error) {
	if tool != "write_file" && tool != "edit_file" {
		return nil, nil
	}
	raw, ok := adapter.TextField(args, "Path")
	if !ok {
		return nil, nil
	}
	path, err := ctx.Paths.Resolve(raw, cwd)
	if err != nil {
		return nil, fmt.Errorf("invalid file path in Antigravity payload %q: %w", raw, err)
	}
	if tool == "write_file" {
		return []model.FileChange{model.NewRewrite(path, model.ChangeUpdate)}, nil
	}
	oldText, _ := adapter.RawTextField(args, "Target")
	newText, _ := adapter.RawTextField(args, "Replacement")
	return []model.FileChange{model.NewEdit(path, []model.EditFragment{{OldText: oldText, NewText: newText}})}, nil
}

type systemMessage struct {
	Text string `json:"systemMessage"`
}

type step struct {
	SystemMessage systemMessage `json:"systemMessage"`
}

type output struct {
	Decision        string `json:"decision,omitempty"`
	Reason          string `json:"reason,omitempty"`
	OverwriteResult string `json:"overwriteResult,omitempty"`
	InjectSteps     []step `json:"injectSteps,omitempty"`
}

// Render uses what each event offers. After an edit a hook can only replace the result of the tool,
// so the report goes after the original one. No event shows text to the user without the agent:
// what they must know waits for the start of the next turn (see adapter.KeepsNoticesForNextTurn).
func (Adapter) Render(gate model.GateKind, feedback model.AgentFeedback) adapter.Response {
	var out output
	switch gate {
	case model.GateTurnStart:
		if text := strings.TrimSpace(strings.Join(feedback.UserNotices, "\n")); text != "" {
			out.InjectSteps = []step{{systemMessage{
				"AgentOmniGuard has a message for the user about your previous turn. Begin your answer by telling them, without changing its meaning:\n" + text}}}
		}
	case model.GatePostEdit:
		text := feedback.Report
		if feedback.Verdict == model.VerdictHalt {
			text = feedback.HaltMessage + "\nStop now: do not edit anything else, and tell the user this."
		}
		if feedback.Verdict != model.VerdictPass && strings.TrimSpace(text) != "" {
			out.OverwriteResult = strings.TrimSpace(feedback.ToolResult + "\n\n" + text)
		}
	case model.GateEndOfTurn:
		if feedback.Verdict == model.VerdictBlock {
			out.Decision, out.Reason = "continue", feedback.Report
		}
	}
	return respond(out)
}

func (Adapter) RenderInternalError() adapter.Response { return respond(output{}) }

func respond(out output) adapter.Response {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return adapter.Response{Stdout: "{}\n"}
	}
	return adapter.Response{Stdout: buf.String()}
}
