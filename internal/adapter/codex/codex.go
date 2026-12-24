package codex

import (
	"fmt"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// Adapter implements the Codex hook protocol (PreToolUse, PostToolUse, Stop, UserPromptSubmit).
type Adapter struct{}

var (
	gates = adapter.GateResolver{
		Agent: model.AgentCodex,
		Events: map[string]model.GateKind{
			"PreToolUse":       model.GatePreEdit,
			"PostToolUse":      model.GatePostEdit,
			"Stop":             model.GateEndOfTurn,
			"UserPromptSubmit": model.GateTurnStart,
		},
	}
	renderer = adapter.HookOutputRenderer{
		Profile: adapter.OutputProfile{
			PassStdout:           "",
			BlockChannel:         adapter.BlockJSONDecision,
			BlockDecision:        "block",
			PostEditEventName:    "PostToolUse",
			SupportsTerminalBell: false,
		},
	}
)

func New() Adapter { return Adapter{} }

func (Adapter) Kind() model.AgentKind { return model.AgentCodex }

func (Adapter) Parse(payload map[string]any, ctx adapter.ParseContext) (model.HookEvent, error) {
	gate, err := gates.Resolve(payload, ctx)
	if err != nil {
		return model.HookEvent{}, err
	}
	cwd := adapter.ResolveCwd(payload, ctx)
	var toolName string
	var changes []model.FileChange
	if gate.ConcernsTools() {
		toolName, _ = adapter.TextField(payload, "tool_name")
		if toolName == "apply_patch" {
			changes, err = parseChanges(patchText(payload["tool_input"]), ctx, cwd)
			if err != nil {
				return model.HookEvent{}, err
			}
		}
	}
	lastMsg, _ := adapter.TextField(payload, "last_assistant_message")
	return model.HookEvent{
		Agent:                model.AgentCodex,
		Gate:                 gate,
		SessionID:            adapter.SessionID(payload),
		Cwd:                  cwd,
		TranscriptPath:       adapter.ResolveTranscriptPath(payload, ctx, cwd),
		ToolName:             toolName,
		Changes:              changes,
		StopHookActive:       adapter.BoolField(payload, "stop_hook_active"),
		LastAssistantMessage: lastMsg,
		ReceivedAt:           ctx.ReceivedAt,
	}, nil
}

func patchText(toolInput any) string {
	switch v := toolInput.(type) {
	case string:
		return v
	case map[string]any:
		s, _ := adapter.FirstTextField(v, "command", "patch", "input")
		return s
	default:
		return ""
	}
}

func parseChanges(patch string, ctx adapter.ParseContext, cwd string) ([]model.FileChange, error) {
	ops := ParseApplyPatch(patch)
	if len(ops) == 0 {
		return nil, nil
	}
	changes := make([]model.FileChange, 0, len(ops))
	for _, op := range ops {
		src, err := ctx.Paths.Resolve(op.Path, cwd)
		if err != nil {
			return nil, fmt.Errorf("invalid path in Codex apply_patch %q: %w", op.Path, err)
		}
		if op.Type == model.ChangeMove {
			dst, err := ctx.Paths.Resolve(op.MovedTo, cwd)
			if err != nil {
				return nil, fmt.Errorf("invalid Move to path in Codex apply_patch %q: %w", op.MovedTo, err)
			}
			changes = append(changes, model.FileChange{
				Path:      dst,
				Type:      model.ChangeMove,
				MovedFrom: src,
				Fragments: op.Fragments,
			})
		} else {
			changes = append(changes, model.FileChange{
				Path:      src,
				Type:      op.Type,
				Fragments: op.Fragments,
			})
		}
	}
	return changes, nil
}

func (Adapter) Render(gate model.GateKind, feedback model.AgentFeedback) adapter.Response {
	return renderer.Render(gate, feedback)
}

func (Adapter) RenderInternalError() adapter.Response {
	return renderer.RenderInternalError()
}
