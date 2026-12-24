package claude

import (
	"fmt"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// Adapter implements the Claude Code hook protocol (PreToolUse, PostToolUse, Stop, UserPromptSubmit).
type Adapter struct{}

var (
	gates = adapter.GateResolver{
		Agent: model.AgentClaude,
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
			BlockChannel:         adapter.BlockExit2Stderr,
			BlockDecision:        "block",
			PostEditEventName:    "PostToolUse",
			SupportsTerminalBell: true,
		},
	}
)

func New() Adapter { return Adapter{} }

func (Adapter) Kind() model.AgentKind { return model.AgentClaude }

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
		changes, err = parseChanges(payload, toolName, ctx, cwd)
		if err != nil {
			return model.HookEvent{}, err
		}
	}
	lastMsg, _ := adapter.TextField(payload, "last_assistant_message")
	return model.HookEvent{
		Agent:                model.AgentClaude,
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

func parseChanges(payload map[string]any, toolName string, ctx adapter.ParseContext, cwd string) ([]model.FileChange, error) {
	input := adapter.MapField(payload, "tool_input")
	filePath, ok := adapter.TextField(input, "file_path")
	if !ok {
		return nil, nil
	}
	resolved, err := ctx.Paths.Resolve(filePath, cwd)
	if err != nil {
		return nil, fmt.Errorf("invalid file_path in Claude payload %q: %w", filePath, err)
	}
	switch toolName {
	case "Write":
		changeType := model.ChangeUpdate
		if resp := adapter.MapField(payload, "tool_response"); resp != nil {
			if t, _ := adapter.TextField(resp, "type"); t == "create" {
				changeType = model.ChangeAdd
			}
		}
		return []model.FileChange{model.NewRewrite(resolved, changeType)}, nil
	case "Edit":
		return []model.FileChange{model.NewEdit(resolved, []model.EditFragment{parseFragment(input)})}, nil
	case "MultiEdit":
		var frags []model.EditFragment
		if edits, ok := input["edits"].([]any); ok {
			for _, raw := range edits {
				if m, ok := raw.(map[string]any); ok {
					frags = append(frags, parseFragment(m))
				}
			}
		}
		return []model.FileChange{model.NewEdit(resolved, frags)}, nil
	default:
		return nil, nil
	}
}

func parseFragment(m map[string]any) model.EditFragment {
	oldText, _ := adapter.RawTextField(m, "old_string")
	newText, _ := adapter.RawTextField(m, "new_string")
	return model.EditFragment{
		OldText:    oldText,
		NewText:    newText,
		ReplaceAll: adapter.BoolField(m, "replace_all"),
	}
}

func (Adapter) Render(gate model.GateKind, feedback model.AgentFeedback) adapter.Response {
	return renderer.Render(gate, feedback)
}

func (Adapter) RenderInternalError() adapter.Response {
	return renderer.RenderInternalError()
}
