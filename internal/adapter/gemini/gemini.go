package gemini

import (
	"fmt"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// Adapter implements the Gemini CLI hook protocol (BeforeTool, AfterTool, AfterAgent, BeforeAgent).
// Gemini requires valid single-line JSON on stdout and exit code 0 on every response.
type Adapter struct{}

var (
	gates = adapter.GateResolver{
		Agent: model.AgentGemini,
		Events: map[string]model.GateKind{
			"BeforeTool":  model.GatePreEdit,
			"AfterTool":   model.GatePostEdit,
			"AfterAgent":  model.GateEndOfTurn,
			"BeforeAgent": model.GateTurnStart,
		},
	}
	renderer = adapter.HookOutputRenderer{
		Profile: adapter.OutputProfile{
			PassStdout:           "{}",
			BlockChannel:         adapter.BlockJSONDecision,
			BlockDecision:        "deny",
			PostEditEventName:    "AfterTool",
			SupportsTerminalBell: false,
		},
	}
)

func New() Adapter { return Adapter{} }

func (Adapter) Kind() model.AgentKind { return model.AgentGemini }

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
	lastMsg, _ := adapter.TextField(payload, "prompt_response")
	return model.HookEvent{
		Agent:                model.AgentGemini,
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
	if resp := adapter.MapField(payload, "tool_response"); adapter.HasNonNull(resp, "error") {
		return nil, nil
	}
	input := adapter.MapField(payload, "tool_input")
	filePath, ok := adapter.FirstTextField(input, "file_path", "absolute_path", "path")
	if !ok {
		return nil, nil
	}
	resolved, err := ctx.Paths.Resolve(filePath, cwd)
	if err != nil {
		return nil, fmt.Errorf("invalid file path in Gemini payload %q: %w", filePath, err)
	}
	switch toolName {
	case "write_file":
		return []model.FileChange{model.NewRewrite(resolved, model.ChangeUpdate)}, nil
	case "replace":
		oldText, _ := adapter.RawTextField(input, "old_string")
		newText, _ := adapter.RawTextField(input, "new_string")
		return []model.FileChange{
			model.NewEdit(resolved, []model.EditFragment{{OldText: oldText, NewText: newText}}),
		}, nil
	default:
		return nil, nil
	}
}

func (Adapter) Render(gate model.GateKind, feedback model.AgentFeedback) adapter.Response {
	return renderer.Render(gate, feedback)
}

func (Adapter) RenderInternalError() adapter.Response {
	return renderer.RenderInternalError()
}
