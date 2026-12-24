package adapter

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// BlockChannel defines how a BLOCK verdict is delivered to the agent.
type BlockChannel int

const (
	// BlockExit2Stderr writes the report to stderr and exits with code 2 (Claude Code).
	BlockExit2Stderr BlockChannel = iota
	// BlockJSONDecision writes {"decision":..., "reason":...} to stdout and exits 0 (Gemini, Codex).
	BlockJSONDecision
)

// OutputProfile captures the small set of wire-protocol differences across agents.
type OutputProfile struct {
	PassStdout           string // "" or "{}"
	BlockChannel         BlockChannel
	BlockDecision        string // "deny" or "block"
	PostEditEventName    string // "PostToolUse" or "AfterTool"
	SupportsTerminalBell bool
}

// HookOutputRenderer serializes AgentFeedback using canonical JSON key order:
// continue, stopReason, decision, reason, systemMessage, terminalSequence, hookSpecificOutput.
type HookOutputRenderer struct {
	Profile OutputProfile
}

type hookSpecificOutput struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext"`
}

type outputEnvelope struct {
	Continue           *bool               `json:"continue,omitempty"`
	StopReason         string              `json:"stopReason,omitempty"`
	Decision           string              `json:"decision,omitempty"`
	Reason             string              `json:"reason,omitempty"`
	SystemMessage      string              `json:"systemMessage,omitempty"`
	TerminalSequence   string              `json:"terminalSequence,omitempty"`
	HookSpecificOutput *hookSpecificOutput `json:"hookSpecificOutput,omitempty"`
}

func (e outputEnvelope) isEmpty() bool {
	return e.Continue == nil &&
		e.StopReason == "" &&
		e.Decision == "" &&
		e.Reason == "" &&
		e.SystemMessage == "" &&
		e.TerminalSequence == "" &&
		e.HookSpecificOutput == nil
}

// Render turns gate + feedback into the agent's exact wire Response.
func (r HookOutputRenderer) Render(gate model.GateKind, feedback model.AgentFeedback) Response {
	if gate == model.GatePreEdit || gate == model.GateTurnStart {
		return r.pass()
	}
	notices := joinNotices(feedback.UserNotices)
	if feedback.Verdict == model.VerdictPass {
		if notices == "" {
			return r.pass()
		}
		return Response{Stdout: marshalEnvelope(outputEnvelope{SystemMessage: notices})}
	}

	var bell string
	if r.Profile.SupportsTerminalBell && feedback.RingBell {
		bell = "\u0007"
	}

	switch feedback.Verdict {
	case model.VerdictHalt:
		cont := false
		return Response{
			Stdout: marshalEnvelope(outputEnvelope{
				Continue:         &cont,
				StopReason:       feedback.HaltMessage,
				SystemMessage:    concatNonBlank(feedback.HaltMessage, notices),
				TerminalSequence: bell,
			}),
		}

	case model.VerdictBlock:
		env := outputEnvelope{
			SystemMessage:    notices,
			TerminalSequence: bell,
		}
		if r.Profile.BlockChannel == BlockExit2Stderr {
			var stdout string
			if !env.isEmpty() {
				stdout = marshalEnvelope(env)
			}
			return Response{
				Stdout:   stdout,
				Stderr:   withNewline(feedback.Report),
				ExitCode: 2,
			}
		}
		env.Decision = r.Profile.BlockDecision
		env.Reason = feedback.Report
		return Response{Stdout: marshalEnvelope(env)}

	case model.VerdictAdvise:
		env := outputEnvelope{TerminalSequence: bell}
		if gate == model.GatePostEdit {
			env.SystemMessage = notices
			env.HookSpecificOutput = &hookSpecificOutput{
				HookEventName:     r.Profile.PostEditEventName,
				AdditionalContext: feedback.Report,
			}
		} else {
			env.SystemMessage = concatNonBlank(feedback.EffectiveSummary(), notices)
		}
		return Response{Stdout: marshalEnvelope(env)}

	default:
		return r.pass()
	}
}

// RenderInternalError emits a fail-open exit-0 response notifying the user.
func (r HookOutputRenderer) RenderInternalError() Response {
	return Response{
		Stdout: marshalEnvelope(outputEnvelope{SystemMessage: InternalErrorMessage}),
	}
}

func (r HookOutputRenderer) pass() Response {
	if r.Profile.PassStdout == "" {
		return Response{}
	}
	return Response{Stdout: withNewline(r.Profile.PassStdout)}
}

func joinNotices(items []string) string {
	var clean []string
	for _, item := range items {
		if t := strings.TrimSpace(item); t != "" {
			clean = append(clean, t)
		}
	}
	return strings.Join(clean, "\n")
}

func concatNonBlank(a, b string) string {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	switch {
	case a != "" && b != "":
		return a + "\n" + b
	case a != "":
		return a
	default:
		return b
	}
}

func withNewline(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

func marshalEnvelope(env outputEnvelope) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		panic("failed to serialize hook output envelope: " + err.Error())
	}
	return buf.String()
}
