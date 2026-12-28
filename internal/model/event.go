package model

import (
	"strings"
	"time"
)

// UnknownSession is used when an agent payload omits session_id.
const UnknownSession = "unknown"

// EditFragment describes a single in-file replacement applied by an edit tool
// (Claude Edit/MultiEdit, Gemini replace, or a Codex apply_patch hunk).
type EditFragment struct {
	OldText    string
	NewText    string
	ReplaceAll bool
}

// FileChange describes one file touched by an agent's tool call.
type FileChange struct {
	Path      string         // absolute, normalized path (after the change)
	Type      ChangeType     // ADD, UPDATE, DELETE, MOVE
	MovedFrom string         // non-empty only for MOVE
	Fragments []EditFragment // replacements applied in order; empty for whole-file writes/DELETE
}

// NewRewrite creates a whole-file ADD or UPDATE change without fragments.
func NewRewrite(path string, changeType ChangeType) FileChange {
	return FileChange{Path: path, Type: changeType}
}

// NewEdit creates an UPDATE change carrying ordered edit fragments.
func NewEdit(path string, fragments []EditFragment) FileChange {
	return FileChange{Path: path, Type: ChangeUpdate, Fragments: fragments}
}

// HookEvent is the agent-independent representation of a single hook invocation.
type HookEvent struct {
	Agent                AgentKind
	Gate                 GateKind
	SessionID            string
	Cwd                  string // absolute directory reported by the agent
	TranscriptPath       string // empty when omitted
	ToolName             string // raw tool name; empty for END_OF_TURN / TURN_START
	ToolResult           string // what the tool answered, where the hook can only replace it
	Changes              []FileChange
	StopHookActive       bool
	LastAssistantMessage string
	ReceivedAt           time.Time
}

// AgentFeedback is the channel-agnostic output produced by the report renderer
// and consumed by an agent adapter to serialize stdout/stderr/exit code.
type AgentFeedback struct {
	Verdict     Verdict
	Report      string   // agent-facing text; required for ADVISE and BLOCK
	Summary     string   // one-line summary for the user; blank => first line of Report
	HaltMessage string   // required for HALT
	UserNotices []string // user-only notices (e.g. newly added suppressions)
	RingBell    bool     // emit terminalSequence BEL where supported
	ToolResult  string   // HookEvent.ToolResult, to keep it in the answer
}

// PassFeedback returns a clean PASS with optional user notices.
func PassFeedback(notices ...string) AgentFeedback {
	return AgentFeedback{Verdict: VerdictPass, UserNotices: notices}
}

// EffectiveSummary returns Summary if non-blank, otherwise the first non-empty line of Report.
func (f AgentFeedback) EffectiveSummary() string {
	if s := strings.TrimSpace(f.Summary); s != "" {
		return s
	}
	for _, line := range strings.Split(f.Report, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
