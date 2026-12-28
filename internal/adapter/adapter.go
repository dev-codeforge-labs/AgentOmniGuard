package adapter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
	"github.com/dev-codeforge-labs/agentomniguard/internal/safe"
)

const (
	// MaxPayloadBytes caps stdin reads to guard against runaway inputs.
	MaxPayloadBytes = 16 * 1024 * 1024
	// ReadTimeout bounds how long hook mode waits for stdin.
	ReadTimeout = 5 * time.Second
	// InternalErrorMessage is emitted in systemMessage on fail-open internal errors.
	InternalErrorMessage = "AgentOmniGuard internal error, check .agentomniguard/logs/agentomniguard.log"
)

// ErrIgnored is wrapped by Parse for an event that needs no gate, such as the end of a subagent.
var ErrIgnored = errors.New("event ignored")

// KeepsNoticesForNextTurn reports whether the hooks of kind cannot show anything to the user when a
// turn ends, so that notices have to be told by the agent when the next one starts.
func KeepsNoticesForNextTurn(kind model.AgentKind) bool {
	return kind == model.AgentAntigravity
}

// Adapter translates between one AI coding CLI's hook protocol and internal domain types.
type Adapter interface {
	Kind() model.AgentKind
	Parse(payload map[string]any, ctx ParseContext) (model.HookEvent, error)
	Render(gate model.GateKind, feedback model.AgentFeedback) Response
	RenderInternalError() Response
}

// Response is the exact bytes and exit code to emit in hook mode.
type Response struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// SilentResponse returns an empty exit-0 response (fail-open / PASS).
func SilentResponse() Response {
	return Response{}
}

// ParseContext supplies runtime metadata needed while parsing a hook payload.
type ParseContext struct {
	RequestedGate model.GateKind // empty when --gate was omitted
	FallbackCwd   string         // absolute process working directory
	ReceivedAt    time.Time
	Paths         PathNormalizer
	Logger        *slog.Logger
}

// NewParseContext creates a ParseContext for the current OS and clock.
func NewParseContext(requestedGate model.GateKind, fallbackCwd string, logger *slog.Logger) ParseContext {
	return ParseContext{
		RequestedGate: requestedGate,
		FallbackCwd:   fallbackCwd,
		ReceivedAt:    time.Now(),
		Paths:         ForCurrentOS(),
		Logger:        logger,
	}
}

// PathNormalizer turns payload path strings into absolute, cleaned paths without touching the filesystem.
type PathNormalizer struct {
	Windows bool
}

var msysDriveRe = regexp.MustCompile(`^/(?:cygdrive/)?([A-Za-z])(/.*)?$`)

// ForCurrentOS returns a PathNormalizer configured for the host OS.
func ForCurrentOS() PathNormalizer {
	return PathNormalizer{Windows: runtime.GOOS == "windows"}
}

// ToNativeString converts MSYS/Cygwin drive paths (/c/x, /cygdrive/c/x) to C:/x on Windows.
func (n PathNormalizer) ToNativeString(raw string) string {
	if !n.Windows {
		return raw
	}
	m := msysDriveRe.FindStringSubmatch(raw)
	if m == nil {
		return raw
	}
	rest := m[2]
	if rest == "" {
		rest = "/"
	}
	return strings.ToUpper(m[1]) + ":" + rest
}

// Resolve resolves raw against base when relative and cleans "." / "..".
func (n PathNormalizer) Resolve(raw, base string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("blank path in payload")
	}
	native := n.ToNativeString(trimmed)
	if n.isAbs(native) {
		return n.clean(native), nil
	}
	if base == "" {
		return "", fmt.Errorf("relative path %q without base directory", raw)
	}
	return n.clean(base + "/" + native), nil
}

func (n PathNormalizer) isAbs(p string) bool {
	if n.Windows {
		if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) {
			return true
		}
		if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) {
			return true
		}
		return false
	}
	return strings.HasPrefix(p, "/")
}

func (n PathNormalizer) clean(p string) string {
	if n.Windows {
		return filepath.Clean(filepath.FromSlash(p))
	}
	return filepath.Clean(p)
}

// ReadPayload reads a UTF-8 JSON object from r (stripping optional UTF-8 BOM),
// enforcing a byte cap and read timeout.
func ReadPayload(r io.Reader, timeout time.Duration) (map[string]any, []byte, error) {
	type result struct {
		raw []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var res result
		res.err = safe.Do(func() (err error) {
			res.raw, err = io.ReadAll(io.LimitReader(r, MaxPayloadBytes+1))
			return err
		})
		ch <- res
	}()

	var raw []byte
	select {
	case res := <-ch:
		if res.err != nil {
			return nil, nil, fmt.Errorf("read hook payload: %w", res.err)
		}
		raw = res.raw
	case <-time.After(timeout):
		return nil, nil, fmt.Errorf("timed out reading hook payload after %s", timeout)
	}

	if len(raw) > MaxPayloadBytes {
		return nil, nil, fmt.Errorf("hook payload exceeds %d byte cap", MaxPayloadBytes)
	}
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(bytes.TrimSpace(trimmed)) == 0 {
		return nil, raw, errors.New("empty hook payload")
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, raw, fmt.Errorf("hook payload is not a JSON object: %w", err)
	}
	if obj == nil {
		return nil, raw, errors.New("hook payload is JSON null")
	}
	return obj, raw, nil
}

// Field helpers (tolerant to missing keys and unexpected JSON types).

func TextField(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	return s, true
}

func RawTextField(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func FirstTextField(m map[string]any, keys ...string) (string, bool) {
	for _, k := range keys {
		if s, ok := TextField(m, k); ok {
			return s, true
		}
	}
	return "", false
}

func BoolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return false
	}
	b, _ := v.(bool)
	return b
}

func MapField(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

func HasNonNull(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	v, ok := m[key]
	return ok && v != nil
}

func SessionID(m map[string]any) string {
	// Antigravity gives subagents a conversation of their own under the same root.
	if s, ok := FirstTextField(m, "session_id", "rootConversationId", "conversationId"); ok {
		return s
	}
	return model.UnknownSession
}

func ResolveCwd(m map[string]any, ctx ParseContext) string {
	if resolved, ok := payloadPath(m["cwd"], ctx.Paths, ctx.FallbackCwd); ok {
		return resolved
	}
	return ctx.FallbackCwd
}

// ProjectDir returns the folder of the project a payload is about: the workspace of Antigravity that
// holds its working directory, or that directory.
func ProjectDir(m map[string]any, paths PathNormalizer, fallback string) string {
	cwd, hasCwd := payloadPath(m["cwd"], paths, fallback)
	workspaces, _ := m["workspacePaths"].([]any)
	first := ""
	for _, raw := range workspaces {
		dir, ok := payloadPath(raw, paths, fallback)
		if !ok {
			continue
		}
		if _, inside := relpath.Within(dir, cwd); hasCwd && (inside || dir == cwd) {
			return dir
		}
		if first == "" {
			first = dir
		}
	}
	switch {
	case hasCwd:
		return cwd
	case first != "":
		return first
	case filepath.Base(fallback) == ".agents": // Antigravity runs hooks next to their hooks.json
		return filepath.Dir(fallback)
	}
	return fallback
}

func payloadPath(raw any, paths PathNormalizer, base string) (string, bool) {
	text, _ := raw.(string)
	resolved, err := paths.Resolve(text, base)
	return resolved, err == nil
}

func ResolveTranscriptPath(m map[string]any, ctx ParseContext, cwd string) string {
	raw, ok := FirstTextField(m, "transcript_path", "transcriptPath")
	if !ok {
		return ""
	}
	resolved, err := ctx.Paths.Resolve(raw, cwd)
	if err != nil {
		return ""
	}
	return resolved
}

// EventName returns the name of the hook event.
func EventName(m map[string]any) (string, bool) {
	return FirstTextField(m, "hook_event_name", "hookEventName")
}

// ToolName returns the name of the tool that a tool event is about.
func ToolName(m map[string]any) (string, bool) {
	if s, ok := TextField(m, "tool_name"); ok {
		return s, true
	}
	return TextField(MapField(m, "toolCall"), "name")
}

// GateResolver maps hook_event_name to GateKind, letting the payload event win over --gate.
type GateResolver struct {
	Agent  model.AgentKind
	Events map[string]model.GateKind
}

func (g GateResolver) Resolve(payload map[string]any, ctx ParseContext) (model.GateKind, error) {
	eventName, hasEvent := EventName(payload)
	if hasEvent {
		if resolved, ok := g.Events[eventName]; ok {
			if ctx.RequestedGate != "" && ctx.RequestedGate != resolved && ctx.Logger != nil {
				ctx.Logger.Warn("hook event disagrees with --gate flag; using payload event",
					"agent", g.Agent, "event", eventName, "flag", ctx.RequestedGate, "using", resolved)
			}
			return resolved, nil
		}
	}
	if ctx.RequestedGate != "" {
		return ctx.RequestedGate, nil
	}
	if hasEvent {
		return "", fmt.Errorf("%s payload has unsupported hook_event_name %q and no --gate was given", g.Agent, eventName)
	}
	return "", fmt.Errorf("%s payload has no hook_event_name and no --gate was given", g.Agent)
}

// DetectAgent identifies the agent from payload signals (preferred) or env tie-breakers.
func DetectAgent(payload map[string]any, env map[string]string) (model.AgentKind, bool) {
	if HasNonNull(payload, "conversationId") {
		return model.AgentAntigravity, true
	}
	eventName, _ := EventName(payload)
	toolName, _ := ToolName(payload)

	if toolName == "apply_patch" || HasNonNull(payload, "turn_id") {
		return model.AgentCodex, true
	}
	switch eventName {
	case "BeforeTool", "AfterTool", "BeforeAgent", "AfterAgent", "BeforeModel", "AfterModel", "BeforeToolSelection":
		return model.AgentGemini, true
	case "PreToolUse", "PostToolUse", "Stop", "SessionStart", "UserPromptSubmit":
		if HasNonNull(payload, "tool_use_id") {
			return model.AgentClaude, true
		}
		if HasNonNull(payload, "model") {
			return model.AgentCodex, true
		}
		return model.AgentClaude, true
	}
	if strings.TrimSpace(env["GEMINI_PROJECT_DIR"]) != "" {
		return model.AgentGemini, true
	}
	if strings.TrimSpace(env["CLAUDE_PROJECT_DIR"]) != "" {
		return model.AgentClaude, true
	}
	return "", false
}
