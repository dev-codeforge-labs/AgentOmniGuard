package install

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// PreEditMode controls whether the optional PRE_EDIT snapshot hook is installed.
type PreEditMode string

const (
	PreEditAuto   PreEditMode = "auto"
	PreEditAlways PreEditMode = "always"
	PreEditNever  PreEditMode = "never"
)

type gateSpec struct {
	gate          model.GateKind
	claudeEvent   string
	geminiEvent   string
	codexEvent    string
	agyEvent      string
	claudeMatcher string
	geminiMatcher string
	codexMatcher  string
	agyMatcher    string
	timeoutSec    int
	statusMsg     string
}

var allGateSpecs = []gateSpec{
	{
		gate:          model.GatePreEdit,
		claudeEvent:   "PreToolUse",
		geminiEvent:   "BeforeTool",
		codexEvent:    "PreToolUse",
		agyEvent:      "PreToolUse",
		claudeMatcher: "Edit|Write|MultiEdit",
		geminiMatcher: "write_file|replace",
		codexMatcher:  "^apply_patch$",
		agyMatcher:    "write_file|edit_file",
		timeoutSec:    10,
		statusMsg:     "AgentOmniGuard: taking a baseline of the file...",
	},
	{
		gate:          model.GatePostEdit,
		claudeEvent:   "PostToolUse",
		geminiEvent:   "AfterTool",
		codexEvent:    "PostToolUse",
		agyEvent:      "PostToolUse",
		claudeMatcher: "Edit|Write|MultiEdit",
		geminiMatcher: "write_file|replace",
		codexMatcher:  "^apply_patch$",
		agyMatcher:    "write_file|edit_file",
		timeoutSec:    30,
		statusMsg:     "AgentOmniGuard: checking edited file...",
	},
	{
		gate:        model.GateEndOfTurn,
		claudeEvent: "Stop",
		geminiEvent: "AfterAgent",
		codexEvent:  "Stop",
		agyEvent:    "Stop",
		timeoutSec:  600,
		statusMsg:   "AgentOmniGuard: compiling and running affected tests...",
	},
	{
		gate:        model.GateTurnStart,
		claudeEvent: "UserPromptSubmit",
		geminiEvent: "BeforeAgent",
		codexEvent:  "UserPromptSubmit",
		agyEvent:    "PreInvocation",
		timeoutSec:  10,
	},
}

var ownCommandRe = regexp.MustCompile(`\bhook\s+--agent\s+(claude|gemini|codex|antigravity)\s+--gate\s+([a-z-]+)\b`)

// agyDefinition is the name of our entry in the hooks.json of Antigravity, which groups the hooks of
// each owner under a name instead of having a "hooks" object.
const agyDefinition = "agentomniguard"

// SettingsPath returns the hook settings file path for agent in project or user scope.
func SettingsPath(agent model.AgentKind, scope, projectRoot, userHome string) (string, error) {
	base := projectRoot
	if strings.EqualFold(scope, "user") {
		base = userHome
	}
	switch agent {
	case model.AgentClaude:
		return filepath.Join(base, ".claude", "settings.json"), nil
	case model.AgentGemini:
		return filepath.Join(base, ".gemini", "settings.json"), nil
	case model.AgentCodex:
		return filepath.Join(base, ".codex", "hooks.json"), nil
	case model.AgentAntigravity:
		if strings.EqualFold(scope, "user") {
			return filepath.Join(base, ".gemini", "config", "hooks.json"), nil
		}
		return filepath.Join(base, ".agents", "hooks.json"), nil
	default:
		return "", fmt.Errorf("unsupported agent %q", agent)
	}
}

// LauncherFor formats the executable invocation for the target agent and OS.
// On Windows, Gemini CLI and Codex (commandWindows) execute hooks via PowerShell,
// where a quoted path requires the call operator '& "C:/..."'. Antigravity uses cmd.exe.
func LauncherFor(agent model.AgentKind, exePath string, windows bool) string {
	norm := filepath.ToSlash(exePath)
	if windows {
		norm = strings.ReplaceAll(norm, `\`, "/")
	}
	quoted := `"` + norm + `"`
	if windows && (agent == model.AgentGemini || agent == model.AgentCodex) {
		return "& " + quoted
	}
	return quoted
}

// MergeHooks returns a new settings JSON object with AgentOmniGuard's entries
// installed (and pre-edit removed when includePreEdit is false). Foreign hooks
// and unrelated settings are preserved intact; running twice is idempotent.
func MergeHooks(existing map[string]any, agent model.AgentKind, exePath string, windows, includePreEdit bool) map[string]any {
	root := cloneJSONMap(existing)
	hooksObj := getOrCreateMap(root, hooksKey(agent))
	if agent == model.AgentAntigravity {
		delete(hooksObj, "enabled") // installing again also turns the hooks on again
	}

	for _, spec := range allGateSpecs {
		eventName := spec.eventName(agent)
		removeGateFromEvent(hooksObj, eventName, agent, spec.gate)
		if spec.gate == model.GatePreEdit && !includePreEdit {
			continue
		}
		entry := buildHookGroup(spec, agent, exePath, windows)
		list := getSlice(hooksObj[eventName])
		hooksObj[eventName] = append(list, entry)
	}
	cleanupEmptyHooks(hooksObj)
	return root
}

// UninstallHooks removes only AgentOmniGuard entries from existing, preserving foreign hooks.
func UninstallHooks(existing map[string]any, agent model.AgentKind) map[string]any {
	root := cloneJSONMap(existing)
	hooksObj, ok := root[hooksKey(agent)].(map[string]any)
	if !ok {
		return root
	}
	for _, spec := range allGateSpecs {
		removeGateFromEvent(hooksObj, spec.eventName(agent), agent, spec.gate)
	}
	cleanupEmptyHooks(hooksObj)
	if agent == model.AgentAntigravity && len(hooksObj) == 0 {
		delete(root, agyDefinition)
	}
	return root
}

// InstalledGates returns the set of AgentOmniGuard gates currently configured in settings.
func InstalledGates(settings map[string]any, agent model.AgentKind) []model.GateKind {
	hooksObj, ok := settings[hooksKey(agent)].(map[string]any)
	if !ok || (agent == model.AgentAntigravity && hooksObj["enabled"] == false) {
		return nil
	}
	var out []model.GateKind
	for _, spec := range allGateSpecs {
		for _, grp := range getSlice(hooksObj[spec.eventName(agent)]) {
			grpMap, ok := grp.(map[string]any)
			if !ok {
				continue
			}
			for _, h := range handlers(grpMap) {
				if hm, ok := h.(map[string]any); ok && isOwnHook(hm, agent, spec.gate) {
					out = append(out, spec.gate)
					break
				}
			}
		}
	}
	return out
}

// HasWindowsCommandWithoutCallOperator checks if Gemini's command or Codex's commandWindows
// is missing the leading '&' required by PowerShell on Windows.
func HasWindowsCommandWithoutCallOperator(settings map[string]any, agent model.AgentKind) bool {
	if agent != model.AgentGemini && agent != model.AgentCodex {
		return false
	}
	field := "command"
	if agent == model.AgentCodex {
		field = "commandWindows"
	}
	hooksObj, ok := settings["hooks"].(map[string]any)
	if !ok {
		return false
	}
	for _, spec := range allGateSpecs {
		for _, grp := range getSlice(hooksObj[spec.eventName(agent)]) {
			grpMap, ok := grp.(map[string]any)
			if !ok {
				continue
			}
			for _, h := range getSlice(grpMap["hooks"]) {
				hm, ok := h.(map[string]any)
				if !ok || !isOwnHook(hm, agent, spec.gate) {
					continue
				}
				if cmd, ok := hm[field].(string); ok && !strings.HasPrefix(strings.TrimSpace(cmd), "&") {
					return true
				}
			}
		}
	}
	return false
}

// WriteSettingsWithBackup writes JSON with 2-space indent after creating a timestamped backup.
func WriteSettingsWithBackup(path string, doc map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if orig, err := os.ReadFile(path); err == nil {
		backup := fmt.Sprintf("%s.bak.%s", path, time.Now().UTC().Format("20060102T150405"))
		_ = os.WriteFile(backup, orig, 0o644)
	}
	encoded, err := FormatJSON(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte(encoded), 0o644)
}

// ReadSettings loads a JSON object from path (returning an empty map if the file does not exist).
func ReadSettings(path string) (map[string]any, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{}, false, nil
		}
		return nil, false, err
	}
	if strings.TrimSpace(string(data)) == "" {
		return map[string]any{}, true, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, true, err
	}
	if obj == nil {
		obj = map[string]any{}
	}
	return obj, true, nil
}

// FormatJSON renders doc with stable indentation and without escaping '<', '>', '&'.
func FormatJSON(doc map[string]any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func (s gateSpec) eventName(agent model.AgentKind) string {
	switch agent {
	case model.AgentClaude:
		return s.claudeEvent
	case model.AgentGemini:
		return s.geminiEvent
	case model.AgentAntigravity:
		return s.agyEvent
	default:
		return s.codexEvent
	}
}

func (s gateSpec) matcher(agent model.AgentKind) string {
	switch agent {
	case model.AgentClaude:
		return s.claudeMatcher
	case model.AgentGemini:
		return s.geminiMatcher
	case model.AgentAntigravity:
		return s.agyMatcher
	default:
		return s.codexMatcher
	}
}

func hooksKey(agent model.AgentKind) string {
	if agent == model.AgentAntigravity {
		return agyDefinition
	}
	return "hooks"
}

// handlers returns the hooks of a group. Antigravity lists those of events without a matcher
// directly, so there the entry is the hook.
func handlers(group map[string]any) []any {
	if _, grouped := group["hooks"]; !grouped && group["command"] != nil {
		return []any{group}
	}
	return getSlice(group["hooks"])
}

func buildHookGroup(spec gateSpec, agent model.AgentKind, exePath string, windows bool) map[string]any {
	args := fmt.Sprintf("hook --agent %s --gate %s", agent, spec.gate)
	hookObj := map[string]any{
		"type": "command",
	}
	switch agent {
	case model.AgentClaude:
		hookObj["command"] = LauncherFor(agent, exePath, windows) + " " + args
		hookObj["timeout"] = spec.timeoutSec
		if spec.statusMsg != "" {
			hookObj["statusMessage"] = spec.statusMsg
		}
	case model.AgentGemini:
		hookObj["name"] = "agentomniguard-" + string(spec.gate)
		hookObj["command"] = LauncherFor(agent, exePath, windows) + " " + args
		hookObj["timeout"] = spec.timeoutSec * 1000 // Gemini CLI uses milliseconds
	case model.AgentAntigravity:
		hookObj["command"] = LauncherFor(agent, exePath, windows) + " " + args
		hookObj["timeout"] = spec.timeoutSec
		if spec.agyMatcher == "" {
			return hookObj
		}
	case model.AgentCodex:
		if windows {
			hookObj["command"] = "agentomniguard " + args
			hookObj["commandWindows"] = LauncherFor(agent, exePath, true) + " " + args
		} else {
			hookObj["command"] = LauncherFor(agent, exePath, false) + " " + args
		}
		hookObj["timeout"] = spec.timeoutSec
		if spec.statusMsg != "" {
			hookObj["statusMessage"] = spec.statusMsg
		}
	}

	group := map[string]any{
		"hooks": []any{hookObj},
	}
	if m := spec.matcher(agent); m != "" {
		group["matcher"] = m
	}
	return group
}

func removeGateFromEvent(hooksObj map[string]any, eventName string, agent model.AgentKind, gate model.GateKind) {
	groups := getSlice(hooksObj[eventName])
	if len(groups) == 0 {
		return
	}
	var keptGroups []any
	for _, rawGrp := range groups {
		grp, ok := rawGrp.(map[string]any)
		if !ok {
			keptGroups = append(keptGroups, rawGrp)
			continue
		}
		if isOwnHook(grp, agent, gate) {
			continue
		}
		if _, grouped := grp["hooks"]; !grouped {
			keptGroups = append(keptGroups, rawGrp)
			continue
		}
		var keptHooks []any
		for _, rawH := range getSlice(grp["hooks"]) {
			if hm, ok := rawH.(map[string]any); ok && isOwnHook(hm, agent, gate) {
				continue
			}
			keptHooks = append(keptHooks, rawH)
		}
		if len(keptHooks) > 0 {
			grp["hooks"] = keptHooks
			keptGroups = append(keptGroups, grp)
		}
	}
	if len(keptGroups) == 0 {
		delete(hooksObj, eventName)
	} else {
		hooksObj[eventName] = keptGroups
	}
}

func isOwnHook(hm map[string]any, agent model.AgentKind, gate model.GateKind) bool {
	for _, field := range []string{"command", "commandWindows"} {
		if cmd, ok := hm[field].(string); ok {
			if m := ownCommandRe.FindStringSubmatch(cmd); m != nil {
				if m[1] == string(agent) && m[2] == string(gate) {
					return true
				}
			}
		}
	}
	return false
}

func cleanupEmptyHooks(hooksObj map[string]any) {
	for k, v := range hooksObj {
		if len(getSlice(v)) == 0 {
			delete(hooksObj, k)
		}
	}
}

func cloneJSONMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	data, err := json.Marshal(in)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	if out == nil {
		return map[string]any{}
	}
	return out
}

func getOrCreateMap(m map[string]any, key string) map[string]any {
	if sub, ok := m[key].(map[string]any); ok {
		return sub
	}
	sub := map[string]any{}
	m[key] = sub
	return sub
}

func getSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}
