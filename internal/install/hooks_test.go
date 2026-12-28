package install

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestMergeAndUninstallHooksIdempotentAndWindowsCallOperator(t *testing.T) {
	foreign := map[string]any{
		"theme": "dark",
		"hooks": map[string]any{
			"PostToolUse": []any{
				map[string]any{
					"matcher": "Bash",
					"hooks":   []any{map[string]any{"type": "command", "command": "echo foreign"}},
				},
			},
		},
	}

	// 1. Claude Code merge preserves foreign hooks & is idempotent
	c1 := MergeHooks(foreign, model.AgentClaude, `C:\tools\agentomniguard.exe`, true, true)
	c2 := MergeHooks(c1, model.AgentClaude, `C:\tools\agentomniguard.exe`, true, true)
	b1, _ := json.Marshal(c1)
	b2, _ := json.Marshal(c2)
	if string(b1) != string(b2) {
		t.Fatalf("Claude MergeHooks not idempotent:\n1: %s\n2: %s", b1, b2)
	}
	if len(InstalledGates(c1, model.AgentClaude)) != 4 {
		t.Errorf("expected 4 Claude gates, got %v", InstalledGates(c1, model.AgentClaude))
	}
	if !strings.Contains(string(b1), "echo foreign") {
		t.Error("foreign hook was lost during Claude merge")
	}

	// Uninstall removes only AgentOmniGuard hooks, leaving foreign hook intact
	cUn := UninstallHooks(c1, model.AgentClaude)
	bUn, _ := json.Marshal(cUn)
	if len(InstalledGates(cUn, model.AgentClaude)) != 0 {
		t.Errorf("expected 0 Claude gates after uninstall, got %v", InstalledGates(cUn, model.AgentClaude))
	}
	if !strings.Contains(string(bUn), "echo foreign") {
		t.Error("foreign hook was removed during uninstall")
	}

	// 2. Gemini CLI on Windows writes PowerShell '&' call operator and millisecond timeouts
	g := MergeHooks(nil, model.AgentGemini, `C:\tools\agentomniguard.exe`, true, false)
	gJSON, _ := FormatJSON(g)
	if !strings.Contains(gJSON, `& \"C:/tools/agentomniguard.exe\" hook --agent gemini --gate post-edit`) {
		t.Errorf("Gemini Windows command missing '&' call operator:\n%s", gJSON)
	}
	if !strings.Contains(gJSON, `"timeout": 600000`) {
		t.Errorf("Gemini timeout must be in milliseconds (600000):\n%s", gJSON)
	}
	if HasWindowsCommandWithoutCallOperator(g, model.AgentGemini) {
		t.Error("fresh Gemini Windows install falsely flagged for missing '&'")
	}

	// 3. Codex on Windows writes portable command + commandWindows with '&'
	cx := MergeHooks(nil, model.AgentCodex, `C:\tools\agentomniguard.exe`, true, false)
	cxJSON, _ := FormatJSON(cx)
	if !strings.Contains(cxJSON, `"commandWindows": "& \"C:/tools/agentomniguard.exe\" hook --agent codex --gate post-edit"`) {
		t.Errorf("Codex Windows missing commandWindows with '&':\n%s", cxJSON)
	}
	if HasWindowsCommandWithoutCallOperator(cx, model.AgentCodex) {
		t.Error("fresh Codex Windows install falsely flagged for missing '&'")
	}
}

// The file has named groups instead of "hooks", and lists the hooks of Stop and PreInvocation directly.
func TestAntigravityHooksFile(t *testing.T) {
	foreign := map[string]any{"lint": map[string]any{
		"enabled": false,
		"Stop":    []any{map[string]any{"command": "echo foreign"}},
	}}
	first := MergeHooks(foreign, model.AgentAntigravity, `C:\my tools\aog.exe`, true, true)
	first["agentomniguard"].(map[string]any)["enabled"] = false
	if got := InstalledGates(first, model.AgentAntigravity); len(got) != 0 {
		t.Errorf("hooks turned off count as installed: %v", got)
	}
	again := MergeHooks(first, model.AgentAntigravity, `C:\my tools\aog.exe`, true, true)
	if got := InstalledGates(again, model.AgentAntigravity); len(got) != 4 {
		t.Errorf("gates = %v, want 4", got)
	}
	ours := again["agentomniguard"].(map[string]any)
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		group := getSlice(ours[event])[0].(map[string]any)
		if group["matcher"] != "write_file|edit_file" || len(getSlice(group["hooks"])) != 1 {
			t.Errorf("%s = %v", event, group)
		}
	}
	for event, gate := range map[string]string{"PreInvocation": "turn-start", "Stop": "end-of-turn"} {
		list := getSlice(ours[event])
		want := `"C:/my tools/aog.exe" hook --agent antigravity --gate ` + gate // cmd.exe: no "&"
		if len(list) != 1 || list[0].(map[string]any)["command"] != want {
			t.Errorf("%s = %v, want one hook with %s", event, list, want)
		}
	}
	if stop := getSlice(ours["Stop"])[0].(map[string]any); stop["timeout"] != float64(600) && stop["timeout"] != 600 {
		t.Errorf("timeout = %v, want 600 seconds", stop["timeout"])
	}
	left, _ := json.Marshal(UninstallHooks(again, model.AgentAntigravity))
	if want, _ := json.Marshal(foreign); string(left) != string(want) {
		t.Errorf("after uninstall: %s, want %s", left, want)
	}
}

func TestAntigravityUserScope(t *testing.T) {
	for scope, want := range map[string]string{"user": "home/.gemini/config/hooks.json", "project": "repo/.agents/hooks.json"} {
		if got, err := SettingsPath(model.AgentAntigravity, scope, "repo", "home"); err != nil || strings.ReplaceAll(got, `\`, "/") != want {
			t.Errorf("%s: %q, %v", scope, got, err)
		}
	}
}
