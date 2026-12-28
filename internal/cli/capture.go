package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
)

type captureMeta struct {
	CapturedAt string            `json:"capturedAt"`
	Agent      string            `json:"agent,omitempty"`
	Event      string            `json:"hookEventName,omitempty"`
	ToolName   string            `json:"toolName,omitempty"`
	Cwd        string            `json:"cwd"`
	Env        map[string]string `json:"env"`
}

func runCapture(_ GlobalOptions, args []string, ioStreams IO) int {
	var outDir string
	var agentFlag string

	fs := flag.NewFlagSet("capture", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&outDir, "out", "", "Directory to write captured payloads and metadata (required).")
	fs.StringVar(&agentFlag, "agent", "", "Optional agent hint: claude | gemini | codex | antigravity.")
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard capture --out <dir> [--agent claude|gemini|codex|antigravity]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if strings.TrimSpace(outDir) == "" {
		fmt.Fprintln(ioStreams.Stderr, "capture requires --out <dir>")
		return ExitUsage
	}

	payload, raw, _ := adapter.ReadPayload(ioStreams.Stdin, adapter.ReadTimeout)
	kind, _ := model.ParseAgentKind(agentFlag)
	if kind == "" && payload != nil {
		kind, _ = adapter.DetectAgent(payload, ioStreams.Env)
	}

	if err := os.MkdirAll(outDir, 0o755); err == nil {
		now := time.Now().UTC()
		eventName, _ := adapter.EventName(payload)
		toolName, _ := adapter.ToolName(payload)

		stem := buildCaptureStem(now, string(kind), eventName, toolName)
		_ = os.WriteFile(filepath.Join(outDir, stem+".payload.json"), raw, 0o644)

		meta := captureMeta{
			CapturedAt: now.Format(time.RFC3339Nano),
			Agent:      string(kind),
			Event:      eventName,
			ToolName:   toolName,
			Cwd:        ioStreams.Cwd,
			Env:        filterAgentEnv(ioStreams.Env),
		}
		if metaBytes, err := json.MarshalIndent(meta, "", "  "); err == nil {
			_ = os.WriteFile(filepath.Join(outDir, stem+".meta.json"), append(metaBytes, '\n'), 0o644)
		}
	}

	// Gemini CLI and Antigravity require valid JSON on stdout even for capture.
	if kind == model.AgentGemini || kind == model.AgentAntigravity {
		_, _ = io.WriteString(ioStreams.Stdout, "{}\n")
	}
	return ExitOK
}

func buildCaptureStem(now time.Time, agent, eventName, toolName string) string {
	parts := []string{now.Format("20060102T150405.000Z")}
	for _, p := range []string{agent, eventName, toolName} {
		clean := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '_'
		}, strings.TrimSpace(p))
		if clean != "" {
			parts = append(parts, clean)
		}
	}
	return strings.Join(parts, "-")
}

func filterAgentEnv(env map[string]string) map[string]string {
	out := make(map[string]string)
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		upper := strings.ToUpper(k)
		if !strings.HasPrefix(upper, "CLAUDE_") &&
			!strings.HasPrefix(upper, "GEMINI_") &&
			!strings.HasPrefix(upper, "CODEX_") &&
			!strings.HasPrefix(upper, "ANTIGRAVITY_") &&
			!strings.HasPrefix(upper, "AGENTOMNIGUARD_") {
			continue
		}
		if secrets.MayHoldSecret(k) {
			out[k] = "<redacted>"
		} else {
			out[k] = env[k]
		}
	}
	return out
}
