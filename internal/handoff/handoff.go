package handoff

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// Request supplies all context needed to assemble AI_HANDOFF_CONTEXT.md.
type Request struct {
	Paths          state.Paths
	Config         *config.Config
	SessionID      string
	AgentName      string
	Gate           model.GateKind
	Detector       string
	Attempts       int
	Blocking       []model.Finding
	TouchedFiles   map[string]string // rel -> abs
	TranscriptPath string
	Repo           project.Repository
	Now            time.Time
}

// BuildAndWrite generates a redacted handoff document under .agentomniguard/handoff/
// and optionally copies it to AI_HANDOFF_CONTEXT.md in the project root.
func BuildAndWrite(req Request) (string, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfg := config.Default()
	if req.Config != nil {
		cfg = *req.Config
	}

	raw := buildMarkdown(req, cfg)
	redacted := redactHandoff(raw, req.Paths.ProjectRoot(), cfg.Handoff.RedactPatterns)

	if err := os.MkdirAll(req.Paths.HandoffDir(), 0o755); err != nil {
		return "", err
	}
	shortSess := shortSession(req.SessionID)
	name := fmt.Sprintf("HANDOFF-%s-%s.md", shortSess, now.UTC().Format("20060102T150405"))
	fullPath := filepath.Join(req.Paths.HandoffDir(), name)
	if err := os.WriteFile(fullPath, []byte(redacted), 0o644); err != nil {
		return "", err
	}
	if cfg.Handoff.CopyToProjectRoot {
		rootCopy := filepath.Join(req.Paths.ProjectRoot(), "AI_HANDOFF_CONTEXT.md")
		_ = os.WriteFile(rootCopy, []byte(redacted), 0o644)
	}
	return fullPath, nil
}

func buildMarkdown(req Request, cfg config.Config) string {
	var sb strings.Builder
	headline := "repeated blocking findings"
	if len(req.Blocking) > 0 {
		headline = fmt.Sprintf("[%s] %s", req.Blocking[0].RuleID, req.Blocking[0].Title)
	}
	fmt.Fprintf(&sb, "# AgentOmniGuard handoff - agent stuck on %s\n\n", headline)

	// 1. Summary
	sb.WriteString("## 1. Summary\n\n")
	fmt.Fprintf(&sb, "Agent: %s | Session: %s | Gate: %s | Attempts: %d | Detector: %s\n",
		req.AgentName, req.SessionID, req.Gate, req.Attempts, req.Detector)
	fmt.Fprintf(&sb, "Blocking problem(s): %d.\n\n", len(req.Blocking))

	// 2. Environment (polyglot)
	sb.WriteString("## 2. Environment\n\n")
	if len(req.Repo.Stacks) == 0 {
		sb.WriteString("No build stacks detected.\n\n")
	} else {
		for _, st := range req.Repo.Stacks {
			loc := st.RelRoot
			if loc == "" {
				loc = "."
			}
			fw := strings.Join(st.Frameworks, ", ")
			if fw == "" {
				fw = "none"
			}
			fmt.Fprintf(&sb, "- **%s** (`%s`, build: `%s`, frameworks: %s)\n", st.Kind, loc, st.BuildTool, fw)
		}
		sb.WriteByte('\n')
	}

	// 3. Problem
	sb.WriteString("## 3. Problem\n\n")
	for i, f := range req.Blocking {
		fmt.Fprintf(&sb, "%d. **[%s] %s** `%s:%d`\n", i+1, f.RuleID, f.Title, filepath.ToSlash(f.File), f.Line)
		if f.Message != "" {
			fmt.Fprintf(&sb, "   - Problem: %s\n", f.Message)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&sb, "   - Fix: %s\n", f.Remediation)
		}
		if f.Detail != nil && f.Detail["trace"] != "" {
			fmt.Fprintf(&sb, "   - Trace:\n```text\n%s\n```\n", f.Detail["trace"])
		}
	}
	sb.WriteByte('\n')

	// 4. Relevant source
	sb.WriteString("## 4. Relevant source\n\n")
	rels := make([]string, 0, len(req.TouchedFiles))
	for rel := range req.TouchedFiles {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	maxLines := cfg.Handoff.MaxFileLines
	if maxLines <= 0 {
		maxLines = 400
	}
	for _, rel := range rels {
		abs := req.TouchedFiles[rel]
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		// Redact before truncating so a cut cannot hide the end of a multi-line secret.
		content := secrets.RedactFile(rel, strings.ReplaceAll(string(data), "\r\n", "\n"))
		lines := strings.Split(content, "\n")
		truncated := false
		if len(lines) > maxLines {
			lines = lines[:maxLines]
			truncated = true
		}
		fmt.Fprintf(&sb, "### `%s`\n\n```text\n%s\n```\n", filepath.ToSlash(rel), strings.Join(lines, "\n"))
		if truncated {
			fmt.Fprintf(&sb, "_(truncated to %d lines)_\n", maxLines)
		}
		sb.WriteByte('\n')
	}

	// 5. Agent's reasoning excerpts (best-effort tolerant extractor)
	if req.TranscriptPath != "" {
		excerpts := extractTranscriptExcerpts(req.TranscriptPath, cfg.Handoff.TranscriptMessages)
		if len(excerpts) > 0 {
			sb.WriteString("## 5. Agent's reasoning (excerpts)\n\n")
			for i, ex := range excerpts {
				fmt.Fprintf(&sb, "### Message %d\n%s\n\n", i+1, ex)
			}
		}
	}

	// 6. Request
	sb.WriteString("## 6. Request\n\n")
	sb.WriteString("You are a second opinion. The previous agent is stuck. Analyse why its approach fails and propose a solution. Answer in this exact structure:\n\n")
	sb.WriteString("### Diagnosis\n### Solution\n(unified diff against the CURRENT files, or complete replacement of the affected functions)\n### Why the previous attempts failed\n### Risks / checks to run\n")
	return sb.String()
}

func extractTranscriptExcerpts(path string, maxMessages int) []string {
	if maxMessages <= 0 {
		maxMessages = 6
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var all []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var obj map[string]any
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		if text := extractAssistantText(obj); text != "" {
			if len(text) > 1200 {
				text = text[:1200] + "..."
			}
			all = append(all, text)
		}
	}
	if len(all) > maxMessages {
		all = all[len(all)-maxMessages:]
	}
	return all
}

func extractAssistantText(obj map[string]any) string {
	role, _ := obj["role"].(string)
	typ, _ := obj["type"].(string)
	if role != "assistant" && typ != "assistant" && typ != "PLANNER_RESPONSE" { // the last one, in Antigravity
		if msg, ok := obj["message"].(map[string]any); ok {
			return extractAssistantText(msg)
		}
		return ""
	}
	if s, ok := obj["content"].(string); ok {
		return strings.TrimSpace(s)
	}
	if arr, ok := obj["content"].([]any); ok {
		var parts []string
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok && strings.TrimSpace(t) != "" {
					parts = append(parts, strings.TrimSpace(t))
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func redactHandoff(text, projectRoot string, extraPatterns []string) string {
	var compiled []*regexp.Regexp
	for _, pat := range extraPatterns {
		if re, err := regexp.Compile(pat); err == nil {
			compiled = append(compiled, re)
		}
	}
	out := secrets.Redact(text, compiled)
	// Mask absolute paths outside projectRoot as <external>.
	normRoot := strings.ToLower(filepath.ToSlash(projectRoot))
	reAbsWin := regexp.MustCompile(`[A-Za-z]:[\\/][^\s'"` + "`" + `<>|?*]+`)
	out = reAbsWin.ReplaceAllStringFunc(out, func(match string) string {
		if strings.HasPrefix(strings.ToLower(filepath.ToSlash(match)), normRoot) {
			return match
		}
		return "<external>"
	})
	return out
}

// SolutionPath returns the session-specific solution path inside .agentomniguard/handoff/.
func SolutionPath(paths state.Paths, sessionID string) string {
	return filepath.Join(paths.HandoffDir(), "SOLUTION-"+shortSession(sessionID)+".md")
}

// PickupSolution checks SOLUTION-<session-short>.md then AI_SOLUTION.md.
// If an unconsumed solution newer than latestHandoff exists, reads it, marks it
// consumed via a .consumed sidecar, and returns its content.
func PickupSolution(paths state.Paths, sessionID string, latestHandoff time.Time) (string, bool) {
	candidates := []string{
		SolutionPath(paths, sessionID),
		filepath.Join(paths.ProjectRoot(), "AI_SOLUTION.md"),
	}
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		if !latestHandoff.IsZero() && info.ModTime().Before(latestHandoff) {
			continue
		}
		consumedPath := p + ".consumed"
		if cInfo, err := os.Stat(consumedPath); err == nil && !cInfo.ModTime().Before(info.ModTime()) {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil || strings.TrimSpace(string(data)) == "" {
			continue
		}
		_ = os.WriteFile(consumedPath, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
		return string(data), true
	}
	return "", false
}

func shortSession(sessionID string) string {
	s := state.SanitizeSessionID(sessionID)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
