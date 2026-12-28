package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

const (
	sarifSchemaURI      = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifToolName       = "AgentOmniGuard"
	sarifInformationURI = "https://github.com/dev-codeforge-labs/agentomniguard"
)

// RenderHumanMarkdown formats the uncapped human-readable Markdown report.
func RenderHumanMarkdown(result model.GateResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# AgentOmniGuard Report (%s — %s)\n\n", result.Verdict, result.Gate)
	fmt.Fprintf(&sb, "- **Blocking:** %d\n", len(result.Blocking))
	fmt.Fprintf(&sb, "- **Advisory:** %d\n", len(result.Advisory))
	fmt.Fprintf(&sb, "- **Elapsed:** %s\n", result.Elapsed.Round(time.Millisecond))
	if len(result.Unverified) > 0 {
		sb.WriteString("\n## Not verified\n\n")
		for _, n := range result.Unverified {
			fmt.Fprintf(&sb, "- %s\n", n)
		}
	}

	writeSection := func(title string, list []model.Finding) {
		if len(list) == 0 {
			return
		}
		sorted := make([]model.Finding, len(list))
		copy(sorted, list)
		SortByRank(sorted)
		fmt.Fprintf(&sb, "\n## %s\n\n", title)
		for i, f := range sorted {
			loc := relpath.Slash(f.File)
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Line)
			}
			fmt.Fprintf(&sb, "### %d. [%s] %s (%s)\n", i+1, f.RuleID, f.Title, f.Severity)
			if loc != "" {
				fmt.Fprintf(&sb, "- **Location:** `%s`\n", loc)
			}
			fmt.Fprintf(&sb, "- **Engine:** `%s`", f.Engine)
			if f.Language != "" {
				fmt.Fprintf(&sb, " (%s)", f.Language)
			}
			sb.WriteByte('\n')
			if f.Message != "" {
				fmt.Fprintf(&sb, "- **Problem:** %s\n", f.Message)
			}
			if f.Remediation != "" {
				fmt.Fprintf(&sb, "- **Fix:** %s\n", f.Remediation)
			}
			if f.Snippet != "" {
				fmt.Fprintf(&sb, "\n```text\n%s\n```\n", f.Snippet)
			}
			sb.WriteByte('\n')
		}
	}

	writeSection("Blocking", result.Blocking)
	writeSection("Advisory", result.Advisory)
	return sb.String()
}

// WriteHumanReport writes <timestamp>-<gate>.md and copies it to last-report.md.
func WriteHumanReport(reportsDir string, result model.GateResult, now time.Time) (string, error) {
	if err := os.MkdirAll(reportsDir, 0o755); err != nil {
		return "", err
	}
	md := RenderHumanMarkdown(result)
	name := fmt.Sprintf("%s-%s.md", now.UTC().Format("2006-01-02T15-04-05"), result.Gate)
	fullPath := filepath.Join(reportsDir, name)
	if err := os.WriteFile(fullPath, []byte(md), 0o644); err != nil {
		return "", err
	}
	_ = os.WriteFile(filepath.Join(reportsDir, "last-report.md"), []byte(md), 0o644)
	return fullPath, nil
}

// RenderJSON serializes a GateResult with forward-slash paths.
func RenderJSON(result model.GateResult) (string, error) {
	normalized := result
	normalized.FullReportPath = relpath.Slash(result.FullReportPath)
	normalized.Blocking = normalizeFindingPaths(result.Blocking)
	normalized.Advisory = normalizeFindingPaths(result.Advisory)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normalized); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func normalizeFindingPaths(in []model.Finding) []model.Finding {
	out := make([]model.Finding, len(in))
	for i, f := range in {
		f.File = relpath.Slash(f.File)
		out[i] = f
	}
	return out
}

// --- SARIF 2.1.0 ---

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
}

// RenderSARIF serializes findings into a SARIF 2.1.0 JSON document.
func RenderSARIF(findings []model.Finding, toolVersion string) (string, error) {
	if strings.TrimSpace(toolVersion) == "" {
		toolVersion = "0.1.0"
	}
	ruleOrder := make([]string, 0)
	ruleTitles := make(map[string]string)
	results := make([]sarifResult, 0, len(findings))

	for _, f := range findings {
		if _, exists := ruleTitles[f.RuleID]; !exists {
			title := strings.TrimSpace(f.Title)
			if title == "" {
				title = f.RuleID
			}
			ruleTitles[f.RuleID] = title
			ruleOrder = append(ruleOrder, f.RuleID)
		}
		msg := strings.TrimSpace(f.Message)
		if msg == "" {
			msg = f.Title
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: msg},
		}
		if f.File != "" {
			pl := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: relpath.Slash(f.File)},
			}
			if f.Line > 0 {
				reg := &sarifRegion{StartLine: f.Line}
				if f.Column > 0 {
					reg.StartColumn = f.Column
				}
				if f.EndLine > 0 && f.EndLine != f.Line {
					reg.EndLine = f.EndLine
				}
				pl.Region = reg
			}
			res.Locations = []sarifLocation{{PhysicalLocation: pl}}
		}
		results = append(results, res)
	}

	rules := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, sarifRule{
			ID:               id,
			ShortDescription: sarifMessage{Text: ruleTitles[id]},
		})
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           sarifToolName,
					InformationURI: sarifInformationURI,
					Version:        toolVersion,
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func sarifLevel(sev model.Severity) string {
	switch sev {
	case model.SeverityBlocker, model.SeverityCritical:
		return "error"
	case model.SeverityMajor:
		return "warning"
	default:
		return "note"
	}
}
