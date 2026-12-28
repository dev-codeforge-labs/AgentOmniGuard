package change

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

const (
	RuleSuppressionNoReason   = "AOG-SUP-001"
	RuleSuppressionAgentAdded = "AOG-SUP-002"
	SuppressionKindLine       = "line"
	SuppressionKindElement    = "element"
)

// SuppressionMarker is an inline suppression parsed from source text.
type SuppressionMarker struct {
	RuleID     string
	Kind       string // "line" | "element"
	StartLine  int    // inclusive 1-based start of covered range
	EndLine    int    // inclusive 1-based end of covered range
	MarkerLine int    // 1-based line where the directive itself appears
	Reason     string // empty when omitted
}

// Covers reports whether this marker suppresses a finding for ruleID at line.
// Findings with line <= 0 are never suppressed by inline markers.
func (m SuppressionMarker) Covers(ruleID string, line int) bool {
	if line <= 0 {
		return false
	}
	return strings.EqualFold(m.RuleID, ruleID) && line >= m.StartLine && line <= m.EndLine
}

type markerIdentity struct {
	ruleID string
	kind   string
	reason string
}

func (m SuppressionMarker) identity() markerIdentity {
	return markerIdentity{
		ruleID: strings.ToUpper(strings.TrimSpace(m.RuleID)),
		kind:   m.Kind,
		reason: strings.TrimSpace(m.Reason),
	}
}

var (
	// Matches // agentomniguard:ignore, // aog:ignore, # agentomniguard:ignore, # aog:ignore
	reLineSuppress = regexp.MustCompile(`(?://|#)\s*(?:agentomniguard|aog):ignore\s+([A-Za-z0-9:_.-]+)(?:\s+--\s*(.*))?`)
	// Matches <!-- agentomniguard:ignore AOG-NG-001 -- reason -->
	reHTMLSuppress = regexp.MustCompile(`<!--\s*(?:agentomniguard|aog):ignore\s+([A-Za-z0-9:_.-]+)(?:\s+--\s*(.*?))?\s*-->`)
	// Matches @SuppressWarnings("agentomniguard:AOG-XXX-001") or array form
	reJavaSuppressWarn = regexp.MustCompile(`@(?:java\.lang\.)?SuppressWarnings\s*\(([^)]*)\)`)
	reQuotedDirective  = regexp.MustCompile(`"(?:agentomniguard|aog):([A-Za-z0-9:_.-]+)"`)
)

// ScanSuppressions extracts all inline suppression markers across supported comment syntaxes
// (//, #, <!-- -->, and Java @SuppressWarnings).
func ScanSuppressions(source string) []SuppressionMarker {
	lines := splitLines(source)
	var markers []SuppressionMarker

	for i, lineText := range lines {
		lineNum := i + 1
		if m := reLineSuppress.FindStringSubmatch(lineText); m != nil {
			markers = append(markers, SuppressionMarker{
				RuleID:     strings.TrimSpace(m[1]),
				Kind:       SuppressionKindLine,
				StartLine:  lineNum,
				EndLine:    lineNum + 1,
				MarkerLine: lineNum,
				Reason:     strings.TrimSpace(m[2]),
			})
			continue
		}
		if m := reHTMLSuppress.FindStringSubmatch(lineText); m != nil {
			markers = append(markers, SuppressionMarker{
				RuleID:     strings.TrimSpace(m[1]),
				Kind:       SuppressionKindLine,
				StartLine:  lineNum,
				EndLine:    lineNum + 1,
				MarkerLine: lineNum,
				Reason:     strings.TrimSpace(m[2]),
			})
			continue
		}
		if strings.Contains(lineText, "SuppressWarnings") {
			if m := reJavaSuppressWarn.FindStringSubmatch(lineText); m != nil {
				directives := reQuotedDirective.FindAllStringSubmatch(m[1], -1)
				if len(directives) > 0 {
					endLine := estimateElementEndLine(lines, i)
					reason := trailingSlashComment(lineText)
					for _, d := range directives {
						markers = append(markers, SuppressionMarker{
							RuleID:     strings.TrimSpace(d[1]),
							Kind:       SuppressionKindElement,
							StartLine:  lineNum,
							EndLine:    endLine,
							MarkerLine: lineNum,
							Reason:     reason,
						})
					}
				}
			}
		}
	}

	sort.SliceStable(markers, func(i, j int) bool {
		return markers[i].MarkerLine < markers[j].MarkerLine
	})
	return markers
}

func trailingSlashComment(line string) string {
	idx := strings.LastIndex(line, "//")
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[idx+2:]), "--"))
}

// estimateElementEndLine finds the closing brace of the declaration annotated at lineIdx.
func estimateElementEndLine(lines []string, lineIdx int) int {
	depth := 0
	opened := false
	for i := lineIdx; i < len(lines); i++ {
		for _, ch := range lines[i] {
			switch ch {
			case '{':
				depth++
				opened = true
			case '}':
				depth--
				if opened && depth <= 0 {
					return i + 1
				}
			}
		}
		if !opened && strings.Contains(lines[i], ";") && i > lineIdx {
			return i + 1
		}
	}
	return len(lines)
}

// SuppressSingleSide removes findings covered by active markers (used symmetrically
// on both baseline and current so a removed suppression surfaces its finding as new).
func SuppressSingleSide(findings []model.Finding, markers []SuppressionMarker) []model.Finding {
	if len(markers) == 0 {
		return findings
	}
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		suppressed := false
		for _, m := range markers {
			if m.Covers(f.RuleID, f.Line) {
				suppressed = true
				break
			}
		}
		if !suppressed {
			out = append(out, f)
		}
	}
	return out
}

// EvaluateSuppressions identifies newly added markers (current - baseline by identity),
// enforces AOG-SUP-001 (missing reason) and AOG-SUP-002 (agent-added when disallowed),
// and returns the active markers to apply on current along with audit records and findings.
// A new marker that breaks either rule is not active: the finding it covers stays reported.
func EvaluateSuppressions(
	relPath string,
	currentMarkers []SuppressionMarker,
	baselineMarkers []SuppressionMarker,
	allowAgentAdded bool,
	changed LineRanges,
) (activeCurrent []SuppressionMarker, newSuppressions []model.Suppression, supFindings []model.Finding) {
	baseCounts := make(map[markerIdentity]int, len(baselineMarkers))
	for _, m := range baselineMarkers {
		baseCounts[m.identity()]++
	}

	byID := make(map[markerIdentity][]int)
	order := make([]markerIdentity, 0)
	for i, m := range currentMarkers {
		id := m.identity()
		if _, exists := byID[id]; !exists {
			order = append(order, id)
		}
		byID[id] = append(byID[id], i)
	}

	isNew := make(map[int]bool)
	for _, id := range order {
		indices := byID[id]
		surplus := len(indices) - baseCounts[id]
		if surplus <= 0 {
			continue
		}
		candidates := make([]int, len(indices))
		copy(candidates, indices)
		sort.Slice(candidates, func(a, b int) bool {
			ia, ib := candidates[a], candidates[b]
			inA := changed.Contains(currentMarkers[ia].MarkerLine)
			inB := changed.Contains(currentMarkers[ib].MarkerLine)
			if inA != inB {
				return inA
			}
			if currentMarkers[ia].MarkerLine != currentMarkers[ib].MarkerLine {
				return currentMarkers[ia].MarkerLine < currentMarkers[ib].MarkerLine
			}
			return ia < ib
		})
		for _, idx := range candidates[:surplus] {
			isNew[idx] = true
		}
	}

	for i, m := range currentMarkers {
		if !isNew[i] {
			activeCurrent = append(activeCurrent, m)
			continue
		}
		newSuppressions = append(newSuppressions, model.Suppression{
			RuleID: m.RuleID,
			File:   relpath.Slash(relPath),
			Line:   m.MarkerLine,
			Kind:   m.Kind,
			Reason: m.Reason,
		})
		if !allowAgentAdded {
			// Disallowed: emit BLOCKER AOG-SUP-002 and do NOT add to activeCurrent.
			msg := fmt.Sprintf("Agent-added suppression for %s is disallowed by suppressions.allowAgentAdded=false.", m.RuleID)
			supFindings = append(supFindings, model.Finding{
				RuleID:      RuleSuppressionAgentAdded,
				Title:       "Agent-added suppression disallowed",
				Category:    model.CategorySuppression,
				Severity:    model.SeverityBlocker,
				Engine:      "diff",
				File:        relpath.Slash(relPath),
				Line:        m.MarkerLine,
				Message:     msg,
				Remediation: "Remove the suppression and fix the underlying finding. If it is a genuine false positive, stop and explain it to the user.",
				Fingerprint: ComputeFingerprint(RuleSuppressionAgentAdded, relPath, msg),
			})
			continue
		}
		if strings.TrimSpace(m.Reason) != "" {
			activeCurrent = append(activeCurrent, m)
		} else {
			msg := fmt.Sprintf("Suppression for %s has no reason, so it has no effect.", m.RuleID)
			supFindings = append(supFindings, model.Finding{
				RuleID:      RuleSuppressionNoReason,
				Title:       "Suppression without reason",
				Category:    model.CategorySuppression,
				Severity:    model.SeverityMajor,
				Engine:      "ast",
				File:        relpath.Slash(relPath),
				Line:        m.MarkerLine,
				Message:     msg,
				Remediation: `Add "-- <reason>" explaining why this finding is a genuine false positive.`,
				Fingerprint: ComputeFingerprint(RuleSuppressionNoReason, relPath, msg),
			})
		}
	}
	return activeCurrent, newSuppressions, supFindings
}
