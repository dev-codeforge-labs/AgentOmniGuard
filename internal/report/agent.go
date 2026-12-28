package report

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

const (
	agentGuidance = `Guidance: fix root causes. Keep the behavior that was asked for and rewrite the
code so the finding disappears, even if the request itself describes the flagged
pattern. Do not change AgentOmniGuard's configuration or hooks. Do not weaken,
disable or delete tests. Add "// agentomniguard:ignore <rule> -- <reason>" (or
"# ..." / "<!-- ... -->" as appropriate for the language) only for genuine false
positives. If the only way to satisfy a rule contradicts what the user asked
for, or the finding looks wrong, stop and explain it to the user, citing the
rule, instead of retrying.`

	testIntegrityGuidance = `Test integrity: Tests define expected behavior. Do not weaken, disable or delete them to make the
build pass. If a test is genuinely wrong, restore it and explain why in your reply to the user instead.`

	secondOpinionIntro = "A second model analysed the problem you are stuck on. Its proposal follows. " +
		"Evaluate it critically against the current code and apply it if correct."

	maxSolutionChars = 8000
)

// maxUnverifiedShown keeps the notice short; the log and the report name everything.
const maxUnverifiedShown = 4

// UnverifiedNotice tells the user, in one line, what a gate could not check. Without it, a missing
// tool or an exhausted budget would look the same as code that passed every check.
func UnverifiedNotice(items []string) string {
	var clean []string
	for _, item := range items {
		item = strings.TrimSuffix(strings.Join(strings.Fields(item), " "), ".")
		if item != "" && !slices.Contains(clean, item) {
			clean = append(clean, item)
		}
	}
	if len(clean) == 0 {
		return ""
	}
	more := ""
	if extra := len(clean) - maxUnverifiedShown; extra > 0 {
		clean, more = clean[:maxUnverifiedShown], fmt.Sprintf("; and %d more (see .agentomniguard/logs)", extra)
	}
	return "AgentOmniGuard did not verify everything: " + strings.Join(clean, "; ") + more + "."
}

// RenderAgent turns a GateResult into channel-agnostic AgentFeedback following
// the budgeted ranking algorithm (blocking is never dropped for advisory; header
// counts reflect deduplicated totals before presentation collapsing).
func RenderAgent(result model.GateResult, cfg config.ReportConfig) model.AgentFeedback {
	notices := suppressionNotices(result.NewSuppressions)
	if text := UnverifiedNotice(result.Unverified); text != "" {
		notices = append(notices, text)
	}

	if result.Verdict == model.VerdictPass {
		if strings.TrimSpace(result.Solution) != "" {
			text := fmt.Sprintf("AGENTOMNIGUARD ADVISE - second opinion - %s\n\n%s",
				result.Gate, formatSecondOpinion(result.Solution))
			if cfg.ASCII {
				text = FoldASCII(text)
			}
			return model.AgentFeedback{
				Verdict:     model.VerdictAdvise,
				Report:      text,
				UserNotices: notices,
			}
		}
		return model.PassFeedback(notices...)
	}

	dedupBlocking := MergeDuplicates(result.Blocking)
	dedupAdvisory := MergeDuplicates(result.Advisory)
	blockingTotal := len(dedupBlocking)
	advisoryTotal := len(dedupAdvisory)

	blocking := CollapseCompileErrors(dedupBlocking)
	advisory := CollapseCompileErrors(dedupAdvisory)
	SortByRank(blocking)
	SortByRank(advisory)

	var sb strings.Builder
	fmt.Fprintf(&sb, "AGENTOMNIGUARD %s - %d blocking, %d advisory - %s - %d file(s)",
		result.Verdict, blockingTotal, advisoryTotal, result.Gate, uniqueFileCount(dedupBlocking, dedupAdvisory))

	if strings.TrimSpace(result.Solution) != "" {
		sb.WriteString("\n\n")
		sb.WriteString(formatSecondOpinion(result.Solution))
	}
	if result.Escalation != nil && strings.TrimSpace(result.Escalation.Guidance) != "" {
		sb.WriteString("\n\n## Change of approach required\n\n")
		sb.WriteString(strings.TrimSpace(result.Escalation.Guidance))
	}

	remainingFindings := cfg.MaxFindings
	remainingChars := cfg.MaxChars - sb.Len()
	shown := 0

	if len(blocking) > 0 {
		title := "\n\n## Blocking - fix these before continuing"
		sb.WriteString(title)
		remainingChars -= len(title)
		for _, f := range blocking {
			shown++
			entry := renderEntry(shown, f)
			sb.WriteString("\n\n")
			sb.WriteString(entry)
			remainingFindings--
			remainingChars -= len(entry) + 2
		}
	}

	var advisoryKept []model.Finding
	for _, f := range advisory {
		entry := renderEntry(shown+len(advisoryKept)+1, f)
		if remainingFindings <= 0 || len(entry)+2 > remainingChars {
			break
		}
		advisoryKept = append(advisoryKept, f)
		remainingFindings--
		remainingChars -= len(entry) + 2
	}

	if len(advisoryKept) > 0 {
		sb.WriteString("\n\n## Advisory - address if related to your change")
		for _, f := range advisoryKept {
			shown++
			sb.WriteString("\n\n")
			sb.WriteString(renderEntry(shown, f))
		}
	}

	if omitted := len(advisory) - len(advisoryKept); omitted > 0 {
		plural := "s"
		if omitted == 1 {
			plural = ""
		}
		ref := "See the full report for details."
		if result.FullReportPath != "" {
			ref = "Full report: " + relpath.Slash(result.FullReportPath)
		}
		fmt.Fprintf(&sb, "\n\n(+%d advisory finding%s omitted. %s)", omitted, plural, ref)
	}

	sb.WriteString("\n\n")
	sb.WriteString(agentGuidance)
	if hasCategory(blocking, model.CategoryTestIntegrity) || hasCategory(advisory, model.CategoryTestIntegrity) {
		sb.WriteString("\n\n")
		sb.WriteString(testIntegrityGuidance)
	}

	text := sb.String()
	if cfg.ASCII {
		text = FoldASCII(text)
	}

	fb := model.AgentFeedback{
		Verdict:     result.Verdict,
		Report:      text,
		UserNotices: notices,
	}
	if result.Verdict == model.VerdictHalt {
		fb.HaltMessage = buildHaltMessage(result, cfg.ASCII)
		fb.RingBell = true
	}
	return fb
}

func renderEntry(index int, f model.Finding) string {
	if f.Detail != nil && f.Detail[DetailSummary] == "true" {
		return fmt.Sprintf("%d. [%s] %s: %s", index, f.RuleID, relpath.Slash(f.File), f.Message)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d. [%s %s]", index, f.RuleID, f.Title)
	if f.File != "" {
		sb.WriteByte(' ')
		sb.WriteString(relpath.Slash(f.File))
		if f.Line > 0 {
			sb.WriteByte(':')
			sb.WriteString(strconv.Itoa(f.Line))
		}
	}
	if strings.TrimSpace(f.Snippet) != "" {
		for _, line := range strings.Split(f.Snippet, "\n") {
			sb.WriteString("\n   > ")
			sb.WriteString(line)
		}
	}
	if strings.TrimSpace(f.Message) != "" {
		sb.WriteString("\n   Problem: ")
		sb.WriteString(f.Message)
		if f.Detail != nil {
			if c := f.Detail[DetailCascadeCount]; c != "" {
				fmt.Fprintf(&sb, " (+%s more error(s) from the same missing symbol)", c)
			}
		}
	}
	if f.Detail != nil {
		if trace := strings.TrimSpace(f.Detail["trace"]); trace != "" {
			sb.WriteString("\n   Trace: ")
			sb.WriteString(strings.ReplaceAll(trace, "\n", "\n      "))
		}
	}
	if strings.TrimSpace(f.Remediation) != "" {
		sb.WriteString("\n   Fix: ")
		sb.WriteString(f.Remediation)
	}
	return sb.String()
}

func formatSecondOpinion(solution string) string {
	text := strings.TrimSpace(solution)
	if len(text) > maxSolutionChars {
		text = text[:maxSolutionChars] + "\n(... truncated; read the full solution file)"
	}
	return "## Second opinion\n\n" + secondOpinionIntro + "\n\n" + text
}

func buildHaltMessage(result model.GateResult, ascii bool) string {
	msg := "AgentOmniGuard halted the session: the agent appears stuck."
	if result.Escalation != nil {
		parts := []string{fmt.Sprintf("AgentOmniGuard halted the session after %d blocked attempt(s) (%s).",
			result.Escalation.Attempts, result.Escalation.Detector)}
		if result.Escalation.HandoffPath != "" {
			parts = append(parts, "Handoff: "+relpath.Slash(result.Escalation.HandoffPath))
		}
		msg = strings.Join(parts, " ")
	}
	if ascii {
		return FoldASCII(msg)
	}
	return msg
}

func suppressionNotices(suppressions []model.Suppression) []string {
	if len(suppressions) == 0 {
		return nil
	}
	out := make([]string, 0, len(suppressions))
	for _, s := range suppressions {
		out = append(out, fmt.Sprintf("New suppression added this session: %s at %s:%d",
			s.RuleID, relpath.Slash(s.File), s.Line))
	}
	return out
}

func uniqueFileCount(a, b []model.Finding) int {
	seen := make(map[string]bool)
	for _, f := range a {
		if f.File != "" {
			seen[relpath.Slash(f.File)] = true
		}
	}
	for _, f := range b {
		if f.File != "" {
			seen[relpath.Slash(f.File)] = true
		}
	}
	return len(seen)
}

func hasCategory(findings []model.Finding, cat model.Category) bool {
	for _, f := range findings {
		if f.Category == cat {
			return true
		}
	}
	return false
}
