package model

import (
	"encoding/json"
	"fmt"
	"strings"
)

// AgentKind identifies which AI coding CLI invoked AgentOmniGuard.
type AgentKind string

const (
	AgentClaude      AgentKind = "claude"
	AgentGemini      AgentKind = "gemini"
	AgentCodex       AgentKind = "codex"
	AgentAntigravity AgentKind = "antigravity"
	AgentManual      AgentKind = "manual"
)

// HookAgents lists the agents whose hooks can be installed.
var HookAgents = []AgentKind{AgentClaude, AgentGemini, AgentCodex, AgentAntigravity}

// ParseAgentKind parses "claude|gemini|codex|antigravity|manual" case-insensitively. "agy" is the
// command of Antigravity.
func ParseAgentKind(raw string) (AgentKind, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "claude":
		return AgentClaude, true
	case "gemini":
		return AgentGemini, true
	case "codex":
		return AgentCodex, true
	case "antigravity", "agy":
		return AgentAntigravity, true
	case "manual":
		return AgentManual, true
	default:
		return "", false
	}
}

func (a AgentKind) DisplayName() string {
	switch a {
	case AgentClaude:
		return "Claude Code"
	case AgentGemini:
		return "Gemini CLI"
	case AgentCodex:
		return "Codex"
	case AgentAntigravity:
		return "Antigravity"
	case AgentManual:
		return "Manual"
	default:
		return string(a)
	}
}

// GateKind identifies which evaluation gate is being run.
type GateKind string

const (
	GatePreEdit   GateKind = "pre-edit"
	GatePostEdit  GateKind = "post-edit"
	GateEndOfTurn GateKind = "end-of-turn"
	GateTurnStart GateKind = "turn-start"
)

// ParseGateKind parses "pre-edit|post-edit|end-of-turn|turn-start" case-insensitively.
func ParseGateKind(raw string) (GateKind, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pre-edit":
		return GatePreEdit, true
	case "post-edit":
		return GatePostEdit, true
	case "end-of-turn":
		return GateEndOfTurn, true
	case "turn-start":
		return GateTurnStart, true
	default:
		return "", false
	}
}

// ConcernsTools reports whether the gate is attached to a tool invocation
// (and therefore carries tool_name and file changes).
func (g GateKind) ConcernsTools() bool {
	return g == GatePreEdit || g == GatePostEdit
}

// Severity ranks finding importance from most severe (BLOCKER) to least (INFO).
type Severity int

const (
	SeverityBlocker Severity = iota
	SeverityCritical
	SeverityMajor
	SeverityInfo
)

func (s Severity) String() string {
	switch s {
	case SeverityBlocker:
		return "BLOCKER"
	case SeverityCritical:
		return "CRITICAL"
	case SeverityMajor:
		return "MAJOR"
	case SeverityInfo:
		return "INFO"
	default:
		return fmt.Sprintf("Severity(%d)", int(s))
	}
}

// MarshalJSON writes the name, so that a report reader does not need the internal order.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON reads the name, or the number that earlier versions wrote.
func (s *Severity) UnmarshalJSON(data []byte) error {
	var name string
	if json.Unmarshal(data, &name) != nil {
		return json.Unmarshal(data, (*int)(s))
	}
	parsed, ok := ParseSeverity(name)
	if !ok {
		return fmt.Errorf("unknown severity %q", name)
	}
	*s = parsed
	return nil
}

// ParseSeverity parses BLOCKER|CRITICAL|MAJOR|INFO case-insensitively.
func ParseSeverity(raw string) (Severity, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "BLOCKER":
		return SeverityBlocker, true
	case "CRITICAL":
		return SeverityCritical, true
	case "MAJOR":
		return SeverityMajor, true
	case "INFO":
		return SeverityInfo, true
	default:
		return SeverityInfo, false
	}
}

// AtLeast reports whether s is at least as severe as other (BLOCKER >= CRITICAL >= MAJOR >= INFO).
func (s Severity) AtLeast(other Severity) bool {
	return s <= other
}

// Category classifies a finding's domain. Values are ordered by report priority.
type Category string

const (
	CategorySyntax           Category = "SYNTAX"
	CategoryCompilation      Category = "COMPILATION"
	CategoryTestFailure      Category = "TEST_FAILURE"
	CategoryTestIntegrity    Category = "TEST_INTEGRITY"
	CategorySecret           Category = "SECRET"
	CategorySecurity         Category = "SECURITY"
	CategoryMigration        Category = "MIGRATION"
	CategoryReliability      Category = "RELIABILITY"
	CategoryConcurrency      Category = "CONCURRENCY"
	CategoryResilience       Category = "RESILIENCE"
	CategoryFramework        Category = "FRAMEWORK"
	CategoryPerformance      Category = "PERFORMANCE"
	CategoryDependency       Category = "DEPENDENCY"
	CategoryAPICompatibility Category = "API_COMPATIBILITY"
	CategoryConfig           Category = "CONFIG"
	CategoryAIDebris         Category = "AI_DEBRIS"
	CategoryArchitecture     Category = "ARCHITECTURE"
	CategorySuppression      Category = "SUPPRESSION"
	CategoryInfrastructure   Category = "INFRASTRUCTURE"
)

// Priority returns the report sorting rank (lower = shown earlier).
func (c Category) Priority() int {
	switch c {
	case CategorySyntax:
		return 0
	case CategoryCompilation:
		return 1
	case CategoryTestFailure:
		return 2
	case CategoryTestIntegrity:
		return 3
	case CategorySecret:
		return 4
	case CategorySecurity:
		return 5
	case CategoryMigration:
		return 6
	case CategoryReliability:
		return 7
	case CategoryConcurrency:
		return 8
	case CategoryResilience:
		return 9
	case CategoryFramework:
		return 10
	case CategoryPerformance:
		return 11
	case CategoryDependency:
		return 12
	case CategoryAPICompatibility:
		return 13
	case CategoryConfig:
		return 14
	case CategoryAIDebris:
		return 15
	case CategoryArchitecture:
		return 16
	case CategorySuppression:
		return 17
	case CategoryInfrastructure:
		return 18
	default:
		return 99
	}
}

// Verdict represents the outcome of a gate evaluation, ordered from mildest to strictest.
type Verdict int

const (
	VerdictPass Verdict = iota
	VerdictAdvise
	VerdictBlock
	VerdictHalt
)

func (v Verdict) String() string {
	switch v {
	case VerdictPass:
		return "PASS"
	case VerdictAdvise:
		return "ADVISE"
	case VerdictBlock:
		return "BLOCK"
	case VerdictHalt:
		return "HALT"
	default:
		return fmt.Sprintf("Verdict(%d)", int(v))
	}
}

// ChangeType classifies how a file was affected by an edit tool.
type ChangeType string

const (
	ChangeAdd    ChangeType = "ADD"
	ChangeUpdate ChangeType = "UPDATE"
	ChangeDelete ChangeType = "DELETE"
	ChangeMove   ChangeType = "MOVE"
)
