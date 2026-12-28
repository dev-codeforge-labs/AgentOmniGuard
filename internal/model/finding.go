package model

import "time"

// Fingerprint is a line-independent stable identity of a finding (16-hex SHA-256 prefix).
type Fingerprint string

// Finding is a single problem reported by any analyzer, compiler, test runner, or gate check.
type Finding struct {
	RuleID      string            `json:"ruleId"`
	Title       string            `json:"title"`
	Category    Category          `json:"category"`
	Severity    Severity          `json:"severity"`
	Engine      string            `json:"engine"`
	Language    string            `json:"language,omitempty"`
	File        string            `json:"file,omitempty"` // project-relative, forward slashes
	Line        int               `json:"line"`           // 1-based, 0 when unknown
	Column      int               `json:"column"`         // 1-based, 0 when unknown
	EndLine     int               `json:"endLine"`        // 1-based, 0 when unknown
	Message     string            `json:"message"`
	Remediation string            `json:"remediation"`
	Snippet     string            `json:"snippet,omitempty"`
	Detail      map[string]string `json:"detail,omitempty"`
	Fingerprint Fingerprint       `json:"fingerprint"`
}

// Suppression records an inline suppression marker discovered in source code.
type Suppression struct {
	RuleID string `json:"ruleId"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Kind   string `json:"kind"` // "line" or "element"
	Reason string `json:"reason"`
}

// Escalation captures the loop-detection outcome for a gate run.
type Escalation struct {
	Level       int    `json:"level"`    // 0..3
	Detector    string `json:"detector"` // repeat | oscillation | no-progress | stop-guard | max-blocked
	Attempts    int    `json:"attempts"`
	Guidance    string `json:"guidance,omitempty"`
	HandoffPath string `json:"handoffPath,omitempty"`
}

// GateResult is the structured outcome of running a gate.
type GateResult struct {
	Gate            GateKind      `json:"gate"`
	Verdict         Verdict       `json:"verdict"`
	Blocking        []Finding     `json:"blocking"`
	Advisory        []Finding     `json:"advisory"`
	Unverified      []string      `json:"unverified,omitempty"` // what could not be checked and why
	Escalation      *Escalation   `json:"escalation,omitempty"`
	Solution        string        `json:"solution,omitempty"`
	FullReportPath  string        `json:"fullReportPath,omitempty"`
	NewSuppressions []Suppression `json:"newSuppressions,omitempty"`
	Elapsed         time.Duration `json:"elapsed"`
}
