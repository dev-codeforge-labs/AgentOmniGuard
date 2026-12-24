package deps

import (
	"context"
	"errors"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestCVSSv3BaseScoreAndVersionComparison(t *testing.T) {
	// Log4Shell vector -> 10.0 CRITICAL
	score, ok := CVSSv3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
	if !ok || score != 10.0 || SeverityFromCVSS(score) != model.SeverityCritical {
		t.Fatalf("CVSS Log4Shell = (%.1f, %v), want 10.0 CRITICAL", score, ok)
	}
	// Medium vector -> 5.3 INFO
	med, ok := CVSSv3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
	if !ok || med != 5.3 || SeverityFromCVSS(med) != model.SeverityInfo {
		t.Fatalf("CVSS medium = (%.1f, %v), want 5.3 INFO", med, ok)
	}

	if CompareVersions("1.10.0", "1.2.9") <= 0 {
		t.Error("expected 1.10.0 > 1.2.9")
	}
	if !IsUnpinned("2.0.0-SNAPSHOT") || !IsUnpinned("LATEST") || IsUnpinned("2.0.0") {
		t.Error("IsUnpinned mismatch")
	}
}

type fakeOSVClient struct {
	vulns map[string][]Vulnerability
	err   error
}

func (f fakeOSVClient) QueryBatch(_ context.Context, _ []Dependency) (map[string][]Vulnerability, error) {
	return f.vulns, f.err
}

func TestCheckDiffAndCheckOSV(t *testing.T) {
	base := []Dependency{
		{Ecosystem: EcosystemMaven, Name: "org.example:lib", Version: "2.1.0", Line: 10},
	}
	cur := []Dependency{
		{Ecosystem: EcosystemMaven, Name: "org.example:lib", Version: "1.9.0", Line: 10},
		{Ecosystem: EcosystemMaven, Name: "org.bad:vuln", Version: "1.0.0", Line: 15},
		{Ecosystem: EcosystemMaven, Name: "org.snap:x", Version: "3.0.0-SNAPSHOT", Line: 20},
	}

	findings, changed := CheckDiff("pom.xml", base, cur)
	if len(changed) != 3 {
		t.Fatalf("expected 3 changed deps, got %d", len(changed))
	}
	ruleSet := make(map[string]bool)
	for _, f := range findings {
		ruleSet[f.RuleID] = true
	}
	for _, want := range []string{RuleDepAdded, RuleDepDowngraded, RuleDepUnpinned} {
		if !ruleSet[want] {
			t.Errorf("expected rule %s in diff findings, got %+v", want, findings)
		}
	}

	// OSV hit -> AOG-DEP-002
	osvFindings, note := CheckOSV(context.Background(), fakeOSVClient{
		vulns: map[string][]Vulnerability{
			"org.bad:vuln@1.0.0": {{ID: "GHSA-1234", Summary: "RCE", CVSS: 9.8, HasCVSS: true, Severity: model.SeverityCritical}},
		},
	}, "pom.xml", changed)
	if note != "" || len(osvFindings) != 1 || osvFindings[0].RuleID != RuleDepVuln || osvFindings[0].Severity != model.SeverityCritical {
		t.Fatalf("OSV findings = %+v note=%q", osvFindings, note)
	}

	// OSV network failure -> non-blocking infrastructure note, 0 findings
	osvFail, noteFail := CheckOSV(context.Background(), fakeOSVClient{err: errors.New("offline")}, "pom.xml", changed)
	if len(osvFail) != 0 || noteFail == "" {
		t.Fatalf("expected offline note and 0 findings, got findings=%+v note=%q", osvFail, noteFail)
	}
}
