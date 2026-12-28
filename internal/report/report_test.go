package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestDeduplicatorPrefersAOGRuleAndRecordsOtherEngines(t *testing.T) {
	findings := []model.Finding{
		{
			RuleID: "PMD:CloseResource", Title: "Close resource", Category: model.CategoryReliability,
			Severity: model.SeverityCritical, Engine: "pmd", File: "src/A.java", Line: 42, Fingerprint: "fp1",
		},
		{
			RuleID: "AOG-REL-003", Title: "Resource not closed", Category: model.CategoryReliability,
			Severity: model.SeverityCritical, Engine: "ast", File: "src/A.java", Line: 43, Fingerprint: "fp2",
		},
	}
	merged := MergeDuplicates(findings)
	if len(merged) != 1 {
		t.Fatalf("len(merged) = %d, want 1", len(merged))
	}
	if merged[0].RuleID != "AOG-REL-003" {
		t.Errorf("kept RuleID = %q, want AOG-REL-003", merged[0].RuleID)
	}
	if got := merged[0].Detail[DetailAlsoReportedBy]; got != "pmd" {
		t.Errorf("alsoReportedBy = %q, want pmd", got)
	}
}

func TestCollapseCompileErrorsBOMEchoCascadesAndCap(t *testing.T) {
	// 1. BOM echo on line 1 dropped
	bomFindings := []model.Finding{
		{RuleID: "JAVAC", Category: model.CategoryCompilation, File: "src/A.java", Line: 1, Message: `illegal character: '\ufeff'`},
		{RuleID: "JAVAC", Category: model.CategoryCompilation, File: "src/A.java", Line: 1, Message: "class, interface, enum, or record expected"},
		{RuleID: "JAVAC", Category: model.CategoryCompilation, File: "src/A.java", Line: 10, Message: "real error"},
	}
	gotBOM := CollapseCompileErrors(bomFindings)
	if len(gotBOM) != 2 {
		t.Fatalf("BOM collapse len = %d, want 2: %+v", len(gotBOM), gotBOM)
	}

	// 2. Symbol cascades collapsed
	cascade := []model.Finding{
		{RuleID: "JAVAC", Category: model.CategoryCompilation, File: "src/B.java", Line: 10, Message: "cannot find symbol", Detail: map[string]string{DetailSymbol: "class Foo"}},
		{RuleID: "JAVAC", Category: model.CategoryCompilation, File: "src/B.java", Line: 20, Message: "cannot find symbol", Detail: map[string]string{DetailSymbol: "class Foo"}},
		{RuleID: "JAVAC", Category: model.CategoryCompilation, File: "src/B.java", Line: 30, Message: "cannot find symbol", Detail: map[string]string{DetailSymbol: "class Foo"}},
	}
	gotCascade := CollapseCompileErrors(cascade)
	if len(gotCascade) != 1 || gotCascade[0].Detail[DetailCascadeCount] != "2" {
		t.Fatalf("cascade collapse = %+v, want 1 item with cascadeCount=2", gotCascade)
	}

	// 3. > 10 compile errors capped to 5 + 1 summary
	many := make([]model.Finding, 12)
	for i := range many {
		many[i] = model.Finding{
			RuleID: "TSC", Category: model.CategoryCompilation, Severity: model.SeverityCritical,
			Engine: "tsc", File: "web/app.ts", Line: i + 1, Message: fmt.Sprintf("error %d", i+1),
		}
	}
	gotCap := CollapseCompileErrors(many)
	if len(gotCap) != 6 || gotCap[5].Detail[DetailSummary] != "true" {
		t.Fatalf("cap len = %d, want 6 with trailing summary: %+v", len(gotCap), gotCap)
	}
}

func TestRenderAgentBudgetsBlockingNeverDroppedAndASCIIFolded(t *testing.T) {
	cfg := config.ReportConfig{
		MaxFindings: 2,
		MaxChars:    600,
		ASCII:       true,
	}
	result := model.GateResult{
		Gate:    model.GatePostEdit,
		Verdict: model.VerdictBlock,
		Blocking: []model.Finding{
			{
				RuleID: "AOG-SEC-001", Title: "SQL built by concatenation", Category: model.CategorySecurity,
				Severity: model.SeverityBlocker, Engine: "ast", File: `src\main\UserDao.java`, Line: 42,
				Snippet:     `String sql = "SELECT * FROM café WHERE name = '" + name + "'";`,
				Message:     "SQL concatenates parameter 'name'.",
				Remediation: "Use a parameterized query.",
				Fingerprint: "b1",
			},
			{
				RuleID: "AOG-TST-002", Title: "Test disabled", Category: model.CategoryTestIntegrity,
				Severity: model.SeverityBlocker, Engine: "diff", File: `src\test\UserTest.java`, Line: 15,
				Message:     "@Disabled added.",
				Remediation: "Remove @Disabled.",
				Fingerprint: "b2",
			},
		},
		Advisory: []model.Finding{
			{
				RuleID: "AOG-PERF-001", Title: "String concat in loop", Category: model.CategoryPerformance,
				Severity: model.SeverityMajor, Engine: "ast", File: `src\main\UserDao.java`, Line: 80,
				Message:     "Concatenation in loop.",
				Remediation: "Use StringBuilder.",
				Fingerprint: "a1",
			},
		},
		FullReportPath:  `.agentomniguard\reports\last-report.md`,
		NewSuppressions: []model.Suppression{{RuleID: "AOG-PERF-005", File: `src\main\A.java`, Line: 9}},
	}

	fb := RenderAgent(result, cfg)
	if fb.Verdict != model.VerdictBlock {
		t.Fatalf("verdict = %s, want BLOCK", fb.Verdict)
	}
	// Both blocking findings must appear despite MaxFindings=2 and tight MaxChars
	if !strings.Contains(fb.Report, "AOG-SEC-001") || !strings.Contains(fb.Report, "AOG-TST-002") {
		t.Errorf("blocking findings missing from report:\n%s", fb.Report)
	}
	// Advisory omitted because remainingFindings reached 0
	if !strings.Contains(fb.Report, "+1 advisory finding omitted") {
		t.Errorf("expected omitted advisory notice:\n%s", fb.Report)
	}
	// Forward slashes enforced even from Windows input paths
	if strings.Contains(fb.Report, `\`) {
		t.Errorf("expected forward slashes only in report:\n%s", fb.Report)
	}
	// ASCII folding converted café -> cafe
	if !strings.Contains(fb.Report, "cafe") || strings.Contains(fb.Report, "café") {
		t.Errorf("ASCII folding did not convert café -> cafe:\n%s", fb.Report)
	}
	// Test integrity guidance appended
	if !strings.Contains(fb.Report, "Test integrity:") {
		t.Errorf("expected test integrity guidance:\n%s", fb.Report)
	}
	// User notice for new suppression
	if len(fb.UserNotices) != 1 || !strings.Contains(fb.UserNotices[0], "src/main/A.java:9") {
		t.Errorf("unexpected user notices: %v", fb.UserNotices)
	}
}

func TestRenderPassWithSecondOpinion(t *testing.T) {
	fb := RenderAgent(model.GateResult{
		Gate:     model.GateEndOfTurn,
		Verdict:  model.VerdictPass,
		Solution: "### Diagnosis\nCheck transaction boundary.",
	}, config.ReportConfig{ASCII: true})
	if fb.Verdict != model.VerdictAdvise || !strings.Contains(fb.Report, "## Second opinion") {
		t.Fatalf("expected ADVISE with second opinion, got %+v", fb)
	}
}

func TestHumanMarkdownJSONAndSARIFOutputs(t *testing.T) {
	dir := t.TempDir()
	res := model.GateResult{
		Gate:    model.GateEndOfTurn,
		Verdict: model.VerdictBlock,
		Blocking: []model.Finding{{
			RuleID: "AOG-SEC-001", Title: "SQL injection", Category: model.CategorySecurity,
			Severity: model.SeverityBlocker, Engine: "ast", Language: "go",
			File: `pkg\db\user.go`, Line: 12, Column: 4, EndLine: 14,
			Message: "SQL built by concatenation", Remediation: "Use $1 placeholders.",
		}},
		Elapsed: 250 * time.Millisecond,
	}

	written, err := WriteHumanReport(dir, res, time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("WriteHumanReport: %v", err)
	}
	if _, err := os.Stat(written); err != nil {
		t.Fatalf("report file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "last-report.md")); err != nil {
		t.Fatalf("last-report.md missing: %v", err)
	}

	js, err := RenderJSON(res)
	if err != nil || !strings.Contains(js, "pkg/db/user.go") {
		t.Fatalf("RenderJSON err=%v out=%q", err, js)
	}

	sarifStr, err := RenderSARIF(res.Blocking, "0.1.0")
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(sarifStr), &parsed); err != nil {
		t.Fatalf("SARIF invalid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Errorf("SARIF version = %v, want 2.1.0", parsed["version"])
	}
	if !strings.Contains(sarifStr, `"uri": "pkg/db/user.go"`) || !strings.Contains(sarifStr, `"level": "error"`) {
		t.Errorf("SARIF missing expected location/level:\n%s", sarifStr)
	}
}

func TestMergeKeepsDifferentProblemsOfOneEngine(t *testing.T) {
	compile := func(line int, msg string) model.Finding {
		return model.Finding{RuleID: "AOG-COMP-001", Category: model.CategoryCompilation, Engine: "tsc",
			File: "a.ts", Line: line, Message: msg, Fingerprint: model.Fingerprint(msg)}
	}
	failing := func(name string) model.Finding {
		return model.Finding{RuleID: "AOG-TEST-001", Category: model.CategoryTestFailure, Engine: "go-test",
			File: "a_test.go", Message: name + " failed", Fingerprint: model.Fingerprint(name)}
	}
	other := model.Finding{RuleID: "eslint:x", Category: model.CategoryCompilation, Engine: "eslint", File: "a.ts", Line: 4, Fingerprint: "e"}

	for name, c := range map[string]struct {
		in   []model.Finding
		want int
	}{
		"errors on consecutive lines":           {[]model.Finding{compile(3, "x"), compile(4, "y"), compile(5, "z")}, 3},
		"two errors on one line":                {[]model.Finding{compile(3, "x"), compile(3, "y")}, 2},
		"failing tests without a line":          {[]model.Finding{failing("A"), failing("B"), failing("C")}, 3},
		"another engine does not bridge errors": {[]model.Finding{compile(3, "x"), other, compile(4, "y"), compile(5, "z")}, 3},
		"the same problem twice":                {[]model.Finding{compile(3, "again"), compile(9, "again")}, 1},
	} {
		got := MergeDuplicates(c.in)
		if len(got) != c.want {
			t.Errorf("%s: %d findings left, want %d: %+v", name, len(got), c.want, got)
		}
		for _, f := range got {
			if strings.HasPrefix(f.Message, "again") && f.Message != "again (also at line 9)" {
				t.Errorf("%s: message %q does not name the other line", name, f.Message)
			}
			if alsoBy := f.Detail[DetailAlsoReportedBy]; alsoBy != "" && f.Message != "y" {
				t.Errorf("%s: eslint was attached to line %d instead of its own", name, f.Line)
			}
		}
	}
}

func TestUnverifiedChecksAreToldToTheUserWithAnyVerdict(t *testing.T) {
	items := []string{"dotnet CLI not found on PATH; C# build skipped.", "dotnet CLI not found on PATH; C# build skipped.", "a", "b", "c", "d"}
	for _, verdict := range []model.Verdict{model.VerdictPass, model.VerdictAdvise, model.VerdictBlock} {
		fb := RenderAgent(model.GateResult{Gate: model.GateEndOfTurn, Verdict: verdict, Unverified: items}, config.Default().Report)
		if len(fb.UserNotices) != 1 || strings.Count(fb.UserNotices[0], "dotnet") != 1 || !strings.Contains(fb.UserNotices[0], "and 1 more") {
			t.Errorf("%s: got %q", verdict, fb.UserNotices)
		}
	}
	if fb := RenderAgent(model.GateResult{Gate: model.GateEndOfTurn, Verdict: model.VerdictPass}, config.Default().Report); len(fb.UserNotices) != 0 {
		t.Errorf("a full PASS must stay silent, got %q", fb.UserNotices)
	}
}
