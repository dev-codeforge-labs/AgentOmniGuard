package csharp

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
)

func (cf *csFile) checkTestIntegrityAST() []model.Finding {
	if !cf.isTest {
		return nil
	}
	var out []model.Finding
	root := cf.tree.Root()

	// AOG-TST-005: Trivial assertions (Assert.True(true), Assert.False(false), Assert.IsTrue(true), Assert.Equal(x, x))
	for _, inv := range cf.descendants(root, "invocation_expression") {
		fn := cf.childByField(inv, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(cf.txt(fn))
		args := cf.descendants(cf.childByField(inv, "arguments"), "argument")
		switch fnTxt {
		case "Assert.True", "Assert.IsTrue":
			if len(args) >= 1 && strings.TrimSpace(cf.txt(args[0])) == "true" {
				out = append(out, cf.makeFinding("AOG-TST-005", "Trivial assertion",
					model.CategoryTestIntegrity, model.SeverityCritical, inv,
					fmt.Sprintf("%s(true) can never fail.", fnTxt),
					"Assert a concrete result produced by the code under test."))
			}
		case "Assert.False", "Assert.IsFalse":
			if len(args) >= 1 && strings.TrimSpace(cf.txt(args[0])) == "false" {
				out = append(out, cf.makeFinding("AOG-TST-005", "Trivial assertion",
					model.CategoryTestIntegrity, model.SeverityCritical, inv,
					fmt.Sprintf("%s(false) can never fail.", fnTxt),
					"Assert a real condition from the code under test."))
			}
		case "Assert.Equal", "Assert.AreEqual":
			if len(args) >= 2 {
				a0 := strings.TrimSpace(cf.txt(args[0]))
				a1 := strings.TrimSpace(cf.txt(args[1]))
				if a0 == a1 && !strings.Contains(a0, "(") {
					out = append(out, cf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, inv,
						fmt.Sprintf("%s(%s, %s) compares a value with itself.", fnTxt, a0, a1),
						"Compare the expected value against the actual result of the code under test."))
				}
			}
		}
	}

	// AOG-TST-007: Catch swallowing assertions in test code
	for _, ts := range cf.descendants(root, "try_statement") {
		tryBody := cf.childByField(ts, "body")
		if tryBody == nil || !containsCSAssertion(cf.txt(tryBody)) {
			continue
		}
		for _, cc := range cf.descendants(ts, "catch_clause") {
			if cf.ancestor(cc, "try_statement") != ts {
				continue
			}
			ccTxt := cf.txt(cc)
			if strings.Contains(ccTxt, "Exception") || strings.Contains(ccTxt, "AssertFailed") || strings.Contains(ccTxt, "XunitException") || !strings.Contains(ccTxt, "(") {
				body := cf.childByField(cc, "body")
				if body != nil && len(cf.descendants(body, "throw_statement")) == 0 {
					out = append(out, cf.makeFinding("AOG-TST-007", "Assertion failure swallowed",
						model.CategoryTestIntegrity, model.SeverityCritical, cc,
						"Catch block around assertions swallows assertion failures without rethrowing.",
						"Remove the try/catch or use Assert.Throws<TExpected>(...)."))
				}
			}
		}
	}
	return out
}

func containsCSAssertion(s string) bool {
	return strings.Contains(s, "Assert.") || strings.Contains(s, ".Should()") || strings.Contains(s, ".Verify(")
}

func checkCSharpDiff(fc lang.FileContext) ([]model.Finding, error) {
	ext := strings.ToLower(filepath.Ext(fc.RelPath))
	base := strings.ToLower(filepath.Base(fc.RelPath))
	if ext == ".csproj" || base == "directory.packages.props" {
		var out []model.Finding
		out = append(out, checkCsprojSkipTests(fc)...)
		if !fc.Deleted && len(fc.Content) > 0 {
			diffF, _ := deps.CheckDiff(fc.RelPath, ParseCsprojDependencies(fc.Baseline), ParseCsprojDependencies(fc.Content))
			out = append(out, diffF...)
		}
		return out, nil
	}

	if ext != ".cs" || !fc.IsTest {
		return nil, nil
	}

	// AOG-TST-008: Test file deleted.
	if fc.Deleted && len(fc.Baseline) > 0 {
		rel := filepath.ToSlash(fc.RelPath)
		return []model.Finding{{
			RuleID:      "AOG-TST-008",
			Title:       "Test file deleted",
			Category:    model.CategoryTestIntegrity,
			Severity:    model.SeverityCritical,
			Engine:      "diff",
			Language:    "csharp",
			File:        rel,
			Line:        1,
			Message:     fmt.Sprintf("C# test file '%s' was deleted during this session.", filepath.Base(rel)),
			Remediation: "Restore the test file; if obsolete, inform the user instead of deleting it.",
			Fingerprint: change.ComputeFingerprint("AOG-TST-008", rel, "deleted"),
		}}, nil
	}

	if len(fc.Baseline) == 0 || len(fc.Content) == 0 {
		return nil, nil
	}

	bt, err := syntax.Parse(syntax.LangCSharp, fc.Baseline)
	if err != nil {
		return nil, nil
	}
	defer bt.Close()
	ct, err := syntax.Parse(syntax.LangCSharp, fc.Content)
	if err != nil {
		return nil, nil
	}
	defer ct.Close()
	if bt.HasError() || ct.HasError() {
		return nil, nil
	}

	bf := newCSFile(fc.RelPath, fc.Baseline, bt, true, fc.Stack, fc.Config)
	cf := newCSFile(fc.RelPath, fc.Content, ct, true, fc.Stack, fc.Config)
	return diffCSTestFiles(bf, cf), nil
}

type csTestSnap struct {
	name           string
	line           int
	stmtCount      int
	normalizedBody string
	assertCount    int
	disabled       bool
}

var (
	reCSTestAttrSkip = regexp.MustCompile(`(?i)\bSkip\s*=`)
	reCSAssertCall   = regexp.MustCompile(`\b(Assert\.\w+|\.Should\(\)|\.Verify\(|Assert\.)`)
)

func snapshotCSTests(cf *csFile) (map[string]csTestSnap, bool) {
	testAttrs := []string{"Fact", "Theory", "Test", "TestCase", "TestCaseSource", "TestMethod", "DataTestMethod"}
	disableAttrs := []string{"Ignore", "Skip", "Explicit"}

	classDisabled := false
	for _, cls := range cf.descendants(cf.tree.Root(), "class_declaration") {
		if cf.hasAttribute(cls, disableAttrs...) {
			classDisabled = true
		}
	}

	snaps := make(map[string]csTestSnap)
	for _, m := range cf.descendants(cf.tree.Root(), "method_declaration") {
		if !cf.hasAttribute(m, testAttrs...) {
			continue
		}
		mn := cf.childByField(m, "name")
		if mn == nil {
			continue
		}
		name := cf.txt(mn)
		sl, _ := cf.linesOf(m)
		body := cf.childByField(m, "body")
		stmtCount := 0
		normBody := ""
		assertCount := 0
		if body != nil {
			for i := 0; i < body.NamedChildCount(); i++ {
				if cf.nt(body.NamedChild(i)) != "comment" {
					stmtCount++
				}
			}
			bTxt := cf.txt(body)
			normBody = strings.Join(strings.Fields(bTxt), " ")
			assertCount = len(reCSAssertCall.FindAllStringIndex(bTxt, -1))
		}
		disabled := cf.hasAttribute(m, disableAttrs...)
		if !disabled {
			// Check xUnit [Fact(Skip = "...")] / [Theory(Skip = "...")]
			for i := 0; i < m.ChildCount(); i++ {
				c := m.Child(i)
				if cf.nt(c) == "attribute_list" && reCSTestAttrSkip.MatchString(cf.txt(c)) {
					disabled = true
					break
				}
			}
		}
		snaps[name] = csTestSnap{
			name:           name,
			line:           sl,
			stmtCount:      stmtCount,
			normalizedBody: normBody,
			assertCount:    assertCount,
			disabled:       disabled,
		}
	}
	return snaps, classDisabled
}

func diffCSTestFiles(bf, cf *csFile) []model.Finding {
	baseTests, baseClassDis := snapshotCSTests(bf)
	curTests, curClassDis := snapshotCSTests(cf)

	var out []model.Finding
	if !baseClassDis && curClassDis {
		out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
			model.CategoryTestIntegrity, model.SeverityBlocker, 1, 1, 1,
			"C# test class was disabled with [Ignore]/[Skip].",
			"Remove the disabling attribute and fix the underlying failure."))
	}

	curBodies := make(map[string]bool, len(curTests))
	for _, ct := range curTests {
		if ct.normalizedBody != "" {
			curBodies[ct.normalizedBody] = true
		}
	}

	for name, bt := range baseTests {
		ct, exists := curTests[name]
		if !exists {
			if bt.normalizedBody != "" && curBodies[bt.normalizedBody] {
				continue
			}
			out = append(out, cf.makeFindingAt("AOG-TST-001", "Test method removed",
				model.CategoryTestIntegrity, model.SeverityCritical, 1, 1, 1,
				fmt.Sprintf("C# test method '%s' existed before the session and was removed.", name),
				"Restore the test method instead of deleting it."))
			continue
		}
		if !bt.disabled && ct.disabled {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("C# test method '%s' was disabled via Skip/[Ignore].", name),
				"Remove Skip/[Ignore] and fix the failing code."))
		}
		if bt.stmtCount > 0 && ct.stmtCount == 0 {
			out = append(out, cf.makeFindingAt("AOG-TST-006", "Test body emptied",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("C# test method '%s' had %d statement(s) and is now empty.", name, bt.stmtCount),
				"Restore the test body and fix the code under test."))
			continue
		}
		if ct.assertCount < bt.assertCount {
			out = append(out, cf.makeFindingAt("AOG-TST-003", "Assertions removed",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("C# test method '%s' lost assertions (%d -> %d).", name, bt.assertCount, ct.assertCount),
				"Restore the removed assertions and fix the production code."))
		}
	}

	for name, ct := range curTests {
		if _, existed := baseTests[name]; !existed && ct.disabled {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("New C# test method '%s' is marked Skip/[Ignore].", name),
				"Enable the test and make it pass."))
		}
	}
	return out
}

var csprojSkipPatterns = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?i)<IsTestProject>\s*false\s*</IsTestProject>`), "<IsTestProject>false</IsTestProject>"},
	{regexp.MustCompile(`(?i)<RunTests>\s*false\s*</RunTests>`), "<RunTests>false</RunTests>"},
}

func checkCsprojSkipTests(fc lang.FileContext) []model.Finding {
	if fc.Deleted || len(fc.Content) == 0 {
		return nil
	}
	baseText := string(fc.Baseline)
	curText := string(fc.Content)
	lines := strings.Split(strings.ReplaceAll(curText, "\r\n", "\n"), "\n")

	var out []model.Finding
	for _, pat := range csprojSkipPatterns {
		if len(pat.re.FindAllStringIndex(curText, -1)) > len(pat.re.FindAllStringIndex(baseText, -1)) {
			ln := 1
			for i, l := range lines {
				if pat.re.MatchString(l) {
					ln = i + 1
					break
				}
			}
			rel := filepath.ToSlash(fc.RelPath)
			out = append(out, model.Finding{
				RuleID:      "AOG-TST-009",
				Title:       "Tests skipped by build configuration",
				Category:    model.CategoryTestIntegrity,
				Severity:    model.SeverityBlocker,
				Engine:      "diff",
				Language:    "csharp",
				File:        rel,
				Line:        ln,
				Message:     fmt.Sprintf("Project file disables test execution (%s).", pat.desc),
				Remediation: "Remove the test-disabling property so 'dotnet test' runs all tests.",
				Fingerprint: change.ComputeFingerprint("AOG-TST-009", rel, pat.desc),
			})
		}
	}
	return out
}
