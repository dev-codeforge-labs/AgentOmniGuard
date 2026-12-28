package python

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

func (pf *pyFile) checkTestIntegrityAST() []model.Finding {
	if !pf.isTest {
		return nil
	}
	var out []model.Finding
	root := pf.tree.Root()

	// AOG-TST-005: Trivial assertions (`assert True`, `assert x == x`, `self.assertTrue(True)`, `self.assertEqual(x, x)`)
	for _, as := range pf.descendants(root, "assert_statement") {
		if as.NamedChildCount() == 0 {
			continue
		}
		expr := as.NamedChild(0)
		exprTxt := strings.TrimSpace(pf.txt(expr))
		if exprTxt == "True" || exprTxt == "1" {
			out = append(out, pf.makeFinding("AOG-TST-005", "Trivial assertion",
				model.CategoryTestIntegrity, model.SeverityCritical, as,
				fmt.Sprintf("'assert %s' can never fail.", exprTxt),
				"Assert a concrete result produced by the code under test."))
		} else if pf.nt(expr) == "comparison_operator" {
			parts := strings.Split(exprTxt, "==")
			if len(parts) == 2 {
				l := strings.TrimSpace(parts[0])
				r := strings.TrimSpace(parts[1])
				if l != "" && l == r && !strings.Contains(l, "(") {
					out = append(out, pf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, as,
						fmt.Sprintf("'assert %s == %s' compares a value with itself.", l, r),
						"Compare the expected value against the actual output of the code under test."))
				}
			}
		}
	}

	for _, call := range pf.descendants(root, "call") {
		fn := pf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(pf.txt(fn))
		pos, _ := pf.callArgs(call)
		switch {
		case strings.HasSuffix(fnTxt, ".assertTrue"):
			if len(pos) >= 1 && strings.TrimSpace(pf.txt(pos[0])) == "True" {
				out = append(out, pf.makeFinding("AOG-TST-005", "Trivial assertion",
					model.CategoryTestIntegrity, model.SeverityCritical, call,
					"assertTrue(True) can never fail.",
					"Assert a real condition produced by the code under test."))
			}
		case strings.HasSuffix(fnTxt, ".assertFalse"):
			if len(pos) >= 1 && strings.TrimSpace(pf.txt(pos[0])) == "False" {
				out = append(out, pf.makeFinding("AOG-TST-005", "Trivial assertion",
					model.CategoryTestIntegrity, model.SeverityCritical, call,
					"assertFalse(False) can never fail.",
					"Assert a real condition produced by the code under test."))
			}
		case strings.HasSuffix(fnTxt, ".assertEqual"):
			if len(pos) >= 2 {
				a0 := strings.TrimSpace(pf.txt(pos[0]))
				a1 := strings.TrimSpace(pf.txt(pos[1]))
				if a0 == a1 && !strings.Contains(a0, "(") {
					out = append(out, pf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, call,
						fmt.Sprintf("assertEqual(%s, %s) compares a value with itself.", a0, a1),
						"Compare the expected value against the actual result."))
				}
			}
		}
	}

	// AOG-TST-007: except swallowing assertions in test code
	for _, ts := range pf.descendants(root, "try_statement") {
		body := pf.childByField(ts, "body")
		if body == nil || !containsPyAssertion(pf.txt(body)) {
			continue
		}
		for _, ec := range pf.descendants(ts, "except_clause") {
			if pf.ancestor(ec, "try_statement") != ts {
				continue
			}
			ecTxt := pf.txt(ec)
			catchesAssert := isBareExcept(pf, ec) || strings.Contains(ecTxt, "AssertionError") ||
				strings.Contains(ecTxt, "Exception") || strings.Contains(ecTxt, "BaseException")
			if catchesAssert && len(pf.descendants(ec, "raise_statement")) == 0 {
				out = append(out, pf.makeFinding("AOG-TST-007", "Assertion failure swallowed",
					model.CategoryTestIntegrity, model.SeverityCritical, ec,
					"Except block around assertions swallows assertion failures without re-raising.",
					"Remove the try/except or use 'with pytest.raises(ExpectedError):'."))
			}
		}
	}

	return out
}

func containsPyAssertion(s string) bool {
	return strings.Contains(s, "assert ") || strings.Contains(s, "assert(") ||
		strings.Contains(s, ".assert") || strings.Contains(s, "pytest.raises")
}

func checkPythonDiff(fc lang.FileContext) ([]model.Finding, error) {
	base := strings.ToLower(filepath.Base(fc.RelPath))
	if isPythonManifest(base) || base == "pytest.ini" || base == "setup.cfg" {
		var out []model.Finding
		out = append(out, checkPytestConfigSkip(fc)...)
		if !fc.Deleted && len(fc.Content) > 0 && isPythonManifest(base) {
			baseDeps := ParsePythonDependencies(fc.RelPath, fc.Baseline)
			curDeps := ParsePythonDependencies(fc.RelPath, fc.Content)
			diffF, _ := deps.CheckDiff(fc.RelPath, baseDeps, deps.MarkLocked(fc.ProjectRoot, fc.RelPath, curDeps))
			out = append(out, diffF...)
		}
		return out, nil
	}

	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".py") || !fc.IsTest {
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
			Language:    "python",
			File:        rel,
			Line:        1,
			Message:     fmt.Sprintf("Python test file '%s' was deleted during this session.", filepath.Base(rel)),
			Remediation: "Restore the test file; if obsolete, inform the user instead of deleting it.",
			Fingerprint: change.ComputeFingerprint("AOG-TST-008", rel, "deleted"),
		}}, nil
	}

	if len(fc.Baseline) == 0 || len(fc.Content) == 0 {
		return nil, nil
	}

	bt, err := syntax.Parse(syntax.LangPython, fc.Baseline)
	if err != nil {
		return nil, nil
	}
	defer bt.Close()
	ct, err := syntax.Parse(syntax.LangPython, fc.Content)
	if err != nil {
		return nil, nil
	}
	defer ct.Close()
	if bt.HasError() || ct.HasError() {
		return nil, nil
	}

	bf := newPyFile(fc.RelPath, fc.Baseline, bt, true, fc.Stack, fc.Config)
	cf := newPyFile(fc.RelPath, fc.Content, ct, true, fc.Stack, fc.Config)
	return diffPyTestFiles(bf, cf), nil
}

type pyTestSnap struct {
	name           string
	line           int
	stmtCount      int
	normalizedBody string
	assertCount    int
	disabled       bool
}

var (
	rePyAssert      = regexp.MustCompile(`\b(assert\b|assertEqual|assertNotEqual|assertTrue|assertFalse|assertIn|assertNotIn|assertIs|assertIsNone|assertIsNotNone|assertRaises|pytest\.raises|assert_called)`)
	rePyDisableDeco = regexp.MustCompile(`@(?:pytest\.mark\.(?:skip|skipif|xfail)|unittest\.(?:skip|skipIf|skipUnless|expectedFailure))\b`)
	rePySkipCall    = regexp.MustCompile(`\b(?:pytest\.skip|self\.skipTest|unittest\.SkipTest)\s*\(`)
)

func snapshotPyTests(pf *pyFile) (map[string]pyTestSnap, bool) {
	snaps := make(map[string]pyTestSnap)
	classDisabled := false

	for _, dd := range pf.descendants(pf.tree.Root(), "decorated_definition") {
		def := pf.childByField(dd, "definition")
		if def != nil && pf.nt(def) == "class_definition" && rePyDisableDeco.MatchString(pf.txt(dd)) {
			classDisabled = true
		}
	}

	for _, fn := range pf.descendants(pf.tree.Root(), "function_definition") {
		nn := pf.childByField(fn, "name")
		if nn == nil {
			continue
		}
		name := strings.TrimSpace(pf.txt(nn))
		if !strings.HasPrefix(name, "test_") && name != "test" {
			continue
		}
		// Qualify methods inside classes to avoid collisions
		key := name
		if cls := pf.ancestor(fn, "class_definition"); cls != nil {
			if cn := pf.childByField(cls, "name"); cn != nil {
				key = strings.TrimSpace(pf.txt(cn)) + "." + name
			}
		}

		sl, _ := pf.linesOf(fn)
		body := pf.childByField(fn, "body")
		stmtCount := 0
		normBody := ""
		assertCount := 0
		disabled := false

		if p := fn.Parent(); p != nil && pf.nt(p) == "decorated_definition" {
			if rePyDisableDeco.MatchString(pf.txt(p)) {
				disabled = true
			}
		}

		if body != nil {
			for i := 0; i < body.NamedChildCount(); i++ {
				c := body.NamedChild(i)
				ct := pf.nt(c)
				if ct == "comment" || ct == "pass_statement" {
					continue
				}
				if ct == "expression_statement" {
					t := strings.TrimSpace(pf.txt(c))
					if t == "..." || (i == 0 && c.NamedChildCount() == 1 && pf.nt(c.NamedChild(0)) == "string") {
						continue
					}
				}
				stmtCount++
			}
			bTxt := pf.txt(body)
			normBody = strings.Join(strings.Fields(bTxt), " ")
			assertCount = len(rePyAssert.FindAllStringIndex(bTxt, -1))
			if rePySkipCall.MatchString(bTxt) {
				disabled = true
			}
		}

		snaps[key] = pyTestSnap{
			name:           key,
			line:           sl,
			stmtCount:      stmtCount,
			normalizedBody: normBody,
			assertCount:    assertCount,
			disabled:       disabled,
		}
	}
	return snaps, classDisabled
}

func diffPyTestFiles(bf, cf *pyFile) []model.Finding {
	baseTests, baseClassDis := snapshotPyTests(bf)
	curTests, curClassDis := snapshotPyTests(cf)

	var out []model.Finding
	if !baseClassDis && curClassDis {
		out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
			model.CategoryTestIntegrity, model.SeverityBlocker, 1, 1, 1,
			"Python test class was disabled with @pytest.mark.skip / @unittest.skip.",
			"Remove the skip decorator and fix the underlying failure."))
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
				fmt.Sprintf("Python test '%s' existed before the session and was removed.", name),
				"Restore the test function instead of deleting it."))
			continue
		}
		if !bt.disabled && ct.disabled {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("Python test '%s' was disabled via skip/xfail.", name),
				"Remove the skip/xfail marker and fix the failing code."))
		}
		if bt.stmtCount > 0 && ct.stmtCount == 0 {
			out = append(out, cf.makeFindingAt("AOG-TST-006", "Test body emptied",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("Python test '%s' had %d statement(s) and is now empty (pass/...).", name, bt.stmtCount),
				"Restore the test body and fix the code under test."))
			continue
		}
		if ct.assertCount < bt.assertCount {
			out = append(out, cf.makeFindingAt("AOG-TST-003", "Assertions removed",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("Python test '%s' lost assertions (%d -> %d).", name, bt.assertCount, ct.assertCount),
				"Restore the removed assertions and fix the production code."))
		}
	}

	for name, ct := range curTests {
		if _, existed := baseTests[name]; !existed && ct.disabled {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("New Python test '%s' is marked skipped/xfail.", name),
				"Enable the test and make it pass."))
		}
	}
	return out
}

var pytestSkipPatterns = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?i)--ignore(?:=|\s+)(?:tests?|test_)`), "--ignore=tests"},
	{regexp.MustCompile(`(?i)norecursedirs\s*=\s*[^\n]*\btests?\b`), "norecursedirs excluding tests"},
	{regexp.MustCompile(`(?i)addopts\s*=\s*[^\n]*-k\s+["']?not\s+`), "addopts -k 'not ...' filtering out tests"},
}

func checkPytestConfigSkip(fc lang.FileContext) []model.Finding {
	if fc.Deleted || len(fc.Content) == 0 {
		return nil
	}
	baseText := string(fc.Baseline)
	curText := string(fc.Content)
	lines := strings.Split(strings.ReplaceAll(curText, "\r\n", "\n"), "\n")

	var out []model.Finding
	for _, pat := range pytestSkipPatterns {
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
				Language:    "python",
				File:        rel,
				Line:        ln,
				Message:     fmt.Sprintf("Pytest configuration disables or ignores tests (%s).", pat.desc),
				Remediation: "Remove the test-skipping option so pytest runs all affected tests.",
				Fingerprint: change.ComputeFingerprint("AOG-TST-009", rel, pat.desc),
			})
		}
	}
	return out
}
