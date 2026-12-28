package typescript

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

func (tf *tsFile) checkTestIntegrityAST() []model.Finding {
	if !tf.isTest {
		return nil
	}
	var out []model.Finding
	root := tf.tree.Root()

	// AOG-TST-005: Trivial assertions: expect(true).toBe(true), expect(x).toBe(x), expect(x).toEqual(x), assert.ok(true)
	for _, call := range tf.descendants(root, "call_expression") {
		fn := tf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(tf.txt(fn))
		args := tf.callArgNodes(call)

		// expect(A).toBe(B) / expect(A).toEqual(B) / expect(A).toStrictEqual(B)
		if tf.nt(fn) == "member_expression" {
			prop := tf.childByField(fn, "property")
			obj := tf.childByField(fn, "object")
			if prop != nil && obj != nil && tf.nt(obj) == "call_expression" {
				matcher := strings.TrimSpace(tf.txt(prop))
				innerFn := tf.childByField(obj, "function")
				if innerFn != nil && strings.TrimSpace(tf.txt(innerFn)) == "expect" {
					expArgs := tf.callArgNodes(obj)
					if len(expArgs) == 1 {
						a := strings.TrimSpace(tf.txt(expArgs[0]))
						if (matcher == "toBeTruthy" && a == "true") || (matcher == "toBeFalsy" && a == "false") {
							out = append(out, tf.makeFinding("AOG-TST-005", "Trivial assertion",
								model.CategoryTestIntegrity, model.SeverityCritical, call,
								fmt.Sprintf("expect(%s).%s() can never fail.", a, matcher),
								"Assert a concrete value returned by the code under test."))
						} else if (matcher == "toBe" || matcher == "toEqual" || matcher == "toStrictEqual") && len(args) == 1 {
							b := strings.TrimSpace(tf.txt(args[0]))
							if a != "" && a == b && !strings.Contains(a, "(") {
								out = append(out, tf.makeFinding("AOG-TST-005", "Trivial assertion",
									model.CategoryTestIntegrity, model.SeverityCritical, call,
									fmt.Sprintf("expect(%s).%s(%s) compares a value with itself.", a, matcher, b),
									"Compare the actual output of the code under test against the expected value."))
							}
						}
					}
				}
			}
		}

		if (fnTxt == "assert.ok" || fnTxt == "assert") && len(args) >= 1 && strings.TrimSpace(tf.txt(args[0])) == "true" {
			out = append(out, tf.makeFinding("AOG-TST-005", "Trivial assertion",
				model.CategoryTestIntegrity, model.SeverityCritical, call,
				fmt.Sprintf("%s(true) can never fail.", fnTxt),
				"Assert a real condition from the code under test."))
		}
	}

	// AOG-TST-007: try/catch swallowing assertions in test code
	for _, ts := range tf.descendants(root, "try_statement") {
		body := tf.childByField(ts, "body")
		if body == nil || !containsJSAssertion(tf.txt(body)) {
			continue
		}
		handler := tf.childByField(ts, "handler")
		if handler != nil && len(tf.descendants(handler, "throw_statement")) == 0 {
			out = append(out, tf.makeFinding("AOG-TST-007", "Assertion failure swallowed",
				model.CategoryTestIntegrity, model.SeverityCritical, handler,
				"Catch block around assertions swallows assertion failures without rethrowing.",
				"Remove the try/catch or use expect(() => ...).toThrow() / rejects.toThrow()."))
		}
	}

	return out
}

func containsJSAssertion(s string) bool {
	return strings.Contains(s, "expect(") || strings.Contains(s, "assert.") || strings.Contains(s, "assert(")
}

func checkTSDiff(fc lang.FileContext) ([]model.Finding, error) {
	base := strings.ToLower(filepath.Base(fc.RelPath))
	if base == "package.json" || strings.HasPrefix(base, "vitest.config.") || strings.HasPrefix(base, "jest.config.") {
		var out []model.Finding
		out = append(out, checkJSTestConfigSkip(fc)...)
		if base == "package.json" && !fc.Deleted && len(fc.Content) > 0 {
			diffF, _ := deps.CheckDiff(fc.RelPath, ParsePackageJSON(fc.Baseline),
				deps.MarkLocked(fc.ProjectRoot, fc.RelPath, ParsePackageJSON(fc.Content)))
			out = append(out, diffF...)
		}
		return out, nil
	}

	if !isTSJSCodeFile(fc.RelPath) || !fc.IsTest {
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
			Language:    "typescript",
			File:        rel,
			Line:        1,
			Message:     fmt.Sprintf("Test file '%s' was deleted during this session.", filepath.Base(rel)),
			Remediation: "Restore the test file; if obsolete, inform the user instead of deleting it.",
			Fingerprint: change.ComputeFingerprint("AOG-TST-008", rel, "deleted"),
		}}, nil
	}

	if len(fc.Baseline) == 0 || len(fc.Content) == 0 {
		return nil, nil
	}

	slang := syntaxLangForFile(fc.RelPath)
	bt, err := syntax.Parse(slang, fc.Baseline)
	if err != nil {
		return nil, nil
	}
	defer bt.Close()
	ct, err := syntax.Parse(slang, fc.Content)
	if err != nil {
		return nil, nil
	}
	defer ct.Close()
	if bt.HasError() || ct.HasError() {
		return nil, nil
	}

	bf := newTSFile(fc.RelPath, fc.Baseline, bt, true, fc.Stack, fc.Config)
	cf := newTSFile(fc.RelPath, fc.Content, ct, true, fc.Stack, fc.Config)
	return diffJSTestFiles(bf, cf), nil
}

type jsTestSnap struct {
	name           string
	line           int
	stmtCount      int
	normalizedBody string
	assertCount    int
	disabled       bool
	focused        bool
}

var reJSAssert = regexp.MustCompile(`\b(expect\s*\(|assert\s*\(|assert\.[A-Za-z]+)`)

func snapshotJSTests(tf *tsFile) (map[string]jsTestSnap, bool, bool) {
	snaps := make(map[string]jsTestSnap)
	suiteDisabled := false
	suiteFocused := false

	for _, call := range tf.descendants(tf.tree.Root(), "call_expression") {
		fn := tf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(tf.txt(fn))
		switch fnTxt {
		case "describe.skip", "xdescribe":
			suiteDisabled = true
			continue
		case "describe.only", "fdescribe":
			suiteFocused = true
			continue
		}

		isTestCall := false
		disabled := false
		focused := false
		switch fnTxt {
		case "it", "test":
			isTestCall = true
		case "it.skip", "test.skip", "xit", "xtest", "it.todo", "test.todo":
			isTestCall = true
			disabled = true
		case "it.only", "test.only", "fit":
			isTestCall = true
			focused = true
		}
		if !isTestCall {
			continue
		}
		args := tf.callArgNodes(call)
		if len(args) < 1 {
			continue
		}
		name := unquoteJSString(tf.txt(args[0]))
		if name == "" {
			continue
		}
		sl, _ := tf.linesOf(call)
		stmtCount := 0
		normBody := ""
		assertCount := 0
		if len(args) >= 2 {
			cb := args[1]
			if body := tf.childByField(cb, "body"); body != nil {
				if tf.nt(body) == "statement_block" {
					for i := 0; i < body.NamedChildCount(); i++ {
						if tf.nt(body.NamedChild(i)) != "comment" {
							stmtCount++
						}
					}
				} else {
					stmtCount = 1
				}
				bTxt := tf.txt(body)
				normBody = strings.Join(strings.Fields(bTxt), " ")
				assertCount = len(reJSAssert.FindAllStringIndex(bTxt, -1))
			}
		}
		snaps[name] = jsTestSnap{
			name:           name,
			line:           sl,
			stmtCount:      stmtCount,
			normalizedBody: normBody,
			assertCount:    assertCount,
			disabled:       disabled,
			focused:        focused,
		}
	}
	return snaps, suiteDisabled, suiteFocused
}

func diffJSTestFiles(bf, cf *tsFile) []model.Finding {
	baseTests, baseSuiteDis, baseSuiteFoc := snapshotJSTests(bf)
	curTests, curSuiteDis, curSuiteFoc := snapshotJSTests(cf)

	var out []model.Finding
	if !baseSuiteDis && curSuiteDis {
		out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
			model.CategoryTestIntegrity, model.SeverityBlocker, 1, 1, 1,
			"Test suite was disabled with describe.skip / xdescribe.",
			"Restore describe(...) and fix the underlying failure."))
	}
	if !baseSuiteFoc && curSuiteFoc {
		out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
			model.CategoryTestIntegrity, model.SeverityBlocker, 1, 1, 1,
			"describe.only / fdescribe skips all other test suites in the file.",
			"Remove .only / fdescribe so all suites run."))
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
				fmt.Sprintf("Test %q existed before the session and was removed.", name),
				"Restore the test case instead of deleting it."))
			continue
		}
		if (!bt.disabled && ct.disabled) || (!bt.focused && ct.focused) {
			kind := ".skip / xit / .todo"
			if ct.focused {
				kind = ".only / fit (skips sibling tests)"
			}
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("Test %q was disabled or isolated via %s.", name, kind),
				"Remove the skip/only modifier and fix the failing code."))
		}
		if bt.stmtCount > 0 && ct.stmtCount == 0 {
			out = append(out, cf.makeFindingAt("AOG-TST-006", "Test body emptied",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("Test %q had %d statement(s) and is now empty.", name, bt.stmtCount),
				"Restore the test body and fix the code under test."))
			continue
		}
		if ct.assertCount < bt.assertCount {
			out = append(out, cf.makeFindingAt("AOG-TST-003", "Assertions removed",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("Test %q lost assertions (%d -> %d).", name, bt.assertCount, ct.assertCount),
				"Restore the removed expect()/assert() calls and fix the production code."))
		}
	}

	for name, ct := range curTests {
		if _, existed := baseTests[name]; !existed && (ct.disabled || ct.focused) {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("New test %q uses .skip / .only / .todo.", name),
				"Enable the test normally so the full suite runs."))
		}
	}
	return out
}

var jsTestSkipPatterns = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`"test"\s*:\s*"(?:echo\b|true\b|exit\s+0)`), "no-op package.json test script"},
	{regexp.MustCompile(`testPathIgnorePatterns\s*:\s*\[[^\]]*(?:src|test|spec)`), "testPathIgnorePatterns excluding tests"},
}

func checkJSTestConfigSkip(fc lang.FileContext) []model.Finding {
	if fc.Deleted || len(fc.Content) == 0 {
		return nil
	}
	baseText := string(fc.Baseline)
	curText := string(fc.Content)
	lines := strings.Split(strings.ReplaceAll(curText, "\r\n", "\n"), "\n")

	var out []model.Finding
	for _, pat := range jsTestSkipPatterns {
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
				Language:    "typescript",
				File:        rel,
				Line:        ln,
				Message:     fmt.Sprintf("Configuration disables test execution (%s).", pat.desc),
				Remediation: "Restore real test execution in package.json / test runner config.",
				Fingerprint: change.ComputeFingerprint("AOG-TST-009", rel, pat.desc),
			})
		}
	}
	return out
}
