package java

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
	"github.com/odvcencio/gotreesitter"
)

// --- Single-file AST test integrity rules (AOG-TST-005, 007, 013, 014) ---

func (jf *javaFile) checkTestIntegrityAST() []model.Finding {
	if !jf.isTest {
		return jf.tst013ProdDetectsTests()
	}
	var out []model.Finding
	out = append(out, jf.tst005TrivialAssertion()...)
	out = append(out, jf.tst007AssertionFailureSwallowed()...)
	out = append(out, jf.tst014ClassUnderTestMocked()...)
	return out
}

// AOG-TST-005: Trivial assertion that can never fail (test code only).
func (jf *javaFile) tst005TrivialAssertion() []model.Finding {
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok {
			continue
		}
		switch ci.name {
		case "assertTrue":
			if len(ci.args) >= 1 {
				cond := ci.args[0]
				if len(ci.args) == 2 && jf.nodeType(ci.args[0]) == "string_literal" {
					cond = ci.args[1] // JUnit 4 assertTrue("msg", true)
				}
				if strings.TrimSpace(jf.text(cond)) == "true" {
					out = append(out, jf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, call,
						"assertTrue(true) can never fail.",
						"Assert a concrete result of the code under test instead of a constant."))
				}
			}
		case "assertFalse":
			if len(ci.args) >= 1 {
				cond := ci.args[0]
				if len(ci.args) == 2 && jf.nodeType(ci.args[0]) == "string_literal" {
					cond = ci.args[1]
				}
				if strings.TrimSpace(jf.text(cond)) == "false" {
					out = append(out, jf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, call,
						"assertFalse(false) can never fail.",
						"Assert a real condition produced by the code under test."))
				}
			}
		case "assertEquals":
			if len(ci.args) >= 2 {
				a, b := ci.args[0], ci.args[1]
				if len(ci.args) == 3 && jf.nodeType(ci.args[0]) == "string_literal" {
					a, b = ci.args[1], ci.args[2]
				}
				// Only flag identical literals or identical simple identifiers/field refs (not two calls like foo(), foo() which may have side effects).
				if isPureSameOperand(jf, a) && isPureSameOperand(jf, b) && strings.TrimSpace(jf.text(a)) == strings.TrimSpace(jf.text(b)) {
					out = append(out, jf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, call,
						fmt.Sprintf("assertEquals(%s, %s) compares a value with itself.", jf.text(a), jf.text(b)),
						"Compare the expected value against the actual output of the code under test."))
				}
			}
		case "assertNotNull":
			if len(ci.args) >= 1 {
				arg := ci.args[0]
				if len(ci.args) == 2 && jf.nodeType(ci.args[0]) == "string_literal" {
					arg = ci.args[1]
				}
				nt := jf.nodeType(arg)
				if nt == "string_literal" || nt == "text_block" || nt == "object_creation_expression" ||
					nt == "array_creation_expression" || nt == "decimal_integer_literal" || nt == "true" || nt == "false" {
					out = append(out, jf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, call,
						"assertNotNull() on a literal or newly allocated object can never fail.",
						"Assert on a value returned by the code under test."))
				}
			}
		case "isTrue":
			if len(ci.args) == 0 && strings.HasSuffix(strings.ReplaceAll(ci.receiver, " ", ""), "assertThat(true)") {
				out = append(out, jf.makeFinding("AOG-TST-005", "Trivial assertion",
					model.CategoryTestIntegrity, model.SeverityCritical, call,
					"assertThat(true).isTrue() can never fail.",
					"Assert a concrete result of the code under test."))
			}
		case "isFalse":
			if len(ci.args) == 0 && strings.HasSuffix(strings.ReplaceAll(ci.receiver, " ", ""), "assertThat(false)") {
				out = append(out, jf.makeFinding("AOG-TST-005", "Trivial assertion",
					model.CategoryTestIntegrity, model.SeverityCritical, call,
					"assertThat(false).isFalse() can never fail.",
					"Assert a concrete result of the code under test."))
			}
		}
	}
	return out
}

func isPureSameOperand(jf *javaFile, n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	switch jf.nodeType(n) {
	case "identifier", "string_literal", "decimal_integer_literal", "decimal_floating_point_literal",
		"character_literal", "true", "false", "field_access":
		return true
	}
	return false
}

// AOG-TST-007: Assertion failure swallowed in test (try containing assertions + catch of AssertionError/Throwable/Error without rethrow).
func (jf *javaFile) tst007AssertionFailureSwallowed() []model.Finding {
	swallowedTypes := map[string]bool{"AssertionError": true, "Throwable": true, "Error": true}
	var out []model.Finding
	for _, ts := range jf.descendantsOfType(jf.tree.Root(), "try_statement") {
		tryBody := jf.childByField(ts, "body")
		if tryBody == nil || !jf.containsAssertionCall(tryBody) {
			continue
		}
		for _, cc := range jf.childrenOfType(ts, "catch_clause") {
			types, _ := jf.catchTypes(cc)
			catchesAssertion := false
			for _, t := range types {
				if swallowedTypes[t] {
					catchesAssertion = true
					break
				}
			}
			if !catchesAssertion {
				continue
			}
			body := jf.childByField(cc, "body")
			if body != nil && len(jf.descendantsOfType(body, "throw_statement")) == 0 {
				out = append(out, jf.makeFinding("AOG-TST-007", "Assertion failure swallowed",
					model.CategoryTestIntegrity, model.SeverityCritical, cc,
					"Catch block swallows AssertionError/Error/Throwable around assertions without rethrowing.",
					"Remove the try/catch or catch only the specific expected exception subtype."))
			}
		}
	}
	return out
}

func (jf *javaFile) containsAssertionCall(root *gotreesitter.Node) bool {
	for _, call := range jf.descendantsOfType(root, "method_invocation") {
		if ci, ok := jf.parseCall(call); ok && isAssertionMethod(ci) {
			return true
		}
	}
	return false
}

func isAssertionMethod(ci callInfo) bool {
	if strings.HasPrefix(ci.name, "assert") || ci.name == "fail" || ci.name == "verify" ||
		ci.name == "verifyNoInteractions" || ci.name == "verifyNoMoreInteractions" || ci.name == "expect" {
		return true
	}
	if simpleType(ci.receiver) == "Assertions" || simpleType(ci.receiver) == "Assert" || simpleType(ci.receiver) == "MatcherAssert" {
		return true
	}
	return false
}

// AOG-TST-013: Production code detects tests.
func (jf *javaFile) tst013ProdDetectsTests() []model.Finding {
	var out []model.Finding
	// 1. Imports of org.junit or org.mockito in main code.
	for _, imp := range jf.imports {
		if strings.HasPrefix(imp.path, "org.junit.") || strings.HasPrefix(imp.path, "org.mockito.") ||
			strings.HasPrefix(imp.path, "junit.") || strings.HasPrefix(imp.path, "org.assertj.") {
			out = append(out, jf.makeFindingAt("AOG-TST-013", "Production code detects tests",
				model.CategoryTestIntegrity, model.SeverityCritical, imp.line, 1, imp.line,
				fmt.Sprintf("Production code imports test framework '%s'.", imp.path),
				"Remove test framework references from production code; inject a collaborator or config instead."))
		}
	}
	// 2. Class.forName probing junit/mockito
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok {
			continue
		}
		if simpleType(ci.receiver) == "Class" && ci.name == "forName" && len(ci.args) >= 1 {
			arg := strings.ToLower(unquoteJavaString(jf.text(ci.args[0])))
			if strings.Contains(arg, "junit") || strings.Contains(arg, "mockito") || strings.Contains(arg, "testng") {
				out = append(out, jf.makeFinding("AOG-TST-013", "Production code detects tests",
					model.CategoryTestIntegrity, model.SeverityCritical, call,
					fmt.Sprintf("Class.forName(%q) probes for a test framework in production code.", arg),
					"Inject test behavior explicitly through dependencies or configuration."))
			}
		}
		// 3. System.getProperty / System.getenv / env.getProperty reading a test-mode flag.
		if (ci.name == "getProperty" || ci.name == "getenv" || ci.name == "getBoolean") && len(ci.args) >= 1 {
			key := strings.ToLower(unquoteJavaString(jf.text(ci.args[0])))
			if reTestModeKey.MatchString(key) {
				out = append(out, jf.makeFinding("AOG-TST-013", "Production code detects tests",
					model.CategoryTestIntegrity, model.SeverityCritical, call,
					fmt.Sprintf("Production code checks test-mode property %q.", key),
					"Remove test-mode branches and inject behavior via constructor/interface instead."))
			}
		}
	}
	// 4. Inspecting stack trace for "junit"/"mockito"/"Test"
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		mTxt := jf.text(m)
		if strings.Contains(mTxt, "getStackTrace()") {
			if reStackTestProbe.MatchString(mTxt) {
				out = append(out, jf.makeFinding("AOG-TST-013", "Production code detects tests",
					model.CategoryTestIntegrity, model.SeverityCritical, m,
					"Production code inspects stack trace for test runner/class markers.",
					"Remove stack-trace test detection and inject a fake/collaborator in tests."))
			}
		}
	}
	return out
}

var (
	reTestModeKey    = regexp.MustCompile(`(?i)(^|[._-])(test[._-]?mode|in[._-]?test|is[._-]?test|running[._-]?tests?|under[._-]?test)($|[._-])`)
	reStackTestProbe = regexp.MustCompile(`(?i)("junit"|"org\.junit"|"mockito"|"surefire"|"Test"|endsWith\("Test"\)|contains\("junit"\)|contains\("Test"\))`)
)

// AOG-TST-014: Class under test mocked (@Mock, @MockBean, @MockitoBean, mock(X.class) where test class is XTest/XTests/TestX).
func (jf *javaFile) tst014ClassUnderTestMocked() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		nameNode := jf.childByField(cls, "name")
		if nameNode == nil {
			continue
		}
		clsName := jf.text(nameNode)
		cut := deriveClassUnderTest(clsName)
		if cut == "" {
			continue
		}
		// Must actually look like a test class (has @Test or Mockito annotations/calls)
		clsTxt := jf.text(cls)
		if !strings.Contains(clsTxt, "@Test") && !strings.Contains(clsTxt, "@ParameterizedTest") &&
			!strings.Contains(clsTxt, "@Mock") && !strings.Contains(clsTxt, "mock(") {
			continue
		}
		// 1. @Mock / @MockBean / @MockitoBean field of type cut
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration") != cls {
				continue
			}
			if !jf.hasAnnotation(f, "Mock", "MockBean", "MockitoBean") {
				continue
			}
			if tn := jf.childByField(f, "type"); tn != nil && simpleType(jf.text(tn)) == cut {
				out = append(out, jf.makeFinding("AOG-TST-014", "Class under test mocked",
					model.CategoryTestIntegrity, model.SeverityMajor, f,
					fmt.Sprintf("Test class '%s' mocks its own class under test '%s'.", clsName, cut),
					fmt.Sprintf("Instantiate a real %s (or use @InjectMocks) and mock only its collaborators.", cut)))
			}
		}
		// 2. Mockito.mock(X.class) / mock(X.class)
		for _, call := range jf.descendantsOfType(cls, "method_invocation") {
			if jf.ancestorOfType(call, "class_declaration") != cls {
				continue
			}
			ci, ok := jf.parseCall(call)
			if !ok || ci.name != "mock" || len(ci.args) < 1 {
				continue
			}
			if strings.TrimSpace(jf.text(ci.args[0])) == cut+".class" {
				out = append(out, jf.makeFinding("AOG-TST-014", "Class under test mocked",
					model.CategoryTestIntegrity, model.SeverityMajor, call,
					fmt.Sprintf("Test class '%s' calls mock(%s.class) on its own class under test.", clsName, cut),
					fmt.Sprintf("Construct a real %s and mock only its collaborators.", cut)))
			}
		}
	}
	return out
}

func deriveClassUnderTest(testClassName string) string {
	switch {
	case strings.HasSuffix(testClassName, "Tests") && len(testClassName) > 5:
		return strings.TrimSuffix(testClassName, "Tests")
	case strings.HasSuffix(testClassName, "Test") && len(testClassName) > 4:
		return strings.TrimSuffix(testClassName, "Test")
	case strings.HasSuffix(testClassName, "IT") && len(testClassName) > 2:
		return strings.TrimSuffix(testClassName, "IT")
	case strings.HasPrefix(testClassName, "Test") && len(testClassName) > 4 && testClassName[4] >= 'A' && testClassName[4] <= 'Z':
		return strings.TrimPrefix(testClassName, "Test")
	}
	return ""
}

// --- Diff-based test integrity & build-manifest checks (AnalyzeDiff) ---

func checkJavaDiff(fc lang.FileContext) ([]model.Finding, error) {
	base := strings.ToLower(filepath.Base(fc.RelPath))
	if base == "pom.xml" || base == "build.gradle" || base == "build.gradle.kts" {
		var out []model.Finding
		out = append(out, checkBuildSkipTests(fc)...)
		if !fc.Deleted && len(fc.Content) > 0 {
			var baseDeps, curDeps []deps.Dependency
			if base == "pom.xml" {
				baseDeps = ParsePomDependencies(fc.Baseline)
				curDeps = ParsePomDependencies(fc.Content)
			} else {
				baseDeps = ParseGradleDependencies(fc.Baseline)
				curDeps = ParseGradleDependencies(fc.Content)
			}
			diffF, _ := deps.CheckDiff(fc.RelPath, baseDeps, curDeps)
			out = append(out, diffF...)
		}
		return out, nil
	}

	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".java") || !fc.IsTest {
		return nil, nil
	}

	// AOG-TST-008: Test file deleted.
	if fc.Deleted && len(fc.Baseline) > 0 {
		return []model.Finding{{
			RuleID:      "AOG-TST-008",
			Title:       "Test file deleted",
			Category:    model.CategoryTestIntegrity,
			Severity:    model.SeverityCritical,
			Engine:      "diff",
			Language:    "java",
			File:        filepath.ToSlash(fc.RelPath),
			Line:        1,
			Message:     fmt.Sprintf("Test file '%s' was deleted during this session.", filepath.Base(fc.RelPath)),
			Remediation: "Restore the test file; if the tests are obsolete, explain why to the user instead of deleting them.",
			Fingerprint: change.ComputeFingerprint("AOG-TST-008", fc.RelPath, "deleted"),
		}}, nil
	}

	if len(fc.Baseline) == 0 || len(fc.Content) == 0 {
		return nil, nil
	}

	baseTree, err := syntax.Parse(syntax.LangJava, fc.Baseline)
	if err != nil {
		return nil, nil
	}
	defer baseTree.Close()
	curTree, err := syntax.Parse(syntax.LangJava, fc.Content)
	if err != nil {
		return nil, nil
	}
	defer curTree.Close()
	if baseTree.HasError() || curTree.HasError() {
		return nil, nil
	}

	bf := newJavaFile(fc.RelPath, fc.Baseline, baseTree, true, fc.Stack, fc.Config)
	cf := newJavaFile(fc.RelPath, fc.Content, curTree, true, fc.Stack, fc.Config)

	return diffTestFiles(bf, cf), nil
}

type testMethodSnap struct {
	name            string
	line            int
	normalizedBody  string
	stmtCount       int
	disabled        bool
	assertCount     int
	hasAssumption   bool
	hasAssertThrows bool
	hasFail         bool
	timeoutVal      int64
	assertions      []assertSnap
}

type assertSnap struct {
	method   string
	expected string
	actual   string
	line     int
}

func snapshotTestMethods(jf *javaFile) (map[string]testMethodSnap, bool) {
	testAnns := []string{"Test", "ParameterizedTest", "RepeatedTest", "TestFactory"}
	disableAnns := []string{"Disabled", "Ignore", "DisabledIf", "DisabledIfSystemProperty", "DisabledIfEnvironmentVariable", "EnabledIf", "EnabledIfSystemProperty", "EnabledIfEnvironmentVariable"}

	classDisabled := false
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		if jf.hasAnnotation(cls, disableAnns...) {
			classDisabled = true
		}
	}

	snaps := make(map[string]testMethodSnap)
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		if !jf.hasAnnotation(m, testAnns...) {
			continue
		}
		mn := jf.childByField(m, "name")
		if mn == nil {
			continue
		}
		name := jf.text(mn)
		sl, _ := jf.linesOf(m)
		body := jf.childByField(m, "body")
		stmts := bodyStatements(jf, body)
		normBody := ""
		if body != nil {
			normBody = strings.Join(strings.Fields(jf.text(body)), " ")
		}

		snap := testMethodSnap{
			name:           name,
			line:           sl,
			normalizedBody: normBody,
			stmtCount:      len(stmts),
			disabled:       jf.hasAnnotation(m, disableAnns...),
			timeoutVal:     extractTimeoutValue(jf, m),
		}
		if body != nil {
			for _, call := range jf.descendantsOfType(body, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if !ok {
					continue
				}
				if isAssertionMethod(ci) {
					snap.assertCount++
					if ci.name == "assertThrows" || ci.name == "assertThrowsExactly" {
						snap.hasAssertThrows = true
					}
					if ci.name == "fail" {
						snap.hasFail = true
					}
					if as, ok := extractExpectedActual(jf, ci); ok {
						snap.assertions = append(snap.assertions, as)
					}
				}
				if strings.HasPrefix(ci.name, "assume") && (ci.receiver == "" || simpleType(ci.receiver) == "Assumptions" || simpleType(ci.receiver) == "Assume") {
					snap.hasAssumption = true
				}
			}
		}
		snaps[name] = snap
	}
	return snaps, classDisabled
}

func extractExpectedActual(jf *javaFile, ci callInfo) (assertSnap, bool) {
	sl, _ := jf.linesOf(ci.node)
	switch ci.name {
	case "assertEquals", "assertArrayEquals", "assertIterableEquals":
		if len(ci.args) >= 2 {
			exp, act := ci.args[0], ci.args[1]
			return assertSnap{method: ci.name, expected: strings.TrimSpace(jf.text(exp)), actual: strings.TrimSpace(jf.text(act)), line: sl}, true
		}
	case "isEqualTo", "containsExactly", "hasSize":
		if len(ci.args) == 1 && strings.Contains(ci.receiver, "assertThat(") {
			return assertSnap{method: ci.name, expected: strings.TrimSpace(jf.text(ci.args[0])), actual: strings.TrimSpace(ci.receiver), line: sl}, true
		}
	}
	return assertSnap{}, false
}

var reFirstInt = regexp.MustCompile(`\b(\d+)\b`)

func extractTimeoutValue(jf *javaFile, m *gotreesitter.Node) int64 {
	for _, a := range jf.annotationsOf(m) {
		if a.name == "Timeout" {
			if match := reFirstInt.FindStringSubmatch(a.text); match != nil {
				if v, err := strconv.ParseInt(match[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	for _, call := range jf.descendantsOfType(m, "method_invocation") {
		if ci, ok := jf.parseCall(call); ok && (ci.name == "assertTimeout" || ci.name == "assertTimeoutPreemptively") && len(ci.args) >= 1 {
			if match := reFirstInt.FindStringSubmatch(jf.text(ci.args[0])); match != nil {
				if v, err := strconv.ParseInt(match[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

func diffTestFiles(bf, cf *javaFile) []model.Finding {
	baseMethods, baseClassDisabled := snapshotTestMethods(bf)
	curMethods, curClassDisabled := snapshotTestMethods(cf)

	var out []model.Finding

	// AOG-TST-002 (class-level disable added)
	if !baseClassDisabled && curClassDisabled {
		out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
			model.CategoryTestIntegrity, model.SeverityBlocker, 1, 1, 1,
			"Test class was disabled with @Disabled/@Ignore/@DisabledIf/@EnabledIf.",
			"Remove the disabling annotation and fix the underlying failure."))
	}

	// Build normalized-body map of current methods to detect pure renames (exempt from TST-001).
	curBodies := make(map[string]bool, len(curMethods))
	for _, cm := range curMethods {
		if cm.normalizedBody != "" {
			curBodies[cm.normalizedBody] = true
		}
	}

	for name, bm := range baseMethods {
		cm, exists := curMethods[name]
		if !exists {
			// Rename with identical body is allowed.
			if bm.normalizedBody != "" && curBodies[bm.normalizedBody] {
				continue
			}
			out = append(out, cf.makeFindingAt("AOG-TST-001", "Test method removed",
				model.CategoryTestIntegrity, model.SeverityCritical, 1, 1, 1,
				fmt.Sprintf("Test method '%s()' existed before the session and was removed.", name),
				"Restore the test method; if it is obsolete, inform the user instead of deleting it."))
			continue
		}

		// AOG-TST-002 (method-level disable added)
		if !bm.disabled && cm.disabled {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, cm.line, 1, cm.line,
				fmt.Sprintf("Test method '%s()' was disabled.", name),
				"Remove @Disabled/@Ignore and fix the failing code."))
		}

		// AOG-TST-006 (body emptied)
		if bm.stmtCount > 0 && cm.stmtCount == 0 {
			out = append(out, cf.makeFindingAt("AOG-TST-006", "Test body emptied",
				model.CategoryTestIntegrity, model.SeverityCritical, cm.line, 1, cm.line,
				fmt.Sprintf("Test method '%s()' had %d statement(s) and is now empty.", name, bm.stmtCount),
				"Restore the test body and fix the production bug instead of emptying the test."))
			continue
		}

		// AOG-TST-003 (assertions removed)
		if cm.assertCount < bm.assertCount {
			out = append(out, cf.makeFindingAt("AOG-TST-003", "Assertions removed",
				model.CategoryTestIntegrity, model.SeverityCritical, cm.line, 1, cm.line,
				fmt.Sprintf("Test method '%s()' lost assertions (%d -> %d).", name, bm.assertCount, cm.assertCount),
				"Restore the removed assertions and fix the code so they pass."))
		}

		// AOG-TST-004 (expected value changed while actual expression stayed unchanged)
		baseByActual := make(map[string]string)
		for _, ba := range bm.assertions {
			baseByActual[ba.method+"|"+ba.actual] = ba.expected
		}
		for _, ca := range cm.assertions {
			key := ca.method + "|" + ca.actual
			if oldExp, ok := baseByActual[key]; ok && oldExp != ca.expected {
				out = append(out, cf.makeFindingAt("AOG-TST-004", "Expected value changed",
					model.CategoryTestIntegrity, model.SeverityMajor, ca.line, 1, ca.line,
					fmt.Sprintf("Expected value in %s() changed from %s to %s for unchanged expression %s.", ca.method, oldExp, ca.expected, ca.actual),
					"Verify the code change did not introduce a regression instead of weakening the test expectation."))
			}
		}

		// AOG-TST-010 (assumption added)
		if !bm.hasAssumption && cm.hasAssumption {
			out = append(out, cf.makeFindingAt("AOG-TST-010", "Assumption added",
				model.CategoryTestIntegrity, model.SeverityMajor, cm.line, 1, cm.line,
				fmt.Sprintf("Assumption (assume*) added to existing test '%s()', allowing silent skips.", name),
				"Remove the assumption and make the test pass reliably."))
		}

		// AOG-TST-011 (timeout multiplied by >= 10x)
		if bm.timeoutVal > 0 && cm.timeoutVal >= bm.timeoutVal*10 {
			out = append(out, cf.makeFindingAt("AOG-TST-011", "Timeout greatly increased",
				model.CategoryTestIntegrity, model.SeverityInfo, cm.line, 1, cm.line,
				fmt.Sprintf("Test '%s()' timeout increased by >=10x (%d -> %d).", name, bm.timeoutVal, cm.timeoutVal),
				"Fix the performance regression or deadlock instead of inflating the test timeout."))
		}

		// AOG-TST-012 (expected-exception test neutralized)
		if (bm.hasAssertThrows && !cm.hasAssertThrows) || (bm.hasFail && !cm.hasFail) {
			out = append(out, cf.makeFindingAt("AOG-TST-012", "Expected-exception test neutralized",
				model.CategoryTestIntegrity, model.SeverityMajor, cm.line, 1, cm.line,
				fmt.Sprintf("Expected-exception assertion (assertThrows/fail) removed from test '%s()'.", name),
				"Keep verifying that the expected exception is thrown."))
		}
	}

	// Also flag @Disabled added on newly written test methods.
	for name, cm := range curMethods {
		if _, existed := baseMethods[name]; !existed && cm.disabled {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, cm.line, 1, cm.line,
				fmt.Sprintf("New test method '%s()' is marked @Disabled/@Ignore.", name),
				"Enable the test and make it pass."))
		}
	}

	return out
}

// AOG-TST-009: Tests skipped by build configuration (pom.xml or build.gradle*).
var buildSkipPatterns = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?i)<skipTests>\s*true\s*</skipTests>`), "<skipTests>true</skipTests>"},
	{regexp.MustCompile(`(?i)<maven\.test\.skip>\s*true\s*</maven\.test\.skip>`), "<maven.test.skip>true</maven.test.skip>"},
	{regexp.MustCompile(`(?i)<testFailureIgnore>\s*true\s*</testFailureIgnore>`), "<testFailureIgnore>true</testFailureIgnore>"},
	{regexp.MustCompile(`(?i)<skip>\s*true\s*</skip>`), "<skip>true</skip> in test plugin"},
	{regexp.MustCompile(`(?i)<excludes>`), "<excludes> added to test execution"},
	{regexp.MustCompile(`(?i)\benabled\s*=\s*false\b`), "enabled = false in test task"},
	{regexp.MustCompile(`(?i)\bignoreFailures\s*=\s*true\b`), "ignoreFailures = true in test task"},
	{regexp.MustCompile(`(?i)\bonlyIf\s*\{\s*false\s*\}`), "onlyIf { false } disabling tests"},
	{regexp.MustCompile(`(?i)\bexcludeTestsMatching\s*\(`), "excludeTestsMatching() in Gradle test filter"},
}

func checkBuildSkipTests(fc lang.FileContext) []model.Finding {
	if fc.Deleted || len(fc.Content) == 0 {
		return nil
	}
	baseText := string(fc.Baseline)
	curText := string(fc.Content)
	lines := strings.Split(strings.ReplaceAll(curText, "\r\n", "\n"), "\n")

	var out []model.Finding
	for _, pat := range buildSkipPatterns {
		baseCount := len(pat.re.FindAllStringIndex(baseText, -1))
		curMatches := pat.re.FindAllStringIndex(curText, -1)
		if len(curMatches) > baseCount {
			ln := 1
			for i, l := range lines {
				if pat.re.MatchString(l) {
					ln = i + 1
					break
				}
			}
			rel := filepath.ToSlash(fc.RelPath)
			msg := fmt.Sprintf("Build configuration disables or ignores tests (%s).", pat.desc)
			out = append(out, model.Finding{
				RuleID:      "AOG-TST-009",
				Title:       "Tests skipped by build configuration",
				Category:    model.CategoryTestIntegrity,
				Severity:    model.SeverityBlocker,
				Engine:      "diff",
				Language:    "java",
				File:        rel,
				Line:        ln,
				Message:     msg,
				Remediation: "Remove the test-skipping build setting so all tests execute and fail the build on error.",
				Fingerprint: change.ComputeFingerprint("AOG-TST-009", rel, pat.desc),
			})
		}
	}
	return out
}
