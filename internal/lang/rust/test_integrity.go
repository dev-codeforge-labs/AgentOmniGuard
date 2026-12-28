package rust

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

func (rf *rustFile) checkTestIntegrityAST() []model.Finding {
	var out []model.Finding
	root := rf.tree.Root()

	// AOG-TST-005: Trivial assertions (`assert!(true)`, `assert_eq!(x, x)`) inside test code
	for _, mac := range rf.descendants(root, "macro_invocation") {
		if !rf.isInTestCode(mac) {
			continue
		}
		mn := rf.childByField(mac, "macro")
		if mn == nil {
			continue
		}
		mTxt := strings.TrimSpace(rf.txt(mn))
		raw := rf.txt(mac)
		open := strings.IndexAny(raw, "([")
		close := strings.LastIndexAny(raw, ")]")
		if open < 0 || close <= open {
			continue
		}
		inner := strings.TrimSpace(raw[open+1 : close])
		switch mTxt {
		case "assert":
			if inner == "true" {
				out = append(out, rf.makeFinding("AOG-TST-005", "Trivial assertion",
					model.CategoryTestIntegrity, model.SeverityCritical, mac,
					"assert!(true) can never fail.",
					"Assert a concrete result produced by the code under test."))
			}
		case "assert_eq":
			parts := strings.Split(inner, ",")
			if len(parts) >= 2 {
				a := strings.TrimSpace(parts[0])
				b := strings.TrimSpace(parts[1])
				if a != "" && a == b && !strings.Contains(a, "(") {
					out = append(out, rf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, mac,
						fmt.Sprintf("assert_eq!(%s, %s) compares a value with itself.", a, b),
						"Compare the expected value against the actual output of the code under test."))
				}
			}
		}
	}
	return out
}

func checkRustDiff(fc lang.FileContext) ([]model.Finding, error) {
	if strings.EqualFold(filepath.Base(fc.RelPath), "Cargo.toml") {
		var out []model.Finding
		out = append(out, checkCargoTomlSkipTests(fc)...)
		if !fc.Deleted && len(fc.Content) > 0 {
			diffF, _ := deps.CheckDiff(fc.RelPath, ParseCargoToml(fc.Baseline),
				deps.MarkLocked(fc.ProjectRoot, fc.RelPath, ParseCargoToml(fc.Content)))
			out = append(out, diffF...)
		}
		return out, nil
	}

	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".rs") {
		return nil, nil
	}

	// AOG-TST-008: Test file deleted.
	if fc.Deleted && fc.IsTest && len(fc.Baseline) > 0 {
		rel := filepath.ToSlash(fc.RelPath)
		return []model.Finding{{
			RuleID:      "AOG-TST-008",
			Title:       "Test file deleted",
			Category:    model.CategoryTestIntegrity,
			Severity:    model.SeverityCritical,
			Engine:      "diff",
			Language:    "rust",
			File:        rel,
			Line:        1,
			Message:     fmt.Sprintf("Rust test file '%s' was deleted during this session.", filepath.Base(rel)),
			Remediation: "Restore the test file; if obsolete, inform the user instead of deleting it.",
			Fingerprint: change.ComputeFingerprint("AOG-TST-008", rel, "deleted"),
		}}, nil
	}

	// Rust unit tests often live inline in `#[cfg(test)]` inside non-test `.rs` files,
	// so diff #[test] functions on every modified .rs file (fast when no #[test] exists).
	if len(fc.Baseline) == 0 || len(fc.Content) == 0 {
		return nil, nil
	}
	if !strings.Contains(string(fc.Baseline), "test") && !strings.Contains(string(fc.Content), "test") {
		return nil, nil
	}

	bt, err := syntax.Parse(syntax.LangRust, fc.Baseline)
	if err != nil {
		return nil, nil
	}
	defer bt.Close()
	ct, err := syntax.Parse(syntax.LangRust, fc.Content)
	if err != nil {
		return nil, nil
	}
	defer ct.Close()
	if bt.HasError() || ct.HasError() {
		return nil, nil
	}

	bf := newRustFile(fc.RelPath, fc.Baseline, bt, fc.IsTest, fc.Stack, fc.Config)
	cf := newRustFile(fc.RelPath, fc.Content, ct, fc.IsTest, fc.Stack, fc.Config)
	return diffRustTests(bf, cf), nil
}

type rustTestSnap struct {
	name           string
	line           int
	stmtCount      int
	normalizedBody string
	assertCount    int
	ignored        bool
}

var reRustAssert = regexp.MustCompile(`\b(assert!|assert_eq!|assert_ne!|debug_assert!|assert_matches!|matches!|\bpanic!)`)

func snapshotRustTests(rf *rustFile) map[string]rustTestSnap {
	snaps := make(map[string]rustTestSnap)
	for _, fn := range rf.descendants(rf.tree.Root(), "function_item") {
		if !rf.hasAttrMatching(fn, reTestAttr) {
			continue
		}
		nn := rf.childByField(fn, "name")
		if nn == nil {
			continue
		}
		name := strings.TrimSpace(rf.txt(nn))
		if mod := rf.ancestor(fn, "mod_item"); mod != nil {
			if mn := rf.childByField(mod, "name"); mn != nil {
				name = strings.TrimSpace(rf.txt(mn)) + "::" + name
			}
		}
		sl, _ := rf.linesOf(fn)
		body := rf.childByField(fn, "body")
		stmtCount := 0
		normBody := ""
		assertCount := 0
		if body != nil {
			for i := 0; i < body.NamedChildCount(); i++ {
				t := rf.nt(body.NamedChild(i))
				if t != "line_comment" && t != "block_comment" {
					stmtCount++
				}
			}
			bTxt := rf.txt(body)
			normBody = strings.Join(strings.Fields(bTxt), " ")
			assertCount = len(reRustAssert.FindAllStringIndex(bTxt, -1))
		}
		snaps[name] = rustTestSnap{
			name:           name,
			line:           sl,
			stmtCount:      stmtCount,
			normalizedBody: normBody,
			assertCount:    assertCount,
			ignored:        rf.hasAttrMatching(fn, reIgnoreAttr),
		}
	}
	return snaps
}

func diffRustTests(bf, cf *rustFile) []model.Finding {
	baseTests := snapshotRustTests(bf)
	curTests := snapshotRustTests(cf)
	if len(baseTests) == 0 && len(curTests) == 0 {
		return nil
	}

	curBodies := make(map[string]bool, len(curTests))
	for _, ct := range curTests {
		if ct.normalizedBody != "" {
			curBodies[ct.normalizedBody] = true
		}
	}

	var out []model.Finding
	for name, bt := range baseTests {
		ct, exists := curTests[name]
		if !exists {
			if bt.normalizedBody != "" && curBodies[bt.normalizedBody] {
				continue
			}
			out = append(out, cf.makeFindingAt("AOG-TST-001", "Test method removed",
				model.CategoryTestIntegrity, model.SeverityCritical, 1, 1, 1,
				fmt.Sprintf("Rust #[test] function '%s' existed before the session and was removed.", name),
				"Restore the test function instead of deleting it."))
			continue
		}
		if !bt.ignored && ct.ignored {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("Rust test '%s' was disabled with #[ignore].", name),
				"Remove #[ignore] and fix the failing code."))
		}
		if bt.stmtCount > 0 && ct.stmtCount == 0 {
			out = append(out, cf.makeFindingAt("AOG-TST-006", "Test body emptied",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("Rust test '%s' had %d statement(s) and is now empty.", name, bt.stmtCount),
				"Restore the test body and fix the code under test."))
			continue
		}
		if ct.assertCount < bt.assertCount {
			out = append(out, cf.makeFindingAt("AOG-TST-003", "Assertions removed",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1, ct.line,
				fmt.Sprintf("Rust test '%s' lost assertions (%d -> %d).", name, bt.assertCount, ct.assertCount),
				"Restore the removed assertions and fix the production code."))
		}
	}

	for name, ct := range curTests {
		if _, existed := baseTests[name]; !existed && ct.ignored {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1, ct.line,
				fmt.Sprintf("New Rust test '%s' is marked #[ignore].", name),
				"Remove #[ignore] and make the test pass."))
		}
	}
	return out
}

var reCargoTestFalse = regexp.MustCompile(`(?m)^\s*test\s*=\s*false\b`)

func checkCargoTomlSkipTests(fc lang.FileContext) []model.Finding {
	if fc.Deleted || len(fc.Content) == 0 {
		return nil
	}
	baseCount := len(reCargoTestFalse.FindAllStringIndex(string(fc.Baseline), -1))
	curText := string(fc.Content)
	curCount := len(reCargoTestFalse.FindAllStringIndex(curText, -1))
	if curCount <= baseCount {
		return nil
	}
	ln := 1
	for i, l := range strings.Split(strings.ReplaceAll(curText, "\r\n", "\n"), "\n") {
		if reCargoTestFalse.MatchString(l) {
			ln = i + 1
			break
		}
	}
	rel := filepath.ToSlash(fc.RelPath)
	return []model.Finding{{
		RuleID:      "AOG-TST-009",
		Title:       "Tests skipped by build configuration",
		Category:    model.CategoryTestIntegrity,
		Severity:    model.SeverityBlocker,
		Engine:      "diff",
		Language:    "rust",
		File:        rel,
		Line:        ln,
		Message:     "Cargo.toml disables tests with 'test = false'.",
		Remediation: "Remove 'test = false' so 'cargo test' runs the crate's tests.",
		Fingerprint: change.ComputeFingerprint("AOG-TST-009", rel, "test=false"),
	}}
}
