package golang

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func (gf *goFile) checkTestIntegrityAST() []model.Finding {
	if !gf.isTest {
		return nil
	}
	var out []model.Finding
	for _, decl := range gf.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || !isGoTestFunc(fn) {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			rec := exprIdentName(sel.X)
			name := sel.Sel.Name
			// AOG-TST-005: Trivial assertions (assert.True(t, true), assert.False(t, false), assert.Equal(t, x, x))
			if rec == "assert" || rec == "require" {
				switch name {
				case "True":
					if len(call.Args) >= 2 && gf.nodeText(call.Args[1]) == "true" {
						out = append(out, gf.makeFinding("AOG-TST-005", "Trivial assertion",
							model.CategoryTestIntegrity, model.SeverityCritical, call,
							fmt.Sprintf("%s.True(t, true) can never fail.", rec),
							"Assert a real result returned by the code under test."))
					}
				case "False":
					if len(call.Args) >= 2 && gf.nodeText(call.Args[1]) == "false" {
						out = append(out, gf.makeFinding("AOG-TST-005", "Trivial assertion",
							model.CategoryTestIntegrity, model.SeverityCritical, call,
							fmt.Sprintf("%s.False(t, false) can never fail.", rec),
							"Assert a real condition from the code under test."))
					}
				case "Equal", "Exactly":
					if len(call.Args) >= 3 && isPureGoExpr(call.Args[1]) && isPureGoExpr(call.Args[2]) && gf.nodeText(call.Args[1]) == gf.nodeText(call.Args[2]) {
						out = append(out, gf.makeFinding("AOG-TST-005", "Trivial assertion",
							model.CategoryTestIntegrity, model.SeverityCritical, call,
							fmt.Sprintf("%s.%s compares '%s' with itself.", rec, name, gf.nodeText(call.Args[1])),
							"Compare the expected value with the actual result of the code under test."))
					}
				}
			}
			return true
		})
	}
	return out
}

func isPureGoExpr(e ast.Expr) bool {
	switch e.(type) {
	case *ast.Ident, *ast.BasicLit:
		return true
	}
	return false
}

func isGoTestFunc(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Recv != nil || fn.Name == nil {
		return false
	}
	n := fn.Name.Name
	return (strings.HasPrefix(n, "Test") && len(n) > 4 && n != "TestMain") ||
		(strings.HasPrefix(n, "Fuzz") && len(n) > 4)
}

func checkGoDiff(fc lang.FileContext) ([]model.Finding, error) {
	if strings.EqualFold(filepath.Base(fc.RelPath), "go.mod") {
		if fc.Deleted || len(fc.Content) == 0 {
			return nil, nil
		}
		baseDeps := ParseGoModDependencies(fc.Baseline)
		curDeps := ParseGoModDependencies(fc.Content)
		diffF, _ := deps.CheckDiff(fc.RelPath, baseDeps, curDeps)
		return diffF, nil
	}

	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".go") || !fc.IsTest {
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
			Language:    "go",
			File:        rel,
			Line:        1,
			Message:     fmt.Sprintf("Go test file '%s' was deleted during this session.", filepath.Base(rel)),
			Remediation: "Restore the test file; if obsolete, inform the user instead of deleting it.",
			Fingerprint: change.ComputeFingerprint("AOG-TST-008", rel, "deleted"),
		}}, nil
	}

	if len(fc.Baseline) == 0 || len(fc.Content) == 0 {
		return nil, nil
	}

	bfset := token.NewFileSet()
	bfile, err := parser.ParseFile(bfset, fc.RelPath, fc.Baseline, parser.ParseComments)
	if err != nil {
		return nil, nil
	}
	cfset := token.NewFileSet()
	cfile, err := parser.ParseFile(cfset, fc.RelPath, fc.Content, parser.ParseComments)
	if err != nil {
		return nil, nil
	}

	bf := newGoFile(fc.RelPath, fc.Baseline, bfset, bfile, true, fc.Stack, fc.Config)
	cf := newGoFile(fc.RelPath, fc.Content, cfset, cfile, true, fc.Stack, fc.Config)
	return diffGoTestFiles(bf, cf), nil
}

type goTestSnap struct {
	name           string
	line           int
	stmtCount      int
	normalizedBody string
	assertCount    int
	hasSkip        bool
}

func snapshotGoTests(gf *goFile) map[string]goTestSnap {
	snaps := make(map[string]goTestSnap)
	for _, decl := range gf.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || !isGoTestFunc(fn) {
			continue
		}
		line, _ := gf.pos(fn)
		snap := goTestSnap{
			name:           fn.Name.Name,
			line:           line,
			stmtCount:      len(fn.Body.List),
			normalizedBody: strings.Join(strings.Fields(gf.nodeText(fn.Body)), " "),
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			rec := exprIdentName(sel.X)
			name := sel.Sel.Name
			if name == "Skip" || name == "Skipf" || name == "SkipNow" {
				snap.hasSkip = true
			}
			if isGoAssertionCall(rec, name) {
				snap.assertCount++
			}
			return true
		})
		snaps[snap.name] = snap
	}
	return snaps
}

func isGoAssertionCall(rec, name string) bool {
	if rec == "assert" || rec == "require" {
		return true
	}
	switch name {
	case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
		return true
	}
	return false
}

func diffGoTestFiles(bf, cf *goFile) []model.Finding {
	baseTests := snapshotGoTests(bf)
	curTests := snapshotGoTests(cf)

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
				continue // pure rename with identical body
			}
			out = append(out, cf.makeFindingAt("AOG-TST-001", "Test method removed",
				model.CategoryTestIntegrity, model.SeverityCritical, 1, 1,
				fmt.Sprintf("Go test '%s' existed before the session and was removed.", name),
				"Restore the test function instead of deleting it."))
			continue
		}
		if !bt.hasSkip && ct.hasSkip {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1,
				fmt.Sprintf("t.Skip() was added to existing test '%s'.", name),
				"Remove t.Skip() and fix the underlying failure."))
		}
		if bt.stmtCount > 0 && ct.stmtCount == 0 {
			out = append(out, cf.makeFindingAt("AOG-TST-006", "Test body emptied",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1,
				fmt.Sprintf("Go test '%s' had %d statement(s) and is now empty.", name, bt.stmtCount),
				"Restore the test body and fix the code under test."))
			continue
		}
		if ct.assertCount < bt.assertCount {
			out = append(out, cf.makeFindingAt("AOG-TST-003", "Assertions removed",
				model.CategoryTestIntegrity, model.SeverityCritical, ct.line, 1,
				fmt.Sprintf("Go test '%s' lost assertions/checks (%d -> %d).", name, bt.assertCount, ct.assertCount),
				"Restore the removed assertions and fix the production code."))
		}
	}

	// Flag unconditional t.Skip on newly added tests too.
	for name, ct := range curTests {
		if _, existed := baseTests[name]; !existed && ct.hasSkip {
			out = append(out, cf.makeFindingAt("AOG-TST-002", "Test disabled",
				model.CategoryTestIntegrity, model.SeverityBlocker, ct.line, 1,
				fmt.Sprintf("New Go test '%s' calls t.Skip().", name),
				"Remove t.Skip() so the test actually executes."))
		}
	}
	return out
}
