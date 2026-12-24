package typescript

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/rule"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
)

// Analyzer implements lang.Analyzer for TypeScript and JavaScript using pure-Go gotreesitter.
type Analyzer struct{}

// NewAnalyzer returns a new TypeScript/JavaScript Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the TypeScript/JS analyzer, tsc + Vitest/Jest build runner, npm OSV + ESLint deep analyzer,
// and TypeScript-specific rule metadata into the default registries.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
	lang.Default().RegisterBuildRunner(NewBuildRunner(proc.NewRunner()))
	lang.Default().RegisterDeepAnalyzer(NewDeepAnalyzer(proc.NewRunner()))
}

func (Analyzer) ID() project.StackKind { return project.StackTypeScript }

func (Analyzer) MatchesFile(relPath string, _ *project.Stack) bool {
	if isTSJSCodeFile(relPath) {
		return true
	}
	base := strings.ToLower(filepath.Base(relPath))
	return base == "package.json" || base == "tsconfig.json" ||
		strings.HasPrefix(base, "vitest.config.") || strings.HasPrefix(base, "jest.config.")
}

func isTSJSCodeFile(relPath string) bool {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx":
		return true
	}
	return false
}

func isTSFile(relPath string) bool {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".ts", ".mts", ".cts", ".tsx":
		return true
	}
	return false
}

func syntaxLangForFile(relPath string) syntax.Language {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".tsx", ".jsx":
		return syntax.LangTSX
	case ".ts", ".mts", ".cts":
		return syntax.LangTypeScript
	default:
		return syntax.LangJavaScript
	}
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	slash := filepath.ToSlash(relPath)
	low := strings.ToLower(slash)
	base := strings.ToLower(filepath.Base(slash))
	if !isTSJSCodeFile(relPath) {
		return false
	}
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.Contains(low, "/__tests__/") || strings.HasPrefix(low, "__tests__/") ||
		strings.Contains(low, "/tests/") || strings.HasPrefix(low, "tests/")
}

// AnalyzeFile parses TypeScript/JavaScript source with gotreesitter and runs fast deterministic AST rules.
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	if !isTSJSCodeFile(fc.RelPath) {
		return nil, nil
	}
	tree, err := syntax.Parse(syntaxLangForFile(fc.RelPath), fc.Content)
	if err != nil {
		return nil, err
	}
	defer tree.Close()

	if synFinding, hasErr := tree.SyntaxFinding(fc.RelPath); hasErr {
		return []model.Finding{synFinding}, nil
	}

	tf := newTSFile(fc.RelPath, fc.Content, tree, fc.IsTest, fc.Stack, fc.Config)
	var out []model.Finding
	out = append(out, tf.checkSecurity()...)
	out = append(out, tf.checkTSReliabilityAndResilience()...)
	out = append(out, tf.checkPerformanceAndAI()...)
	out = append(out, tf.checkTestIntegrityAST()...)
	return out, nil
}

// AnalyzeDiff runs baseline-vs-current Vitest/Jest test integrity and package.json/config checks.
func (Analyzer) AnalyzeDiff(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	return checkTSDiff(fc)
}

// RuleMetas lists TypeScript/JavaScript-specific rules (`AOG-TS-*`). Shared cross-language rules are tagged `all`.
func RuleMetas() []rule.Meta {
	ts := []string{"typescript", "react", "angular"}
	return []rule.Meta{
		{ID: "AOG-TS-001", Title: "fetch or axios call without timeout/signal", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: ts},
		{ID: "AOG-TS-002", Title: "Empty catch block or swallowed Promise rejection", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: ts},
		{ID: "AOG-TS-003", Title: "@ts-ignore or @ts-nocheck without explanation", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: ts},
		{ID: "AOG-TS-004", Title: "DOM XSS sink (innerHTML / outerHTML / document.write)", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: ts},
		{ID: "AOG-TS-005", Title: "Type safety bypassed with 'as any'", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: ts},
		{ID: "AOG-TS-006", Title: "Floating unawaited HTTP Promise", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: ts},
	}
}
