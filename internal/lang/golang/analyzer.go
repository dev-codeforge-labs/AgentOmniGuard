package golang

import (
	"context"
	"go/parser"
	"go/scanner"
	"go/token"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/rule"
)

// Analyzer implements lang.Analyzer for Go using stdlib go/parser and go/ast.
type Analyzer struct{}

// NewAnalyzer returns a new Go Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the Go analyzer, go vet/test build runner, go.mod OSV + API deep analyzer,
// and Go rule metadata into the default registries.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
	lang.Default().RegisterBuildRunner(NewBuildRunner(proc.NewRunner()))
	lang.Default().RegisterDeepAnalyzer(NewDeepAnalyzer(proc.NewRunner()))
}

func (Analyzer) ID() project.StackKind { return project.StackGo }

func (Analyzer) MatchesFile(relPath string, _ *project.Stack) bool {
	if strings.EqualFold(filepath.Ext(relPath), ".go") {
		return true
	}
	return strings.EqualFold(filepath.Base(relPath), "go.mod")
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	return strings.HasSuffix(strings.ToLower(filepath.Base(relPath)), "_test.go")
}

// AnalyzeFile parses Go source with stdlib go/parser and runs fast deterministic AST rules.
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".go") {
		return nil, nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fc.RelPath, fc.Content, parser.ParseComments)
	if err != nil {
		line, col, msg := parseGoSyntaxError(err)
		rel := filepath.ToSlash(fc.RelPath)
		return []model.Finding{{
			RuleID:      "AOG-SYN-001",
			Title:       "Syntax error",
			Category:    model.CategorySyntax,
			Severity:    model.SeverityBlocker,
			Engine:      "go-parser",
			Language:    "go",
			File:        rel,
			Line:        line,
			Column:      col,
			Message:     msg,
			Remediation: "Fix the Go syntax error before continuing.",
			Fingerprint: change.ComputeFingerprint("AOG-SYN-001", rel, msg),
		}}, nil
	}

	gf := newGoFile(fc.RelPath, fc.Content, fset, file, fc.IsTest, fc.Stack, fc.Config)
	var out []model.Finding
	out = append(out, gf.checkSecurity()...)
	out = append(out, gf.checkGoReliabilityAndConcurrency()...)
	out = append(out, gf.checkPerformance()...)
	out = append(out, gf.checkAIDebrisAndConfig()...)
	out = append(out, gf.checkArchitecture()...)
	out = append(out, gf.checkTestIntegrityAST()...)
	return out, nil
}

// AnalyzeDiff runs baseline-vs-current Go test integrity and go.mod dependency checks.
func (Analyzer) AnalyzeDiff(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	return checkGoDiff(fc)
}

func parseGoSyntaxError(err error) (int, int, string) {
	if el, ok := err.(scanner.ErrorList); ok && len(el) > 0 {
		return el[0].Pos.Line, el[0].Pos.Column, el[0].Msg
	}
	return 1, 1, err.Error()
}

// RuleMetas returns Go-specific rule metadata (shared AOG-SEC/PERF/TST/AI/API/DEP/DB rules are already registered).
func RuleMetas() []rule.Meta {
	goLang := []string{"go"}
	return []rule.Meta{
		{ID: "AOG-GO-001", Title: "Critical error explicitly discarded", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: goLang},
		{ID: "AOG-GO-002", Title: "defer inside a loop", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: goLang},
		{ID: "AOG-GO-003", Title: "HTTP client or server without timeout", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: goLang},
		{ID: "AOG-GO-004", Title: "Mutex lock without unlock", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: goLang},
		{ID: "AOG-GO-005", Title: "context.Background() in HTTP handler", Category: model.CategoryResilience, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: goLang},
		{ID: "AOG-GO-006", Title: "HTTP response body not closed", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: goLang},
	}
}
