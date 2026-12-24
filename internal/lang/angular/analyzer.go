package angular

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

// Analyzer implements lang.Analyzer for Angular (.ts components/services and .html templates).
// Core TypeScript/JS security, resilience, and Jasmine/Jest test integrity rules run in
// internal/lang/typescript; this analyzer layers Angular-specific rules (`AOG-NG-*`).
type Analyzer struct{}

// NewAnalyzer returns a new Angular Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the Angular analyzer, ng build/test runner, and Angular-specific rule metadata.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
	lang.Default().RegisterBuildRunner(NewBuildRunner(proc.NewRunner()))
}

func (Analyzer) ID() project.StackKind { return project.StackAngular }

func (Analyzer) MatchesFile(relPath string, stack *project.Stack) bool {
	low := strings.ToLower(filepath.Base(relPath))
	if strings.HasSuffix(low, ".component.html") || strings.HasSuffix(low, ".template.html") {
		return true
	}
	if strings.HasSuffix(low, ".html") && stack != nil && stack.HasFramework("angular") {
		return true
	}
	if strings.HasSuffix(low, ".ts") {
		if stack != nil && stack.HasFramework("angular") {
			return true
		}
		for _, suf := range []string{".component.ts", ".service.ts", ".directive.ts", ".pipe.ts", ".guard.ts", ".interceptor.ts", ".module.ts"} {
			if strings.HasSuffix(low, suf) {
				return true
			}
		}
	}
	return false
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	low := strings.ToLower(filepath.Base(relPath))
	return strings.HasSuffix(low, ".spec.ts") || strings.HasSuffix(low, ".test.ts")
}

// AnalyzeFile inspects Angular TypeScript files and HTML templates for Angular-specific rules.
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	ext := strings.ToLower(filepath.Ext(fc.RelPath))
	if ext == ".html" {
		return analyzeAngularTemplate(fc.RelPath, fc.Content, fc.IsTest)
	}
	if ext != ".ts" {
		return nil, nil
	}
	// Skip non-Angular plain TS files quickly when no @angular / rxjs / subscribe markers exist.
	src := string(fc.Content)
	if !strings.Contains(src, "@angular/") && !strings.Contains(src, "@Component") &&
		!strings.Contains(src, "@Directive") && !strings.Contains(src, "@Injectable") &&
		!strings.Contains(src, ".subscribe(") && !strings.Contains(src, "bypassSecurityTrust") {
		return nil, nil
	}

	tree, err := syntax.Parse(syntax.LangTypeScript, fc.Content)
	if err != nil {
		return nil, err
	}
	defer tree.Close()
	if tree.HasError() {
		// Syntax errors in .ts are already reported by typescript.Analyzer.
		return nil, nil
	}

	af := newNgTSFile(fc.RelPath, fc.Content, tree, fc.IsTest)
	var out []model.Finding
	out = append(out, af.checkRxJSAndHttp()...)
	out = append(out, af.checkSanitizerAndInlineTemplates()...)
	return out, nil
}

// AnalyzeDiff is a no-op; Jasmine/Jest test integrity (`xit`/`xdescribe`/`fit`/`fdescribe`)
// and package.json checks are already handled by typescript.Analyzer.
func (Analyzer) AnalyzeDiff(_ context.Context, _ lang.FileContext) ([]model.Finding, error) {
	return nil, nil
}

// RuleMetas lists Angular-specific rules (`AOG-NG-*`).
func RuleMetas() []rule.Meta {
	ng := []string{"angular"}
	return []rule.Meta{
		{ID: "AOG-NG-001", Title: "RxJS .subscribe() without unsubscribe/takeUntilDestroyed", Category: model.CategoryFramework, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: ng},
		{ID: "AOG-NG-002", Title: "Nested RxJS .subscribe() inside .subscribe()", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: ng},
		{ID: "AOG-NG-003", Title: "DomSanitizer.bypassSecurityTrust* bypasses XSS protection", Category: model.CategorySecurity, DefaultSeverity: model.SeverityBlocker, Engine: "ast", Gate: "F", Scope: "main", Languages: ng},
		{ID: "AOG-NG-004", Title: "Dynamic [innerHTML] / [outerHTML] binding in Angular template", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: ng},
		{ID: "AOG-NG-005", Title: "Angular HttpClient call without timeout or error handling", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: ng},
		{ID: "AOG-NG-006", Title: "*ngFor directive missing trackBy function", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: ng},
	}
}
