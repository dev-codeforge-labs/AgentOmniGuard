package csharp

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

// Analyzer implements lang.Analyzer for C# / .NET using pure-Go gotreesitter/grammars/c_sharp.
type Analyzer struct{}

// NewAnalyzer returns a new C# Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the C# analyzer, dotnet build/test TRX runner, NuGet/API deep analyzer,
// and C#-specific rule metadata into the default registries.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
	lang.Default().RegisterBuildRunner(NewBuildRunner(proc.NewRunner()))
	lang.Default().RegisterDeepAnalyzer(NewDeepAnalyzer())
}

func (Analyzer) ID() project.StackKind { return project.StackCSharp }

func (Analyzer) MatchesFile(relPath string, _ *project.Stack) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".cs" || ext == ".csproj" {
		return true
	}
	return strings.EqualFold(filepath.Base(relPath), "Directory.Packages.props")
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	slash := filepath.ToSlash(relPath)
	low := strings.ToLower(slash)
	base := filepath.Base(slash)
	return strings.Contains(low, ".tests/") || strings.Contains(low, "/tests/") ||
		strings.HasPrefix(low, "tests/") || strings.Contains(low, "/test/") ||
		strings.HasSuffix(base, "Test.cs") || strings.HasSuffix(base, "Tests.cs") ||
		strings.HasSuffix(base, "Spec.cs") || strings.HasSuffix(base, "Specs.cs")
}

// AnalyzeFile parses C# source with gotreesitter and runs fast deterministic AST rules.
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".cs") {
		return nil, nil
	}
	tree, err := syntax.Parse(syntax.LangCSharp, fc.Content)
	if err != nil {
		return nil, err
	}
	defer tree.Close()

	if synFinding, hasErr := tree.SyntaxFinding(fc.RelPath); hasErr {
		return []model.Finding{synFinding}, nil
	}

	cf := newCSFile(fc.RelPath, fc.Content, tree, fc.IsTest, fc.Stack, fc.Config)
	var out []model.Finding
	out = append(out, cf.checkSecurity()...)
	out = append(out, cf.checkAsyncAndResources()...)
	out = append(out, cf.checkEFCoreAndReliability()...)
	out = append(out, cf.checkPerformanceAndAI()...)
	out = append(out, cf.checkTestIntegrityAST()...)
	return out, nil
}

// AnalyzeDiff runs baseline-vs-current C# test integrity and csproj/Directory.Packages.props checks.
func (Analyzer) AnalyzeDiff(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	return checkCSharpDiff(fc)
}

// RuleMetas lists C#-specific rules (`AOG-CS-*`). Shared cross-language rules are tagged `all`.
func RuleMetas() []rule.Meta {
	cs := []string{"csharp"}
	return []rule.Meta{
		{ID: "AOG-CS-001", Title: "async void method", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: cs},
		{ID: "AOG-CS-002", Title: "Blocking wait on Task (.Result / .Wait())", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: cs},
		{ID: "AOG-CS-003", Title: "HttpClient instantiated per call or without Timeout", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: cs},
		{ID: "AOG-CS-004", Title: "IDisposable resource not disposed with using", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: cs},
		{ID: "AOG-CS-005", Title: "throw ex resets original stack trace", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: cs},
		{ID: "AOG-CS-006", Title: "EF Core query inside a loop (N+1)", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: cs},
		{ID: "AOG-CS-007", Title: "EF Core ToList() before Where() filters in memory", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: cs},
	}
}
