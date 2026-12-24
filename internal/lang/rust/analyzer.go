package rust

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

// Analyzer implements lang.Analyzer for Rust using pure-Go gotreesitter/grammars/rust.
type Analyzer struct{}

// NewAnalyzer returns a new Rust Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the Rust analyzer, Cargo build/test runner, crates.io OSV + clippy deep analyzer,
// and Rust-specific rule metadata into the default registries.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
	lang.Default().RegisterBuildRunner(NewBuildRunner(proc.NewRunner()))
	lang.Default().RegisterDeepAnalyzer(NewDeepAnalyzer(proc.NewRunner()))
}

func (Analyzer) ID() project.StackKind { return project.StackRust }

func (Analyzer) MatchesFile(relPath string, _ *project.Stack) bool {
	if strings.EqualFold(filepath.Ext(relPath), ".rs") {
		return true
	}
	return strings.EqualFold(filepath.Base(relPath), "Cargo.toml")
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	slash := filepath.ToSlash(relPath)
	low := strings.ToLower(slash)
	base := strings.ToLower(filepath.Base(slash))
	if !strings.HasSuffix(base, ".rs") {
		return false
	}
	return strings.HasPrefix(low, "tests/") || strings.Contains(low, "/tests/") ||
		strings.HasPrefix(low, "benches/") || strings.Contains(low, "/benches/") ||
		strings.HasSuffix(base, "_test.rs") || strings.HasSuffix(base, "_tests.rs")
}

// AnalyzeFile parses Rust source with gotreesitter and runs fast deterministic AST rules.
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".rs") {
		return nil, nil
	}
	tree, err := syntax.Parse(syntax.LangRust, fc.Content)
	if err != nil {
		return nil, err
	}
	defer tree.Close()

	if synFinding, hasErr := tree.SyntaxFinding(fc.RelPath); hasErr {
		return []model.Finding{synFinding}, nil
	}

	rf := newRustFile(fc.RelPath, fc.Content, tree, fc.IsTest, fc.Stack, fc.Config)
	var out []model.Finding
	out = append(out, rf.checkSecurity()...)
	out = append(out, rf.checkRustSafetyAndAsync()...)
	out = append(out, rf.checkPerformanceAndAI()...)
	out = append(out, rf.checkTestIntegrityAST()...)
	return out, nil
}

// AnalyzeDiff runs baseline-vs-current Rust test integrity (including inline #[cfg(test)] modules)
// and Cargo.toml dependency / test=false checks.
func (Analyzer) AnalyzeDiff(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	return checkRustDiff(fc)
}

// RuleMetas lists Rust-specific rules (`AOG-RS-*`). Shared cross-language rules are tagged `all`.
func RuleMetas() []rule.Meta {
	rs := []string{"rust"}
	return []rule.Meta{
		{ID: "AOG-RS-001", Title: ".unwrap() or .expect() in production code", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: rs},
		{ID: "AOG-RS-002", Title: "unsafe block without SAFETY comment", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: rs},
		{ID: "AOG-RS-003", Title: "std::sync lock guard held across .await", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: rs},
		{ID: "AOG-RS-004", Title: "Blocking call inside async fn", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: rs},
		{ID: "AOG-RS-005", Title: "reqwest HTTP client without timeout", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: rs},
	}
}
