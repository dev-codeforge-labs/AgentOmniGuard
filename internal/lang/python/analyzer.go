package python

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/rule"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
)

// Analyzer implements lang.Analyzer for Python using pure-Go gotreesitter/grammars/python.
type Analyzer struct{}

// NewAnalyzer returns a new Python Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the Python analyzer, py_compile/pytest build runner, PyPI OSV + ruff deep analyzer,
// and Python-specific rule metadata into the default registries.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
	lang.Default().RegisterBuildRunner(NewBuildRunner(proc.NewRunner()))
	lang.Default().RegisterDeepAnalyzer(NewDeepAnalyzer(proc.NewRunner()))
}

func (Analyzer) ID() project.StackKind { return project.StackPython }

func (Analyzer) MatchesFile(relPath string, _ *project.Stack) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".py" {
		return true
	}
	base := strings.ToLower(filepath.Base(relPath))
	return isPythonManifest(base) || base == "pytest.ini" || base == "setup.cfg"
}

func isPythonManifest(lowBase string) bool {
	if lowBase == "pyproject.toml" {
		return true
	}
	return strings.HasPrefix(lowBase, "requirements") && strings.HasSuffix(lowBase, ".txt")
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	slash := filepath.ToSlash(relPath)
	low := strings.ToLower(slash)
	base := strings.ToLower(filepath.Base(slash))
	if !strings.HasSuffix(base, ".py") {
		return false
	}
	if base == "conftest.py" {
		return true
	}
	return strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") ||
		strings.Contains(low, "/tests/") || strings.HasPrefix(low, "tests/") ||
		strings.Contains(low, "/test/") || strings.HasPrefix(low, "test/")
}

// reLazyImport matches the soft keyword of an explicit lazy import (PEP 810, Python 3.15).
var reLazyImport = regexp.MustCompile(`(?m)((?:^|;)[ \t]*)(lazy[ \t]+)(import|from)\b`)

// parsePython parses source. The grammar does not know lazy imports, so when it reports an error
// they are read as plain ones, padded so that every line and the names after them keep their place.
func parsePython(source []byte) (*syntax.ParsedTree, error) {
	tree, err := syntax.Parse(syntax.LangPython, source)
	if err != nil || !tree.HasError() || !reLazyImport.Match(source) {
		return tree, err
	}
	tree.Close()
	plain := reLazyImport.ReplaceAllFunc(source, func(m []byte) []byte {
		g := reLazyImport.FindSubmatch(m)
		return slices.Concat(g[1], g[3], bytes.Repeat([]byte(" "), len(g[2])))
	})
	return syntax.Parse(syntax.LangPython, plain)
}

// AnalyzeFile parses Python source with gotreesitter and runs fast deterministic AST rules.
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".py") {
		return nil, nil
	}
	tree, err := parsePython(fc.Content)
	if err != nil {
		return nil, err
	}
	defer tree.Close()

	if synFinding, hasErr := tree.SyntaxFinding(fc.RelPath); hasErr {
		return []model.Finding{synFinding}, nil
	}

	pf := newPyFile(fc.RelPath, fc.Content, tree, fc.IsTest, fc.Stack, fc.Config)
	var out []model.Finding
	out = append(out, pf.checkSecurity()...)
	out = append(out, pf.checkPythonReliabilityAndAsync()...)
	out = append(out, pf.checkPerformanceAndAI()...)
	out = append(out, pf.checkTestIntegrityAST()...)
	return out, nil
}

// AnalyzeDiff runs baseline-vs-current Python test integrity, pytest config skip, and manifest dependency checks.
func (Analyzer) AnalyzeDiff(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	return checkPythonDiff(fc)
}

// RuleMetas lists Python-specific rules (`AOG-PY-*`). Shared cross-language rules are tagged `all`.
func RuleMetas() []rule.Meta {
	py := []string{"python"}
	return []rule.Meta{
		{ID: "AOG-PY-001", Title: "HTTP client call without timeout", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: py},
		{ID: "AOG-PY-002", Title: "Bare except or swallowed Exception", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: py},
		{ID: "AOG-PY-003", Title: "Mutable default argument", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: py},
		{ID: "AOG-PY-004", Title: "open() used without with context manager", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: py},
		{ID: "AOG-PY-005", Title: "Blocking call inside async def", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: py},
		{ID: "AOG-PY-006", Title: "ORM or database query inside a loop (N+1)", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: py},
	}
}
