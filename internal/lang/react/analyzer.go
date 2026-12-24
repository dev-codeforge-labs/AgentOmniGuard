package react

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/rule"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
)

// Analyzer implements lang.Analyzer for React (.tsx/.jsx and React hook modules).
// Core TypeScript/JS security, resilience, and Vitest/Jest rules run in internal/lang/typescript;
// this analyzer layers React-specific AST rules (`AOG-REACT-*`) without duplicating TS findings.
type Analyzer struct{}

// NewAnalyzer returns a new React Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the React analyzer and React-specific rule metadata into the default registries.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
}

func (Analyzer) ID() project.StackKind { return project.StackReact }

func (Analyzer) MatchesFile(relPath string, stack *project.Stack) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".tsx" || ext == ".jsx" {
		return true
	}
	if ext == ".ts" || ext == ".js" {
		base := filepath.Base(relPath)
		if strings.HasPrefix(base, "use") && len(base) > 3 && base[3] >= 'A' && base[3] <= 'Z' {
			return true
		}
		if stack != nil && (stack.HasFramework("react") || stack.HasFramework("nextjs")) {
			return true
		}
	}
	return false
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	slash := filepath.ToSlash(relPath)
	low := strings.ToLower(slash)
	base := strings.ToLower(filepath.Base(slash))
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.Contains(low, "/__tests__/") || strings.HasPrefix(low, "__tests__/")
}

func syntaxLangForReactFile(relPath string) syntax.Language {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".tsx", ".jsx":
		return syntax.LangTSX
	case ".ts":
		return syntax.LangTypeScript
	default:
		return syntax.LangJavaScript
	}
}

// AnalyzeFile parses React components/hooks with gotreesitter and runs React-specific AST rules.
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	ext := strings.ToLower(filepath.Ext(fc.RelPath))
	if ext != ".tsx" && ext != ".jsx" && ext != ".ts" && ext != ".js" {
		return nil, nil
	}
	// For plain .ts/.js files, only run React rules if the file actually uses React/hooks.
	if ext == ".ts" || ext == ".js" {
		s := string(fc.Content)
		if !strings.Contains(s, "react") && !strings.Contains(s, "useEffect") && !strings.Contains(s, "useState") {
			return nil, nil
		}
	}

	tree, err := syntax.Parse(syntaxLangForReactFile(fc.RelPath), fc.Content)
	if err != nil {
		return nil, err
	}
	defer tree.Close()
	if tree.HasError() {
		// Syntax errors are already reported by typescript.Analyzer; do not duplicate AOG-SYN-001.
		return nil, nil
	}

	rf := newReactFile(fc.RelPath, fc.Content, tree, fc.IsTest, fc.Stack, fc.Config)
	var out []model.Finding
	out = append(out, rf.checkJSXSecurity()...)
	out = append(out, rf.checkHooksAndEffects()...)
	out = append(out, rf.checkStateAndKeys()...)
	out = append(out, rf.checkReactTestIntegrity()...)
	return out, nil
}

// AnalyzeDiff is a no-op; Vitest/Jest/RTL test diffing is handled by typescript.Analyzer.
func (Analyzer) AnalyzeDiff(_ context.Context, _ lang.FileContext) ([]model.Finding, error) {
	return nil, nil
}

// RuleMetas lists React-specific rules (`AOG-REACT-*`).
func RuleMetas() []rule.Meta {
	r := []string{"react"}
	return []rule.Meta{
		{ID: "AOG-REACT-001", Title: "Unsanitized dangerouslySetInnerHTML", Category: model.CategorySecurity, DefaultSeverity: model.SeverityBlocker, Engine: "ast", Gate: "F", Scope: "main", Languages: r},
		{ID: "AOG-REACT-002", Title: "javascript: URI in JSX href/src/action", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: r},
		{ID: "AOG-REACT-003", Title: "React Hook called conditionally or in a loop", Category: model.CategoryFramework, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: r},
		{ID: "AOG-REACT-004", Title: "useEffect missing cleanup for interval/listener/subscription", Category: model.CategoryFramework, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: r},
		{ID: "AOG-REACT-005", Title: "Direct mutation of React useState value", Category: model.CategoryFramework, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: r},
		{ID: "AOG-REACT-006", Title: "Array index used as JSX key prop", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: r},
		{ID: "AOG-REACT-007", Title: "fetch() inside useEffect without AbortController cleanup", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: r},
	}
}
