package syntax

import (
	"fmt"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/odvcencio/gotreesitter"
	tsangular "github.com/odvcencio/gotreesitter/grammars/angular"
	tscsharp "github.com/odvcencio/gotreesitter/grammars/c_sharp"
	tshtml "github.com/odvcencio/gotreesitter/grammars/html"
	tsjava "github.com/odvcencio/gotreesitter/grammars/java"
	tsjs "github.com/odvcencio/gotreesitter/grammars/javascript"
	tspython "github.com/odvcencio/gotreesitter/grammars/python"
	tsrust "github.com/odvcencio/gotreesitter/grammars/rust"
	tssql "github.com/odvcencio/gotreesitter/grammars/sql"
	tstsx "github.com/odvcencio/gotreesitter/grammars/tsx"
	tsts "github.com/odvcencio/gotreesitter/grammars/typescript"
)

// RuleSyntaxError is emitted when a source file fails to parse.
const RuleSyntaxError = "AOG-SYN-001"

// Language identifies a pure-Go tree-sitter grammar bundled via individual subpackages.
type Language string

const (
	LangJava       Language = "java"
	LangCSharp     Language = "csharp"
	LangPython     Language = "python"
	LangRust       Language = "rust"
	LangTypeScript Language = "typescript"
	LangTSX        Language = "tsx"
	LangJavaScript Language = "javascript"
	LangAngular    Language = "angular"
	LangHTML       Language = "html"
	LangSQL        Language = "sql"
)

// Grammar returns the pure-Go gotreesitter Language for lang.
func Grammar(lang Language) (*gotreesitter.Language, error) {
	var gl *gotreesitter.Language
	switch lang {
	case LangJava:
		gl = tsjava.Language()
	case LangCSharp:
		gl = tscsharp.Language()
	case LangPython:
		gl = tspython.Language()
	case LangRust:
		gl = tsrust.Language()
	case LangTypeScript:
		gl = tsts.Language()
	case LangTSX:
		gl = tstsx.Language()
	case LangJavaScript:
		gl = tsjs.Language()
	case LangAngular:
		gl = tsangular.Language()
	case LangHTML:
		gl = tshtml.Language()
	case LangSQL:
		gl = tssql.Language()
	default:
		return nil, fmt.Errorf("unsupported tree-sitter language %q", lang)
	}
	if gl == nil {
		return nil, fmt.Errorf("grammar for %q returned nil", lang)
	}
	return gl, nil
}

// ParsedTree wraps a gotreesitter.Tree together with its source bytes and language.
type ParsedTree struct {
	Lang   Language
	GLang  *gotreesitter.Language
	Source []byte
	Tree   *gotreesitter.Tree
}

// Parse parses source bytes with the requested pure-Go tree-sitter grammar.
func Parse(lang Language, source []byte) (*ParsedTree, error) {
	gl, err := Grammar(lang)
	if err != nil {
		return nil, err
	}
	parser := gotreesitter.NewParser(gl)
	tree, err := parser.Parse(source)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", lang, err)
	}
	return &ParsedTree{
		Lang:   lang,
		GLang:  gl,
		Source: source,
		Tree:   tree,
	}, nil
}

// Close releases resources associated with the parsed tree.
func (p *ParsedTree) Close() {
	if p != nil && p.Tree != nil {
		p.Tree.Release()
		p.Tree = nil
	}
}

// Root returns the root AST node.
func (p *ParsedTree) Root() *gotreesitter.Node {
	if p == nil || p.Tree == nil {
		return nil
	}
	return p.Tree.RootNode()
}

// HasError reports whether the parsed AST contains any syntax error or missing token.
func (p *ParsedTree) HasError() bool {
	root := p.Root()
	return root != nil && root.HasError()
}

// TypeOf returns the grammar node type name (e.g., "method_declaration").
func (p *ParsedTree) TypeOf(n *gotreesitter.Node) string {
	if n == nil || p == nil || p.GLang == nil {
		return ""
	}
	return n.Type(p.GLang)
}

// TextOf returns the exact source text slice of node n.
func (p *ParsedTree) TextOf(n *gotreesitter.Node) string {
	if n == nil || p == nil {
		return ""
	}
	return n.Text(p.Source)
}

// LinesOf returns the 1-based inclusive (startLine, endLine) of node n.
func (p *ParsedTree) LinesOf(n *gotreesitter.Node) (int, int) {
	if n == nil {
		return 0, 0
	}
	return int(n.StartPoint().Row) + 1, int(n.EndPoint().Row) + 1
}

// Walk traverses the AST depth-first. Returning false skips children of n.
func (p *ParsedTree) Walk(fn func(n *gotreesitter.Node) bool) {
	root := p.Root()
	if root == nil {
		return
	}
	var visit func(n *gotreesitter.Node)
	visit = func(n *gotreesitter.Node) {
		if n == nil || !fn(n) {
			return
		}
		count := n.ChildCount()
		for i := 0; i < count; i++ {
			visit(n.Child(i))
		}
	}
	visit(root)
}

// FirstError locates the first ERROR or MISSING node in the tree (1-based line & col).
func (p *ParsedTree) FirstError() (line, col int, detail string, ok bool) {
	if !p.HasError() {
		return 0, 0, "", false
	}
	var found *gotreesitter.Node
	p.Walk(func(n *gotreesitter.Node) bool {
		if found != nil {
			return false
		}
		if n.IsError() || n.IsMissing() {
			found = n
			return false
		}
		return n.HasError()
	})
	if found == nil {
		root := p.Root()
		return int(root.StartPoint().Row) + 1, int(root.StartPoint().Column) + 1, "syntax error", true
	}
	line = int(found.StartPoint().Row) + 1
	col = int(found.StartPoint().Column) + 1
	if found.IsMissing() {
		return line, col, fmt.Sprintf("missing expected %s", p.TypeOf(found)), true
	}
	snippet := strings.TrimSpace(p.TextOf(found))
	if len(snippet) > 80 {
		snippet = snippet[:80] + "..."
	}
	if snippet != "" {
		return line, col, fmt.Sprintf("syntax error near %q", snippet), true
	}
	return line, col, "syntax error", true
}

// SyntaxFinding produces an AOG-SYN-001 BLOCKER finding if tree contains a syntax error.
func (p *ParsedTree) SyntaxFinding(relPath string) (model.Finding, bool) {
	line, col, detail, ok := p.FirstError()
	if !ok {
		return model.Finding{}, false
	}
	msg := fmt.Sprintf("Source does not parse (%s) at line %d, column %d: %s.", p.Lang, line, col, detail)
	return model.Finding{
		RuleID:      RuleSyntaxError,
		Title:       "Source does not parse",
		Category:    model.CategorySyntax,
		Severity:    model.SeverityBlocker,
		Engine:      "ast",
		Language:    string(p.Lang),
		File:        relPath,
		Line:        line,
		Column:      col,
		EndLine:     line,
		Message:     msg,
		Remediation: "Fix the syntax error before continuing; remaining checks on this file are skipped until it parses.",
		Snippet:     sourceLine(p.Source, line),
		Fingerprint: change.ComputeFingerprint(RuleSyntaxError, relPath, msg),
	}, true
}

func sourceLine(src []byte, line int) string {
	if line <= 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	if line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}
