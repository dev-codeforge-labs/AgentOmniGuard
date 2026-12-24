package java

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
)

var (
	reTodoImplement = regexp.MustCompile(`(?i)\btodo:?\s*(implement|add|complete|finish|write)\b`)
	reStubComment   = regexp.MustCompile(`(?i)\b(todo|fixme|placeholder|stub|not\s+implemented)\b`)
	rePlaceholderLit = regexp.MustCompile(`(?i)^(todo|fixme|changeme|lorem ipsum.*|foo|bar|your-api-key|xxx)$`)
)

func (jf *javaFile) checkAIDebris() []model.Finding {
	var out []model.Finding
	// AOG-AI-004 applies to all code (main + test).
	out = append(out, jf.ai004CommentedOutCode()...)
	if jf.isTest {
		return out
	}
	out = append(out, jf.ai001ConsoleOutput()...)
	out = append(out, jf.ai002PrintStackTrace()...)
	out = append(out, jf.ai003UnimplementedStub()...)
	out = append(out, jf.ai005PlaceholderLiteral()...)
	out = append(out, jf.ai006BroadSuppressWarnings()...)
	return out
}

// AOG-AI-001: Console output in production code (exempt inside main() or cli package/dir).
func (jf *javaFile) ai001ConsoleOutput() []model.Finding {
	if strings.Contains("/"+strings.ToLower(jf.relPath)+"/", "/cli/") || strings.Contains("."+strings.ToLower(jf.pkg)+".", ".cli.") {
		return nil
	}
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok || (ci.receiver != "System.out" && ci.receiver != "System.err") {
			continue
		}
		if !strings.HasPrefix(ci.name, "print") {
			continue
		}
		if m := jf.ancestorOfType(call, "method_declaration"); jf.isMainMethod(m) {
			continue
		}
		out = append(out, jf.makeFinding("AOG-AI-001", "Console output in production code",
			model.CategoryAIDebris, model.SeverityMajor, call,
			fmt.Sprintf("%s.%s() used in production code.", ci.receiver, ci.name),
			"Log through the class's SLF4J logger instead of writing directly to stdout/stderr."))
	}
	return out
}

// AOG-AI-002: printStackTrace.
func (jf *javaFile) ai002PrintStackTrace() []model.Finding {
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if ok && ci.name == "printStackTrace" && len(ci.args) == 0 {
			out = append(out, jf.makeFinding("AOG-AI-002", "printStackTrace in production code",
				model.CategoryAIDebris, model.SeverityMajor, call,
				"printStackTrace() writes raw stack traces to stderr.",
				`Log the exception through the logger, e.g. log.error("...", e).`))
		}
	}
	return out
}

// AOG-AI-003: Unimplemented stub.
func (jf *javaFile) ai003UnimplementedStub() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		body := jf.childByField(m, "body")
		if body == nil {
			continue
		}
		sl, el := jf.linesOf(body)
		stmts := bodyStatements(jf, body)
		if len(stmts) == 1 {
			st := jf.text(stmts[0])
			if strings.Contains(st, "UnsupportedOperationException") ||
				(strings.Contains(st, "throw new") && reStubComment.MatchString(st)) {
				out = append(out, jf.makeFinding("AOG-AI-003", "Unimplemented stub",
					model.CategoryAIDebris, model.SeverityCritical, m,
					"Method body only throws an unimplemented-stub exception.",
					"Implement the method, declare it abstract, or stop and ask the user if behavior is unclear."))
				continue
			}
			if (st == "return null;" || st == "return 0;" || st == "return false;" || st == `return "";`) &&
				jf.hasCommentMatchingInRange(sl, el, reStubComment) {
				out = append(out, jf.makeFinding("AOG-AI-003", "Unimplemented stub",
					model.CategoryAIDebris, model.SeverityCritical, m,
					"Method returns a placeholder default alongside a TODO/stub comment.",
					"Implement the real logic or clarify requirements with the user instead of leaving a stub."))
				continue
			}
		}
	}
	for _, c := range jf.comments {
		if reTodoImplement.MatchString(c.text) {
			out = append(out, jf.makeFindingAt("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityMajor, c.startLine, 1, c.endLine,
				"TODO implement placeholder comment left in production code.",
				"Complete the implementation before finishing the turn."))
		}
	}
	return out
}

func (jf *javaFile) hasCommentMatchingInRange(startLine, endLine int, re *regexp.Regexp) bool {
	for _, c := range jf.comments {
		if c.startLine >= startLine && c.endLine <= endLine && re.MatchString(c.text) {
			return true
		}
	}
	return false
}

// AOG-AI-004: >= 3 consecutive line comments that parse as Java statements.
func (jf *javaFile) ai004CommentedOutCode() []model.Finding {
	var out []model.Finding
	var run []commentNode
	flush := func() {
		if len(run) >= 3 {
			var code strings.Builder
			code.WriteString("class _C { void _m() {\n")
			looksLikeCode := false
			for _, c := range run {
				inner := strings.TrimSpace(strings.TrimPrefix(c.text, "//"))
				if strings.HasSuffix(inner, ";") || strings.HasSuffix(inner, "{") || strings.HasSuffix(inner, "}") {
					looksLikeCode = true
				}
				code.WriteString(inner)
				code.WriteByte('\n')
			}
			code.WriteString("} }\n")
			if looksLikeCode {
				if t, err := syntax.Parse(syntax.LangJava, []byte(code.String())); err == nil {
					valid := !t.HasError()
					t.Close()
					if valid {
						out = append(out, jf.makeFindingAt("AOG-AI-004", "Commented-out code added",
							model.CategoryAIDebris, model.SeverityInfo, run[0].startLine, 1, run[len(run)-1].endLine,
							fmt.Sprintf("%d consecutive commented-out Java lines.", len(run)),
							"Delete dead commented-out code; version control keeps history."))
					}
				}
			}
		}
		run = nil
	}
	for _, c := range jf.comments {
		if !c.isLine {
			flush()
			continue
		}
		if len(run) > 0 && c.startLine == run[len(run)-1].endLine+1 {
			run = append(run, c)
		} else {
			flush()
			run = []commentNode{c}
		}
	}
	flush()
	return out
}

// AOG-AI-005: Placeholder literal.
func (jf *javaFile) ai005PlaceholderLiteral() []model.Finding {
	var out []model.Finding
	for _, lit := range jf.descendantsOfType(jf.tree.Root(), "string_literal") {
		val := strings.TrimSpace(unquoteJavaString(jf.text(lit)))
		if rePlaceholderLit.MatchString(val) || strings.Contains(strings.ToLower(val), "example.com") {
			out = append(out, jf.makeFinding("AOG-AI-005", "Placeholder literal",
				model.CategoryAIDebris, model.SeverityMajor, lit,
				fmt.Sprintf("Placeholder literal %q left in production code.", val),
				"Replace with a real value from configuration or ask the user if the value is unknown."))
		}
	}
	return out
}

// AOG-AI-006: Broad @SuppressWarnings at class level.
func (jf *javaFile) ai006BroadSuppressWarnings() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration", "interface_declaration", "record_declaration") {
		for _, a := range jf.annotationsOf(cls) {
			if a.name != "SuppressWarnings" {
				continue
			}
			low := strings.ToLower(a.text)
			if strings.Contains(low, `"all"`) || strings.Contains(low, `"unchecked"`) || strings.Contains(low, `"rawtypes"`) {
				out = append(out, jf.makeFinding("AOG-AI-006", "Broad warning suppression added",
					model.CategoryAIDebris, model.SeverityInfo, a.node,
					"Class-level broad @SuppressWarnings hides genuine compiler warnings.",
					"Narrow @SuppressWarnings to the specific member and warning."))
			}
		}
	}
	return out
}

// AOG-ARCH-001: Forbidden package dependencies from arch.rules in config.
func (jf *javaFile) checkArchitecture() []model.Finding {
	if jf.cfg == nil || len(jf.cfg.Arch.Rules) == 0 || jf.pkg == "" {
		return nil
	}
	pkgPath := strings.ReplaceAll(jf.pkg, ".", "/")
	var out []model.Finding
	for _, ar := range jf.cfg.Arch.Rules {
		if !matchPackageGlob(ar.From, pkgPath) {
			continue
		}
		for _, imp := range jf.imports {
			impPath := strings.ReplaceAll(imp.path, ".", "/")
			for _, forbidden := range ar.MustNotDependOn {
				if matchPackageGlob(forbidden, impPath) {
					out = append(out, jf.makeFindingAt("AOG-ARCH-001", "Forbidden package dependency",
						model.CategoryArchitecture, model.SeverityMajor, imp.line, 1, imp.line,
						fmt.Sprintf("Package '%s' must not depend on '%s' (forbidden by arch.rules).", jf.pkg, imp.path),
						"Invert the dependency via an interface in an allowed package or move the code."))
					break
				}
			}
		}
	}
	return out
}

func matchPackageGlob(pkgGlob, slashPkg string) bool {
	// Convert Java-style "com.acme.domain.." or "com.acme.domain.**" to glob over '/'
	g := strings.TrimSpace(pkgGlob)
	g = strings.ReplaceAll(g, "..", ".**")
	g = strings.ReplaceAll(g, ".", "/")
	return change.MatchGlob(g, slashPkg)
}
