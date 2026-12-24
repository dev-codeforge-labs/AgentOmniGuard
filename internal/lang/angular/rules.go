package angular

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
	"github.com/odvcencio/gotreesitter"
)

type ngTSFile struct {
	relPath string
	src     string
	lines   []string
	tree    *syntax.ParsedTree
	isTest  bool
}

func newNgTSFile(relPath string, content []byte, tree *syntax.ParsedTree, isTest bool) *ngTSFile {
	src := string(content)
	return &ngTSFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		tree:    tree,
		isTest:  isTest,
	}
}

func (af *ngTSFile) nt(n *gotreesitter.Node) string  { return af.tree.TypeOf(n) }
func (af *ngTSFile) txt(n *gotreesitter.Node) string { return af.tree.TextOf(n) }
func (af *ngTSFile) linesOf(n *gotreesitter.Node) (int, int) {
	return af.tree.LinesOf(n)
}
func (af *ngTSFile) childByField(n *gotreesitter.Node, f string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(f, af.tree.GLang)
}

func (af *ngTSFile) lineText(line int) string {
	if line < 1 || line > len(af.lines) {
		return ""
	}
	return strings.TrimSpace(af.lines[line-1])
}

func (af *ngTSFile) descendants(root *gotreesitter.Node, types ...string) []*gotreesitter.Node {
	if root == nil {
		return nil
	}
	want := make(map[string]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	var out []*gotreesitter.Node
	var walk func(n *gotreesitter.Node)
	walk = func(n *gotreesitter.Node) {
		if n == nil {
			return
		}
		if want[af.nt(n)] {
			out = append(out, n)
		}
		for i := 0; i < n.ChildCount(); i++ {
			walk(n.Child(i))
		}
	}
	walk(root)
	return out
}

func (af *ngTSFile) ancestor(n *gotreesitter.Node, types ...string) *gotreesitter.Node {
	want := make(map[string]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		if want[af.nt(p)] {
			return p
		}
	}
	return nil
}

func (af *ngTSFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n *gotreesitter.Node, msg, fix string) model.Finding {
	sl, el := af.linesOf(n)
	col := 1
	if n != nil {
		col = int(n.StartPoint().Column) + 1
	}
	return makeNgFindingAt(af.relPath, af.lines, ruleID, title, cat, sev, sl, col, el, msg, fix)
}

func makeNgFindingAt(relPath string, lines []string, ruleID, title string, cat model.Category, sev model.Severity, line, col, endLine int, msg, fix string) model.Finding {
	snip := ""
	if line >= 1 && line <= len(lines) {
		snip = strings.TrimSpace(lines[line-1])
	}
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "angular",
		File:        filepath.ToSlash(relPath),
		Line:        line,
		Column:      col,
		EndLine:     endLine,
		Message:     msg,
		Remediation: fix,
		Snippet:     snip,
		Fingerprint: change.ComputeFingerprint(ruleID, relPath, msg),
	}
}

// --- Angular TypeScript Rules (AOG-NG-001, 002, 003, 005) ---

var (
	reRxJSTeardown     = regexp.MustCompile(`\b(takeUntilDestroyed|takeUntil|take\s*\(\s*1\s*\)|first\s*\(|last\s*\()`)
	reNgDestroyCleanup = regexp.MustCompile(`ngOnDestroy[\s\S]*?\.(unsubscribe|next|complete)\s*\(`)
	reNgHttpClientCall = regexp.MustCompile(`(?i)(?:^|\.)(?:http|httpClient)\.(get|post|put|delete|patch|head|options|request)$`)
	reNgHttpResilience = regexp.MustCompile(`\b(timeout|catchError|retry|retryWhen)\s*\(|\berror\s*:`)
	reBypassTrust      = regexp.MustCompile(`\bbypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)$`)
)

func (af *ngTSFile) checkRxJSAndHttp() []model.Finding {
	if af.isTest {
		return nil
	}
	var out []model.Finding
	root := af.tree.Root()
	isComponentOrDirective := strings.Contains(af.src, "@Component") || strings.Contains(af.src, "@Directive")
	hasDestroyUnsub := reNgDestroyCleanup.MatchString(af.src)

	for _, call := range af.descendants(root, "call_expression") {
		fn := af.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(af.txt(fn))

		// AOG-NG-001 & AOG-NG-002: RxJS `.subscribe(...)`
		if strings.HasSuffix(fnTxt, ".subscribe") {
			// AOG-NG-002: Nested .subscribe() inside another .subscribe()
			if isNestedInsideSubscribe(af, call) {
				out = append(out, af.makeFinding("AOG-NG-002", "Nested RxJS .subscribe() inside .subscribe()",
					model.CategoryFramework, model.SeverityMajor, call,
					"Nested .subscribe() inside another .subscribe() causes race conditions and subscription leaks.",
					"Flatten the stream with higher-order RxJS operators (switchMap, concatMap, mergeMap, or exhaustMap)."))
			}

			// AOG-NG-001: Unmanaged .subscribe() inside @Component / @Directive
			if isComponentOrDirective {
				callTxt := af.txt(call)
				// Exempt single-emission HttpClient calls (which complete automatically) or teardown operators
				isHttpSingle := strings.Contains(strings.ToLower(fnTxt), "this.http.") || strings.Contains(strings.ToLower(fnTxt), "httpclient.")
				hasTeardown := reRxJSTeardown.MatchString(callTxt) || isHttpSingle
				if !hasTeardown {
					// Also exempt when Subscription is captured and class has ngOnDestroy().unsubscribe()
					stmtTxt := callTxt
					if st := af.ancestor(call, "expression_statement", "lexical_declaration", "variable_declaration"); st != nil {
						stmtTxt = af.txt(st)
					}
					storedSub := strings.Contains(stmtTxt, ".add(") || strings.Contains(stmtTxt, "=")
					if !(storedSub && hasDestroyUnsub) {
						out = append(out, af.makeFinding("AOG-NG-001", "RxJS .subscribe() without unsubscribe/takeUntilDestroyed",
							model.CategoryFramework, model.SeverityCritical, call,
							"RxJS .subscribe() in an Angular component/directive has no teardown (memory leak on destroy).",
							"Pipe through takeUntilDestroyed(this.destroyRef), use the async pipe in the template, or unsubscribe in ngOnDestroy()."))
					}
				}
			}
		}

		// AOG-NG-005: Angular HttpClient call without timeout() or catchError()/error handler
		if reNgHttpClientCall.MatchString(fnTxt) {
			// Inspect the enclosing chain/statement/method (e.g. `return this.http.get(...).pipe(timeout(5000), catchError(...))`)
			chainTxt := af.txt(call)
			if st := af.ancestor(call, "return_statement", "expression_statement", "lexical_declaration", "variable_declaration"); st != nil {
				chainTxt = af.txt(st)
			}
			if !reNgHttpResilience.MatchString(chainTxt) {
				out = append(out, af.makeFinding("AOG-NG-005", "Angular HttpClient call without timeout or error handling",
					model.CategoryResilience, model.SeverityCritical, call,
					fmt.Sprintf("HttpClient call %s() has no RxJS timeout() or catchError()/error handler.", fnTxt),
					"Chain .pipe(timeout(10_000), catchError(...)) or handle errors via an HTTP interceptor + timeout."))
			}
		}
	}

	return out
}

func isNestedInsideSubscribe(af *ngTSFile, call *gotreesitter.Node) bool {
	for p := call.Parent(); p != nil; p = p.Parent() {
		if af.nt(p) == "call_expression" {
			if fn := af.childByField(p, "function"); fn != nil && strings.HasSuffix(strings.TrimSpace(af.txt(fn)), ".subscribe") {
				return true
			}
		}
	}
	return false
}

func (af *ngTSFile) checkSanitizerAndInlineTemplates() []model.Finding {
	if af.isTest {
		return nil
	}
	var out []model.Finding
	root := af.tree.Root()

	// AOG-NG-003: DomSanitizer.bypassSecurityTrust*
	for _, call := range af.descendants(root, "call_expression") {
		fn := af.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(af.txt(fn))
		if reBypassTrust.MatchString(fnTxt) {
			out = append(out, af.makeFinding("AOG-NG-003", "DomSanitizer.bypassSecurityTrust* bypasses XSS protection",
				model.CategorySecurity, model.SeverityBlocker, call,
				fmt.Sprintf("%s() disables Angular's built-in XSS sanitization.", fnTxt),
				"Let Angular sanitize the value automatically, or sanitize explicitly with DOMPurify before trusting."))
		}
	}

	// Inline @Component({ template: `...` }) checks for AOG-NG-004 and AOG-NG-006
	for _, pair := range af.descendants(root, "pair") {
		k := af.childByField(pair, "key")
		v := af.childByField(pair, "value")
		if k == nil || v == nil || strings.TrimSpace(af.txt(k)) != "template" {
			continue
		}
		vt := af.nt(v)
		if vt != "template_string" && vt != "string" {
			continue
		}
		startLine, _ := af.linesOf(v)
		raw := af.txt(v)
		if len(raw) >= 2 {
			raw = raw[1 : len(raw)-1]
		}
		out = append(out, scanAngularTemplateText(af.relPath, af.lines, raw, startLine-1)...)
	}

	return out
}

// --- Angular HTML Template Rules (AOG-NG-004, AOG-NG-006) ---

var (
	reNgInnerHTML = regexp.MustCompile(`(?i)\[(?:innerHTML|outerHTML)\]\s*=\s*["']([^"']+)["']`)
	reNgJSHref    = regexp.MustCompile(`(?i)\b(?:href|src|action)\s*=\s*["']\s*javascript\s*:`)
	reNgFor       = regexp.MustCompile(`\*ngFor\s*=\s*["']([^"']+)["']`)
)

func analyzeAngularTemplate(relPath string, content []byte, isTest bool) ([]model.Finding, error) {
	if isTest {
		return nil, nil
	}
	var out []model.Finding

	// Parse with pure-Go gotreesitter Angular grammar to catch template syntax errors.
	tree, err := syntax.Parse(syntax.LangAngular, content)
	if err == nil {
		defer tree.Close()
		if synFinding, hasErr := tree.SyntaxFinding(relPath); hasErr {
			out = append(out, synFinding)
		}
	}

	src := string(content)
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	out = append(out, scanAngularTemplateText(relPath, lines, src, 0)...)
	return out, nil
}

func scanAngularTemplateText(relPath string, fileLines []string, tpl string, lineOffset int) []model.Finding {
	var out []model.Finding
	tplLines := strings.Split(strings.ReplaceAll(tpl, "\r\n", "\n"), "\n")

	for i, line := range tplLines {
		ln := lineOffset + i + 1
		// AOG-NG-004: [innerHTML]="expr" / [outerHTML]="expr" / javascript: href
		if m := reNgInnerHTML.FindStringSubmatch(line); m != nil {
			expr := strings.TrimSpace(m[1])
			// Exempt static single-quoted string literals like [innerHTML]="'hello'"
			if !(strings.HasPrefix(expr, "'") && strings.HasSuffix(expr, "'")) {
				out = append(out, makeNgFindingAt(relPath, fileLines, "AOG-NG-004",
					"Dynamic [innerHTML] / [outerHTML] binding in Angular template",
					model.CategorySecurity, model.SeverityCritical, ln, 1, ln,
					fmt.Sprintf("Template binds dynamic expression %q to [innerHTML]/[outerHTML] (XSS risk).", expr),
					"Prefer Angular interpolation {{ ... }} or explicitly sanitize content before binding."))
			}
		}
		if reNgJSHref.MatchString(line) {
			out = append(out, makeNgFindingAt(relPath, fileLines, "AOG-NG-004",
				"Dynamic [innerHTML] / [outerHTML] binding in Angular template",
				model.CategorySecurity, model.SeverityCritical, ln, 1, ln,
				"Template attribute uses a 'javascript:' URI (XSS risk).",
				"Use an Angular (click) event binding on a <button> instead of javascript: URIs."))
		}

		// AOG-NG-006: *ngFor without trackBy
		if m := reNgFor.FindStringSubmatch(line); m != nil {
			expr := m[1]
			if !strings.Contains(expr, "trackBy") {
				out = append(out, makeNgFindingAt(relPath, fileLines, "AOG-NG-006",
					"*ngFor directive missing trackBy function",
					model.CategoryPerformance, model.SeverityMajor, ln, 1, ln,
					"*ngFor omits trackBy, causing Angular to destroy and recreate all DOM nodes on list updates.",
					"Add '; trackBy: trackById' to *ngFor, or migrate to Angular's '@for (item of items; track item.id)'."))
			}
		}
	}
	return out
}
