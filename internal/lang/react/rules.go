package react

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
	"github.com/odvcencio/gotreesitter"
)

type reactFile struct {
	relPath string
	src     string
	lines   []string
	tree    *syntax.ParsedTree
	isTest  bool
	stack   *project.Stack
	cfg     *config.Config
}

func newReactFile(relPath string, content []byte, tree *syntax.ParsedTree, isTest bool, stack *project.Stack, cfg *config.Config) *reactFile {
	src := string(content)
	return &reactFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		tree:    tree,
		isTest:  isTest,
		stack:   stack,
		cfg:     cfg,
	}
}

func (rf *reactFile) nt(n *gotreesitter.Node) string  { return rf.tree.TypeOf(n) }
func (rf *reactFile) txt(n *gotreesitter.Node) string { return rf.tree.TextOf(n) }
func (rf *reactFile) linesOf(n *gotreesitter.Node) (int, int) {
	return rf.tree.LinesOf(n)
}
func (rf *reactFile) childByField(n *gotreesitter.Node, f string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(f, rf.tree.GLang)
}

func (rf *reactFile) lineText(line int) string {
	if line < 1 || line > len(rf.lines) {
		return ""
	}
	return strings.TrimSpace(rf.lines[line-1])
}

func (rf *reactFile) descendants(root *gotreesitter.Node, types ...string) []*gotreesitter.Node {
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
		if want[rf.nt(n)] {
			out = append(out, n)
		}
		for i := 0; i < n.ChildCount(); i++ {
			walk(n.Child(i))
		}
	}
	walk(root)
	return out
}

func (rf *reactFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n *gotreesitter.Node, msg, fix string) model.Finding {
	sl, el := rf.linesOf(n)
	col := 1
	if n != nil {
		col = int(n.StartPoint().Column) + 1
	}
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "react",
		File:        rf.relPath,
		Line:        sl,
		Column:      col,
		EndLine:     el,
		Message:     msg,
		Remediation: fix,
		Snippet:     rf.lineText(sl),
		Fingerprint: change.ComputeFingerprint(ruleID, rf.relPath, msg),
	}
}

func (rf *reactFile) callArgNodes(call *gotreesitter.Node) []*gotreesitter.Node {
	args := rf.childByField(call, "arguments")
	if args == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < args.NamedChildCount(); i++ {
		out = append(out, args.NamedChild(i))
	}
	return out
}

// --- JSX Security (AOG-REACT-001, AOG-REACT-002) ---

var (
	reSanitizeCall = regexp.MustCompile(`(?i)\b(DOMPurify\.sanitize|sanitizeHtml|sanitize|xss)\s*\(`)
	reJSProtocol   = regexp.MustCompile(`(?i)javascript\s*:`)
)

func (rf *reactFile) checkJSXSecurity() []model.Finding {
	if rf.isTest {
		return nil
	}
	var out []model.Finding
	root := rf.tree.Root()

	for _, attr := range rf.descendants(root, "jsx_attribute") {
		if attr.NamedChildCount() < 2 {
			continue
		}
		name := strings.TrimSpace(rf.txt(attr.NamedChild(0)))
		valNode := attr.NamedChild(1)
		valTxt := rf.txt(valNode)

		// AOG-REACT-001: dangerouslySetInnerHTML without sanitization
		if name == "dangerouslySetInnerHTML" && !reSanitizeCall.MatchString(valTxt) {
			out = append(out, rf.makeFinding("AOG-REACT-001", "Unsanitized dangerouslySetInnerHTML",
				model.CategorySecurity, model.SeverityBlocker, attr,
				"dangerouslySetInnerHTML injects raw HTML without DOMPurify sanitization (XSS risk).",
				"Render plain JSX text instead, or sanitize HTML explicitly with DOMPurify.sanitize(html)."))
		}

		// AOG-REACT-002: javascript: URI in href/src/action/formAction
		if (name == "href" || name == "src" || name == "action" || name == "formAction") && reJSProtocol.MatchString(valTxt) {
			out = append(out, rf.makeFinding("AOG-REACT-002", "javascript: URI in JSX href/src/action",
				model.CategorySecurity, model.SeverityCritical, attr,
				fmt.Sprintf("JSX attribute %s contains a 'javascript:' URI (XSS risk).", name),
				"Use an onClick handler on a <button> or validate that URLs start with https:// or / ."))
		}
	}
	return out
}

// --- Rules of Hooks & useEffect Cleanup / AbortController (AOG-REACT-003, 004, 007) ---

var (
	reHookName    = regexp.MustCompile(`^(?:React\.)?use[A-Z][A-Za-z0-9_]*$`)
	reLeakSetup   = regexp.MustCompile(`\b(setInterval|addEventListener|subscribe|new\s+WebSocket|new\s+EventSource)\s*\(`)
	reFetchInEff  = regexp.MustCompile(`\bfetch\s*\(`)
	reAbortSignal = regexp.MustCompile(`\b(AbortController|abort\s*\(|signal\b)`)
)

func (rf *reactFile) checkHooksAndEffects() []model.Finding {
	if rf.isTest {
		return nil
	}
	var out []model.Finding
	root := rf.tree.Root()

	for _, call := range rf.descendants(root, "call_expression") {
		fn := rf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(rf.txt(fn))

		// AOG-REACT-003: Rules of Hooks — hook called inside conditional or loop
		if reHookName.MatchString(fnTxt) {
			if branch := enclosingBranchOrLoop(rf, call); branch != "" {
				out = append(out, rf.makeFinding("AOG-REACT-003", "React Hook called conditionally or in a loop",
					model.CategoryFramework, model.SeverityCritical, call,
					fmt.Sprintf("React Hook %s() is called inside a %s, violating the Rules of Hooks.", fnTxt, branch),
					"Call Hooks unconditionally at the top level of your React component or custom Hook."))
			}
		}

		// AOG-REACT-004 & AOG-REACT-007: useEffect / useLayoutEffect checks
		if fnTxt == "useEffect" || fnTxt == "React.useEffect" || fnTxt == "useLayoutEffect" || fnTxt == "React.useLayoutEffect" {
			args := rf.callArgNodes(call)
			if len(args) < 1 {
				continue
			}
			cb := args[0]
			body := rf.childByField(cb, "body")
			if body == nil {
				continue
			}
			bodyTxt := rf.txt(body)
			hasCleanupReturn := hasTopLevelReturnWithValue(rf, body)

			if m := reLeakSetup.FindStringSubmatch(bodyTxt); m != nil && !hasCleanupReturn {
				out = append(out, rf.makeFinding("AOG-REACT-004", "useEffect missing cleanup for interval/listener/subscription",
					model.CategoryFramework, model.SeverityCritical, call,
					fmt.Sprintf("%s() registers %s without returning a cleanup function (leaks on unmount/re-render).", fnTxt, m[1]),
					"Return a cleanup function from useEffect (e.g. 'return () => clearInterval(id);' or 'removeEventListener')."))
			}

			if reFetchInEff.MatchString(bodyTxt) && !reAbortSignal.MatchString(bodyTxt) {
				out = append(out, rf.makeFinding("AOG-REACT-007", "fetch() inside useEffect without AbortController cleanup",
					model.CategoryResilience, model.SeverityCritical, call,
					"fetch() inside useEffect lacks an AbortController signal and cleanup (risks stale responses on unmount/race).",
					"Create 'const controller = new AbortController();', pass '{ signal: controller.signal }', and 'return () => controller.abort();'."))
			}
		}
	}
	return out
}

func enclosingBranchOrLoop(rf *reactFile, n *gotreesitter.Node) string {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch rf.nt(p) {
		case "if_statement":
			return "conditional (if)"
		case "ternary_expression":
			return "conditional (ternary)"
		case "switch_statement":
			return "conditional (switch)"
		case "for_statement", "for_in_statement", "while_statement", "do_statement":
			return "loop"
		case "function_declaration", "arrow_function", "function_expression", "method_definition":
			return ""
		}
	}
	return ""
}

func hasTopLevelReturnWithValue(rf *reactFile, body *gotreesitter.Node) bool {
	if rf.nt(body) != "statement_block" {
		return true
	}
	for _, ret := range rf.descendants(body, "return_statement") {
		// Ensure the return belongs directly to this effect callback (not a nested function)
		enclosingFn := (*gotreesitter.Node)(nil)
		for p := ret.Parent(); p != nil && p != body; p = p.Parent() {
			t := rf.nt(p)
			if t == "arrow_function" || t == "function_expression" || t == "function_declaration" {
				enclosingFn = p
				break
			}
		}
		if enclosingFn == nil && ret.NamedChildCount() > 0 {
			return true
		}
	}
	return false
}

// --- Direct State Mutation & Index Keys (AOG-REACT-005, AOG-REACT-006) ---

var mutatingArrayMethods = map[string]bool{
	"push": true, "pop": true, "shift": true, "unshift": true,
	"splice": true, "sort": true, "reverse": true, "fill": true,
}

func (rf *reactFile) checkStateAndKeys() []model.Finding {
	if rf.isTest {
		return nil
	}
	var out []model.Finding
	root := rf.tree.Root()

	// AOG-REACT-005: Collect state variables from `const [stateVar, setStateVar] = useState(...)`
	for _, fn := range rf.descendants(root, "function_declaration", "arrow_function", "function_expression") {
		stateVars := make(map[string]bool)
		for _, vd := range rf.descendants(fn, "variable_declarator") {
			val := rf.childByField(vd, "value")
			name := rf.childByField(vd, "name")
			if val == nil || name == nil || rf.nt(name) != "array_pattern" {
				continue
			}
			vt := rf.txt(val)
			if !strings.HasPrefix(vt, "useState") && !strings.HasPrefix(vt, "React.useState") {
				continue
			}
			if name.NamedChildCount() >= 1 && rf.nt(name.NamedChild(0)) == "identifier" {
				stateVars[strings.TrimSpace(rf.txt(name.NamedChild(0)))] = true
			}
		}
		if len(stateVars) == 0 {
			continue
		}
		// Check mutating method calls: items.push(...), items.splice(...), etc.
		for _, call := range rf.descendants(fn, "call_expression") {
			callee := rf.childByField(call, "function")
			if callee == nil || rf.nt(callee) != "member_expression" {
				continue
			}
			obj := rf.childByField(callee, "object")
			prop := rf.childByField(callee, "property")
			if obj != nil && prop != nil && stateVars[strings.TrimSpace(rf.txt(obj))] && mutatingArrayMethods[strings.TrimSpace(rf.txt(prop))] {
				out = append(out, rf.makeFinding("AOG-REACT-005", "Direct mutation of React useState value",
					model.CategoryFramework, model.SeverityCritical, call,
					fmt.Sprintf("State variable '%s' is mutated directly via .%s() instead of creating a new copy.", rf.txt(obj), rf.txt(prop)),
					"Create a new array/object (e.g. setItems(prev => [...prev, item])) so React detects the state update."))
			}
		}
		// Check direct property/index assignment: state.x = ... or items[i] = ...
		for _, as := range rf.descendants(fn, "assignment_expression") {
			left := rf.childByField(as, "left")
			if left == nil {
				continue
			}
			lt := rf.nt(left)
			if lt == "member_expression" || lt == "subscript_expression" {
				if obj := rf.childByField(left, "object"); obj != nil && stateVars[strings.TrimSpace(rf.txt(obj))] {
					out = append(out, rf.makeFinding("AOG-REACT-005", "Direct mutation of React useState value",
						model.CategoryFramework, model.SeverityCritical, as,
						fmt.Sprintf("State variable '%s' is mutated in place (%s).", rf.txt(obj), rf.txt(left)),
						"Use the state setter with an immutable update (e.g. setState(prev => ({ ...prev, field: val })))."))
				}
			}
		}
	}

	// AOG-REACT-006: Array index used as JSX `key={idx}` inside `.map((item, idx) => <... key={idx} />)`
	for _, call := range rf.descendants(root, "call_expression") {
		fn := rf.childByField(call, "function")
		if fn == nil || rf.nt(fn) != "member_expression" {
			continue
		}
		prop := rf.childByField(fn, "property")
		if prop == nil || strings.TrimSpace(rf.txt(prop)) != "map" {
			continue
		}
		args := rf.callArgNodes(call)
		if len(args) < 1 {
			continue
		}
		cb := args[0]
		idxParam := secondParamName(rf, cb)
		if idxParam == "" {
			continue
		}
		for _, attr := range rf.descendants(cb, "jsx_attribute") {
			if attr.NamedChildCount() < 2 {
				continue
			}
			if strings.TrimSpace(rf.txt(attr.NamedChild(0))) != "key" {
				continue
			}
			valTxt := strings.TrimSpace(rf.txt(attr.NamedChild(1)))
			if valTxt == "{"+idxParam+"}" {
				out = append(out, rf.makeFinding("AOG-REACT-006", "Array index used as JSX key prop",
					model.CategoryFramework, model.SeverityMajor, attr,
					fmt.Sprintf("JSX key uses the .map() array index '%s', which causes state bugs on list reordering.", idxParam),
					"Use a stable unique identifier from the item (e.g. key={item.id})."))
			}
		}
	}

	return out
}

func secondParamName(rf *reactFile, fn *gotreesitter.Node) string {
	params := rf.childByField(fn, "parameters")
	if params == nil || params.NamedChildCount() < 2 {
		return ""
	}
	p := params.NamedChild(1)
	if rf.nt(p) == "required_parameter" || rf.nt(p) == "optional_parameter" {
		if pat := rf.childByField(p, "pattern"); pat != nil {
			return strings.TrimSpace(rf.txt(pat))
		}
	}
	if rf.nt(p) == "identifier" {
		return strings.TrimSpace(rf.txt(p))
	}
	// Strip type annotation fallback (`idx: number`)
	raw := strings.TrimSpace(rf.txt(p))
	if colon := strings.IndexByte(raw, ':'); colon >= 0 {
		raw = strings.TrimSpace(raw[:colon])
	}
	return raw
}

// --- React Testing Library integrity (empty waitFor callback) ---

func (rf *reactFile) checkReactTestIntegrity() []model.Finding {
	if !rf.isTest {
		return nil
	}
	var out []model.Finding
	for _, call := range rf.descendants(rf.tree.Root(), "call_expression") {
		fn := rf.childByField(call, "function")
		if fn == nil || strings.TrimSpace(rf.txt(fn)) != "waitFor" {
			continue
		}
		args := rf.callArgNodes(call)
		if len(args) >= 1 {
			if body := rf.childByField(args[0], "body"); body != nil && rf.nt(body) == "statement_block" {
				stmts := 0
				for i := 0; i < body.NamedChildCount(); i++ {
					if rf.nt(body.NamedChild(i)) != "comment" {
						stmts++
					}
				}
				if stmts == 0 {
					out = append(out, rf.makeFinding("AOG-TST-005", "Trivial assertion",
						model.CategoryTestIntegrity, model.SeverityCritical, call,
						"waitFor(() => {}) with an empty callback always resolves without asserting anything.",
						"Put a real assertion (expect(...)) inside the waitFor callback."))
				}
			}
		}
	}
	return out
}
