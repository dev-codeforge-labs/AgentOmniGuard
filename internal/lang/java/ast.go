package java

import (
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

// javaFile holds the parsed AST and pre-indexed context for one Java source file.
type javaFile struct {
	relPath  string
	src      string
	lines    []string
	tree     *syntax.ParsedTree
	isTest   bool
	stack    *project.Stack
	cfg      *config.Config
	pkg      string
	imports  []importDecl
	comments []commentNode
}

type importDecl struct {
	path   string
	static bool
	line   int
}

type commentNode struct {
	text      string
	startLine int
	endLine   int
	isLine    bool
}

func newJavaFile(relPath string, srcBytes []byte, tree *syntax.ParsedTree, isTest bool, stack *project.Stack, cfg *config.Config) *javaFile {
	src := string(srcBytes)
	jf := &javaFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		tree:    tree,
		isTest:  isTest,
		stack:   stack,
		cfg:     cfg,
	}
	jf.indexHeaderAndComments()
	return jf
}

func (jf *javaFile) indexHeaderAndComments() {
	jf.tree.Walk(func(n *gotreesitter.Node) bool {
		t := jf.nodeType(n)
		switch t {
		case "package_declaration":
			txt := strings.TrimSpace(jf.text(n))
			txt = strings.TrimPrefix(txt, "package")
			txt = strings.TrimSuffix(strings.TrimSpace(txt), ";")
			jf.pkg = strings.TrimSpace(txt)
			return false
		case "import_declaration":
			txt := strings.TrimSpace(jf.text(n))
			txt = strings.TrimPrefix(txt, "import")
			txt = strings.TrimSuffix(strings.TrimSpace(txt), ";")
			isStatic := false
			if strings.HasPrefix(txt, "static ") {
				isStatic = true
				txt = strings.TrimSpace(strings.TrimPrefix(txt, "static "))
			}
			sl, _ := jf.linesOf(n)
			jf.imports = append(jf.imports, importDecl{path: strings.TrimSpace(txt), static: isStatic, line: sl})
			return false
		case "line_comment", "block_comment":
			sl, el := jf.linesOf(n)
			jf.comments = append(jf.comments, commentNode{
				text:      jf.text(n),
				startLine: sl,
				endLine:   el,
				isLine:    t == "line_comment",
			})
			return false
		}
		return true
	})
}

func (jf *javaFile) nodeType(n *gotreesitter.Node) string  { return jf.tree.TypeOf(n) }
func (jf *javaFile) text(n *gotreesitter.Node) string      { return jf.tree.TextOf(n) }
func (jf *javaFile) linesOf(n *gotreesitter.Node) (int, int) { return jf.tree.LinesOf(n) }

func (jf *javaFile) lineText(line int) string {
	if line < 1 || line > len(jf.lines) {
		return ""
	}
	return strings.TrimSpace(jf.lines[line-1])
}

func (jf *javaFile) hasSpring() bool {
	if jf.stack != nil && (jf.stack.HasFramework("spring-boot") || jf.stack.HasFramework("spring-framework")) {
		return true
	}
	for _, imp := range jf.imports {
		if strings.HasPrefix(imp.path, "org.springframework.") {
			return true
		}
	}
	return false
}

func (jf *javaFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n *gotreesitter.Node, msg, fix string) model.Finding {
	sl, el := jf.linesOf(n)
	col := 0
	if n != nil {
		col = int(n.StartPoint().Column) + 1
	}
	return jf.makeFindingAt(ruleID, title, cat, sev, sl, col, el, msg, fix)
}

func (jf *javaFile) makeFindingAt(ruleID, title string, cat model.Category, sev model.Severity, line, col, endLine int, msg, fix string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "java",
		File:        jf.relPath,
		Line:        line,
		Column:      col,
		EndLine:     endLine,
		Message:     msg,
		Remediation: fix,
		Snippet:     jf.lineText(line),
		Fingerprint: change.ComputeFingerprint(ruleID, jf.relPath, msg),
	}
}

// --- Tree navigation helpers ---

func (jf *javaFile) childByField(n *gotreesitter.Node, field string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(field, jf.tree.GLang)
}

func (jf *javaFile) childrenOfType(n *gotreesitter.Node, typ string) []*gotreesitter.Node {
	if n == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < n.ChildCount(); i++ {
		c := n.Child(i)
		if jf.nodeType(c) == typ {
			out = append(out, c)
		}
	}
	return out
}

func (jf *javaFile) descendantsOfType(root *gotreesitter.Node, types ...string) []*gotreesitter.Node {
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
		if want[jf.nodeType(n)] {
			out = append(out, n)
		}
		for i := 0; i < n.ChildCount(); i++ {
			walk(n.Child(i))
		}
	}
	walk(root)
	return out
}

func (jf *javaFile) ancestorOfType(n *gotreesitter.Node, types ...string) *gotreesitter.Node {
	want := make(map[string]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		if want[jf.nodeType(p)] {
			return p
		}
	}
	return nil
}

// simpleType erases generic type arguments and package qualifiers:
// "java.util.concurrent.ConcurrentHashMap<String, List<Integer>>" -> "ConcurrentHashMap".
func simpleType(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '<'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSuffix(strings.TrimSpace(s), "[]")
	s = strings.TrimSuffix(strings.TrimSpace(s), "...")
	if dot := strings.LastIndexByte(s, '.'); dot >= 0 {
		s = s[dot+1:]
	}
	return strings.TrimSpace(s)
}

// callInfo extracts receiver, method name, and argument nodes from a method_invocation.
type callInfo struct {
	node     *gotreesitter.Node
	receiver string // empty for unqualified calls
	recNode  *gotreesitter.Node
	name     string
	args     []*gotreesitter.Node
}

func (jf *javaFile) parseCall(n *gotreesitter.Node) (callInfo, bool) {
	if n == nil || jf.nodeType(n) != "method_invocation" {
		return callInfo{}, false
	}
	nameNode := jf.childByField(n, "name")
	if nameNode == nil {
		return callInfo{}, false
	}
	recNode := jf.childByField(n, "object")
	recText := ""
	if recNode != nil {
		recText = strings.TrimSpace(jf.text(recNode))
	}
	args := jf.argNodes(jf.childByField(n, "arguments"))
	return callInfo{
		node:     n,
		receiver: recText,
		recNode:  recNode,
		name:     strings.TrimSpace(jf.text(nameNode)),
		args:     args,
	}, true
}

func (jf *javaFile) argNodes(argList *gotreesitter.Node) []*gotreesitter.Node {
	if argList == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < argList.NamedChildCount(); i++ {
		c := argList.NamedChild(i)
		if t := jf.nodeType(c); t != "line_comment" && t != "block_comment" {
			out = append(out, c)
		}
	}
	return out
}

// annotationsOf extracts annotation names and full nodes from a declaration's modifiers node.
type annInfo struct {
	name string
	text string
	node *gotreesitter.Node
}

func (jf *javaFile) annotationsOf(decl *gotreesitter.Node) []annInfo {
	if decl == nil {
		return nil
	}
	var out []annInfo
	for i := 0; i < decl.ChildCount(); i++ {
		c := decl.Child(i)
		if jf.nodeType(c) != "modifiers" {
			continue
		}
		for j := 0; j < c.ChildCount(); j++ {
			m := c.Child(j)
			mt := jf.nodeType(m)
			if mt == "marker_annotation" || mt == "annotation" {
				nameNode := jf.childByField(m, "name")
				if nameNode != nil {
					out = append(out, annInfo{
						name: simpleType(jf.text(nameNode)),
						text: jf.text(m),
						node: m,
					})
				}
			}
		}
	}
	return out
}

func (jf *javaFile) hasAnnotation(decl *gotreesitter.Node, names ...string) bool {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	for _, a := range jf.annotationsOf(decl) {
		if want[a.name] {
			return true
		}
	}
	return false
}

func (jf *javaFile) modifiersText(decl *gotreesitter.Node) string {
	if decl == nil {
		return ""
	}
	for i := 0; i < decl.ChildCount(); i++ {
		c := decl.Child(i)
		if jf.nodeType(c) == "modifiers" {
			return jf.text(c)
		}
	}
	return ""
}

func (jf *javaFile) hasModifier(decl *gotreesitter.Node, mod string) bool {
	if decl == nil {
		return false
	}
	for i := 0; i < decl.ChildCount(); i++ {
		c := decl.Child(i)
		if jf.nodeType(c) != "modifiers" {
			continue
		}
		for j := 0; j < c.ChildCount(); j++ {
			if jf.text(c.Child(j)) == mod {
				return true
			}
		}
	}
	return false
}

func (jf *javaFile) isMainMethod(m *gotreesitter.Node) bool {
	if m == nil || jf.nodeType(m) != "method_declaration" {
		return false
	}
	nameNode := jf.childByField(m, "name")
	return nameNode != nil && jf.text(nameNode) == "main" && jf.hasModifier(m, "static")
}

// isSingletonBean reports whether classDecl is a Spring/Jakarta singleton bean.
func (jf *javaFile) isSingletonBean(classDecl *gotreesitter.Node) bool {
	if classDecl == nil {
		return false
	}
	if !jf.hasAnnotation(classDecl, "Service", "Component", "Repository", "Controller", "RestController", "Configuration", "Singleton", "ApplicationScoped") {
		return false
	}
	for _, a := range jf.annotationsOf(classDecl) {
		if a.name == "Scope" && !strings.Contains(strings.ToLower(a.text), "singleton") {
			return false
		}
	}
	return true
}

// isInsideLoop reports whether n is inside for/enhanced-for/while/do or a stream forEach/map/filter lambda.
func (jf *javaFile) isInsideLoop(n *gotreesitter.Node) bool {
	return jf.enclosingLoop(n) != nil
}

// enclosingLoop returns the innermost enclosing loop body or stream-iteration lambda, or nil.
func (jf *javaFile) enclosingLoop(n *gotreesitter.Node) *gotreesitter.Node {
	prev := n
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch jf.nodeType(p) {
		case "enhanced_for_statement":
			// Only expressions inside the loop body (not the iterable evaluated once) are inside the loop.
			if body := jf.childByField(p, "body"); body != nil && prev == body {
				return p
			}
		case "for_statement":
			// Exclude the init clause evaluated once before the loop.
			if initNode := jf.childByField(p, "init"); initNode != nil && prev == initNode {
				prev = p
				continue
			}
			return p
		case "while_statement", "do_statement":
			return p
		case "lambda_expression":
			if callNode := jf.ancestorOfType(p, "method_invocation"); callNode != nil {
				if ci, ok := jf.parseCall(callNode); ok {
					switch ci.name {
					case "forEach", "forEachOrdered":
						return p
					case "map", "flatMap", "filter", "peek":
						// Only treat as collection/stream iteration when chained on stream()/parallelStream()
						// (avoids flagging Mono.flatMap / Optional.map single-item continuations).
						if strings.Contains(ci.receiver, "stream()") || strings.Contains(ci.receiver, "parallelStream()") || strings.Contains(ci.receiver, "Stream.of") {
							return p
						}
					}
				}
			}
		case "method_declaration", "constructor_declaration", "class_declaration":
			return nil
		}
		prev = p
	}
	return nil
}

// bodyStatements returns non-comment named statement children of a block (or the node itself if single statement).
func bodyStatements(jf *javaFile, body *gotreesitter.Node) []*gotreesitter.Node {
	if body == nil {
		return nil
	}
	if jf.nodeType(body) != "block" {
		t := jf.nodeType(body)
		if t == "line_comment" || t == "block_comment" || t == "empty_statement" {
			return nil
		}
		return []*gotreesitter.Node{body}
	}
	var out []*gotreesitter.Node
	for i := 0; i < body.NamedChildCount(); i++ {
		c := body.NamedChild(i)
		t := jf.nodeType(c)
		if t == "line_comment" || t == "block_comment" || t == "empty_statement" {
			continue
		}
		out = append(out, c)
	}
	return out
}

// isInsideSynchronized reports whether n is inside a synchronized block or synchronized method.
func (jf *javaFile) isInsideSynchronized(n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch jf.nodeType(p) {
		case "synchronized_statement":
			return true
		case "method_declaration":
			return jf.hasModifier(p, "synchronized")
		case "class_declaration":
			return false
		}
	}
	return false
}

// varBinding records a local/parameter/field declaration's type and initializer within a scope.
type varBinding struct {
	name       string
	typeName   string // erased simple type
	rawType    string
	initNode   *gotreesitter.Node
	declNode   *gotreesitter.Node
	isStatic   bool
	isFinal    bool
	isParam    bool
	isField    bool
	hasReqAnn  bool
}

// collectScopeVars collects fields of the enclosing class plus parameters and locals of methodDecl.
func (jf *javaFile) collectScopeVars(methodDecl *gotreesitter.Node) map[string]varBinding {
	vars := make(map[string]varBinding)
	if cls := jf.ancestorOfType(methodDecl, "class_declaration", "record_declaration"); cls != nil {
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration", "record_declaration") != cls {
				continue
			}
			typeNode := jf.childByField(f, "type")
			if typeNode == nil {
				continue
			}
			rawT := jf.text(typeNode)
			simp := simpleType(rawT)
			isStatic := jf.hasModifier(f, "static")
			isFinal := jf.hasModifier(f, "final")
			for _, d := range jf.descendantsOfType(f, "variable_declarator") {
				nameNode := jf.childByField(d, "name")
				if nameNode == nil {
					continue
				}
				name := jf.text(nameNode)
				vars[name] = varBinding{
					name:     name,
					typeName: simp,
					rawType:  rawT,
					initNode: jf.childByField(d, "value"),
					declNode: f,
					isStatic: isStatic,
					isFinal:  isFinal,
					isField:  true,
				}
			}
		}
	}
	if methodDecl == nil {
		return vars
	}
	// Formal parameters
	if params := jf.childByField(methodDecl, "parameters"); params != nil {
		for _, fp := range jf.descendantsOfType(params, "formal_parameter", "spread_parameter") {
			typeNode := jf.childByField(fp, "type")
			nameNode := jf.childByField(fp, "name")
			if typeNode == nil || nameNode == nil {
				continue
			}
			rawT := jf.text(typeNode)
			name := jf.text(nameNode)
			hasReq := jf.hasAnnotation(fp, "RequestParam", "PathVariable", "RequestHeader", "QueryParam", "PathParam", "RequestBody")
			vars[name] = varBinding{
				name:      name,
				typeName:  simpleType(rawT),
				rawType:   rawT,
				declNode:  fp,
				isParam:   true,
				hasReqAnn: hasReq,
			}
		}
	}
	// Local variables
	for _, lv := range jf.descendantsOfType(methodDecl, "local_variable_declaration") {
		typeNode := jf.childByField(lv, "type")
		if typeNode == nil {
			continue
		}
		rawT := jf.text(typeNode)
		simp := simpleType(rawT)
		isFinal := jf.hasModifier(lv, "final")
		for _, d := range jf.childrenOfType(lv, "variable_declarator") {
			nameNode := jf.childByField(d, "name")
			if nameNode == nil {
				continue
			}
			name := jf.text(nameNode)
			initNode := jf.childByField(d, "value")
			if simp == "var" && initNode != nil {
				if inferred := jf.inferExprType(initNode, vars); inferred != "" {
					simp = inferred
				}
			}
			vars[name] = varBinding{
				name:     name,
				typeName: simp,
				rawType:  rawT,
				initNode: initNode,
				declNode: lv,
				isFinal:  isFinal,
			}
		}
	}
	return vars
}

func (jf *javaFile) inferExprType(expr *gotreesitter.Node, vars map[string]varBinding) string {
	if expr == nil {
		return ""
	}
	switch jf.nodeType(expr) {
	case "string_literal", "text_block":
		return "String"
	case "object_creation_expression":
		if tn := jf.childByField(expr, "type"); tn != nil {
			return simpleType(jf.text(tn))
		}
	case "identifier":
		if vb, ok := vars[jf.text(expr)]; ok {
			return vb.typeName
		}
	case "cast_expression":
		if tn := jf.childByField(expr, "type"); tn != nil {
			return simpleType(jf.text(tn))
		}
	}
	return ""
}

// isEffectivelyConstant returns true if expr is provably a compile-time constant
// (string/primitive literal, static final constant field, or concat of constants).
func (jf *javaFile) isEffectivelyConstant(expr *gotreesitter.Node, vars map[string]varBinding, depth int) bool {
	if expr == nil || depth > 3 {
		return false
	}
	switch jf.nodeType(expr) {
	case "string_literal", "text_block", "decimal_integer_literal", "decimal_floating_point_literal",
		"character_literal", "true", "false", "null_literal":
		return true
	case "parenthesized_expression":
		if expr.NamedChildCount() == 1 {
			return jf.isEffectivelyConstant(expr.NamedChild(0), vars, depth+1)
		}
	case "binary_expression":
		left := jf.childByField(expr, "left")
		right := jf.childByField(expr, "right")
		return jf.isEffectivelyConstant(left, vars, depth+1) && jf.isEffectivelyConstant(right, vars, depth+1)
	case "identifier":
		name := jf.text(expr)
		if vb, ok := vars[name]; ok {
			if vb.isParam {
				return false
			}
			if vb.isField && vb.isStatic && vb.isFinal {
				if vb.initNode == nil {
					return true
				}
				return jf.isEffectivelyConstant(vb.initNode, vars, depth+1)
			}
			if !vb.isField && vb.initNode != nil {
				return jf.isEffectivelyConstant(vb.initNode, vars, depth+1)
			}
		}
		// ALL_CAPS identifier heuristic for external static final constants
		if isAllCapsConst(name) {
			return true
		}
		return false
	case "field_access":
		f := jf.childByField(expr, "field")
		if f != nil && isAllCapsConst(jf.text(f)) {
			return true
		}
		return false
	}
	return false
}

// isDynamicStringBuild reports whether expr is built via non-constant +, concat,
// String.format, formatted, or a local StringBuilder appended with non-constants.
func (jf *javaFile) isDynamicStringBuild(expr *gotreesitter.Node, methodDecl *gotreesitter.Node, vars map[string]varBinding, depth int) bool {
	if expr == nil || depth > 3 {
		return false
	}
	switch jf.nodeType(expr) {
	case "parenthesized_expression":
		if expr.NamedChildCount() == 1 {
			return jf.isDynamicStringBuild(expr.NamedChild(0), methodDecl, vars, depth+1)
		}
	case "binary_expression":
		op := jf.childByField(expr, "operator")
		if op != nil && jf.text(op) == "+" {
			return !jf.isEffectivelyConstant(expr, vars, 0)
		}
	case "method_invocation":
		ci, ok := jf.parseCall(expr)
		if !ok {
			return false
		}
		switch ci.name {
		case "concat":
			return len(ci.args) == 1 && (!jf.isEffectivelyConstant(ci.recNode, vars, 0) || !jf.isEffectivelyConstant(ci.args[0], vars, 0))
		case "format":
			if ci.receiver == "String" && len(ci.args) >= 2 {
				for _, a := range ci.args[1:] {
					if !jf.isEffectivelyConstant(a, vars, 0) {
						return true
					}
				}
			}
		case "formatted":
			for _, a := range ci.args {
				if !jf.isEffectivelyConstant(a, vars, 0) {
					return true
				}
			}
		case "toString":
			// Check StringBuilder/StringBuffer receiver with non-constant append in same method.
			if ci.recNode != nil && jf.nodeType(ci.recNode) == "identifier" {
				sbName := jf.text(ci.recNode)
				if vb, ok := vars[sbName]; ok && (vb.typeName == "StringBuilder" || vb.typeName == "StringBuffer") {
					return jf.builderHasNonConstantAppend(sbName, methodDecl, vars)
				}
			}
			// Chained new StringBuilder(...).append(x).toString()
			if strings.Contains(ci.receiver, ".append(") && !jf.isEffectivelyConstant(ci.recNode, vars, 0) {
				for _, sub := range jf.descendantsOfType(ci.recNode, "method_invocation") {
					if sci, ok := jf.parseCall(sub); ok && sci.name == "append" && len(sci.args) == 1 && !jf.isEffectivelyConstant(sci.args[0], vars, 0) {
						return true
					}
				}
			}
		}
	case "identifier":
		name := jf.text(expr)
		if vb, ok := vars[name]; ok && !vb.isParam && !vb.isField {
			if vb.initNode != nil && jf.isDynamicStringBuild(vb.initNode, methodDecl, vars, depth+1) {
				return true
			}
			// Check reassignment `sql += x;` or `sql = sql + x;` in same method
			if methodDecl != nil {
				for _, assign := range jf.descendantsOfType(methodDecl, "assignment_expression") {
					left := jf.childByField(assign, "left")
					right := jf.childByField(assign, "right")
					if left != nil && jf.text(left) == name {
						if strings.Contains(jf.text(assign), "+=") && !jf.isEffectivelyConstant(right, vars, 0) {
							return true
						}
						if jf.isDynamicStringBuild(right, methodDecl, vars, depth+1) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func (jf *javaFile) builderHasNonConstantAppend(sbName string, methodDecl *gotreesitter.Node, vars map[string]varBinding) bool {
	if methodDecl == nil {
		return false
	}
	for _, call := range jf.descendantsOfType(methodDecl, "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok || ci.name != "append" || len(ci.args) != 1 {
			continue
		}
		if ci.receiver == sbName || strings.HasPrefix(ci.receiver, sbName+".") {
			if !jf.isEffectivelyConstant(ci.args[0], vars, 0) {
				return true
			}
		}
	}
	return false
}

func unquoteJavaString(lit string) string {
	s := strings.TrimSpace(lit)
	if strings.HasPrefix(s, `"""`) && strings.HasSuffix(s, `"""`) && len(s) >= 6 {
		return strings.TrimSpace(s[3 : len(s)-3])
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		return s[1 : len(s)-1]
	}
	return s
}

var reAllCapsConst = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,}$`)

func isAllCapsConst(name string) bool {
	return reAllCapsConst.MatchString(name)
}
