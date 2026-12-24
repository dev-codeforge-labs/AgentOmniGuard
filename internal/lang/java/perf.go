package java

import (
	"fmt"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/odvcencio/gotreesitter"
)

func (jf *javaFile) checkPerformance() []model.Finding {
	if jf.isTest {
		return nil
	}
	var out []model.Finding
	out = append(out, jf.perf001StringConcatInLoop()...)
	out = append(out, jf.perf002RegexInLoop()...)
	out = append(out, jf.perf003ExpensiveObject()...)
	out = append(out, jf.perf004UnbufferedStreamIO()...)
	out = append(out, jf.perf005LinearLookupInLoop()...)
	out = append(out, jf.perf006ArrayListRemoveZeroInLoop()...)
	out = append(out, jf.perf007BoxedAccumulatorInLoop()...)
	out = append(out, jf.perf008BusyWait()...)
	out = append(out, jf.perf009WholeFileInLoop()...)
	return out
}

// AOG-PERF-001: String concatenation in a loop (s += x or s = s + x where s is String declared outside loop).
func (jf *javaFile) perf001StringConcatInLoop() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, assign := range jf.descendantsOfType(m, "assignment_expression") {
			loop := jf.enclosingLoop(assign)
			if loop == nil {
				continue
			}
			left := jf.childByField(assign, "left")
			right := jf.childByField(assign, "right")
			op := jf.childByField(assign, "operator")
			if left == nil || right == nil || op == nil || jf.nodeType(left) != "identifier" {
				continue
			}
			name := jf.text(left)
			vb, ok := vars[name]
			if !ok || vb.typeName != "String" {
				continue
			}
			// Declared outside the loop (or is a field/param).
			if vb.declNode != nil && !vb.isField && !vb.isParam && vb.declNode.StartByte() >= loop.StartByte() {
				continue
			}
			opTxt := strings.TrimSpace(jf.text(op))
			isConcat := false
			if opTxt == "+=" {
				isConcat = true
			} else if opTxt == "=" && jf.nodeType(right) == "binary_expression" {
				rop := jf.childByField(right, "operator")
				if rop != nil && jf.text(rop) == "+" {
					rl := jf.childByField(right, "left")
					rr := jf.childByField(right, "right")
					if (rl != nil && jf.text(rl) == name) || (rr != nil && jf.text(rr) == name) {
						isConcat = true
					}
				}
			}
			if isConcat {
				out = append(out, jf.makeFinding("AOG-PERF-001", "String concatenation in loop",
					model.CategoryPerformance, model.SeverityMajor, assign,
					fmt.Sprintf("String '%s' is concatenated inside a loop (quadratic copying).", name),
					"Accumulate with a StringBuilder declared before the loop and call toString() after."))
			}
		}
	}
	return out
}

// AOG-PERF-002: Regex compiled in a loop.
func (jf *javaFile) perf002RegexInLoop() []model.Finding {
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		if !jf.isInsideLoop(call) {
			continue
		}
		ci, ok := jf.parseCall(call)
		if !ok || len(ci.args) == 0 {
			continue
		}
		switch {
		case ci.name == "compile" && simpleType(ci.receiver) == "Pattern":
			out = append(out, jf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, call,
				"Pattern.compile() is called inside a loop.",
				"Compile the Pattern once as a static final field or before the loop and reuse its Matcher."))
		case ci.name == "matches" && ci.receiver != "" && simpleType(ci.receiver) != "Pattern":
			// String.matches(regex) or Pattern.matches(regex, input)
			out = append(out, jf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, call,
				fmt.Sprintf("%s.matches() recompiles the regex on every loop iteration.", ci.receiver),
				"Pre-compile a Pattern before the loop and call pattern.matcher(s).matches()."))
		case ci.name == "matches" && simpleType(ci.receiver) == "Pattern" && len(ci.args) == 2:
			out = append(out, jf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, call,
				"Pattern.matches() recompiles the regex on every loop iteration.",
				"Pre-compile a Pattern before the loop and reuse it."))
		case (ci.name == "replaceAll" || ci.name == "replaceFirst") && ci.receiver != "":
			out = append(out, jf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, call,
				fmt.Sprintf("String.%s() recompiles the regex on every loop iteration.", ci.name),
				"Use String.replace() for literal text or pre-compile a Pattern before the loop."))
		case ci.name == "split" && ci.receiver != "" && len(ci.args) >= 1:
			// Java optimizes single non-regex char split (and 2-char escaped metachar); flag real regexes.
			arg0 := jf.text(ci.args[0])
			if jf.nodeType(ci.args[0]) == "string_literal" {
				unq := unquoteJavaString(arg0)
				if !isRealRegexSplit(unq) {
					continue
				}
			}
			out = append(out, jf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, call,
				"String.split() with a regex recompiles the Pattern on every loop iteration.",
				"Compile the Pattern once before the loop and call pattern.split(s)."))
		}
	}
	return out
}

func isRealRegexSplit(pat string) bool {
	// JVM fast-path in String.split avoids Pattern compilation for a single non-regex-meta character
	// (like "," or ":" or " ") or a backslash + regex metacharacter (like `\.`).
	const meta = ".$|()[{^?*+\\"
	if len(pat) == 1 && !strings.ContainsRune(meta, rune(pat[0])) {
		return false
	}
	if len(pat) == 2 && pat[0] == '\\' && strings.ContainsRune(meta, rune(pat[1])) {
		return false
	}
	return true
}

// AOG-PERF-003: Expensive object created repeatedly (in loop, or in a Spring bean request method).
func (jf *javaFile) perf003ExpensiveObject() []model.Finding {
	alwaysExpensiveCtors := map[string]bool{
		"ObjectMapper": true, "XmlMapper": true, "Gson": true, "RestTemplate": true,
	}
	loopOnlyCtors := map[string]bool{
		"SimpleDateFormat": true,
	}

	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		isBean := jf.isSingletonBean(cls)
		isConfig := jf.hasAnnotation(cls, "Configuration")
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			if isConfig && jf.hasAnnotation(m, "Bean") {
				continue // @Bean factory methods are invoked once at startup
			}
			if jf.hasAnnotation(m, "PostConstruct") {
				continue
			}
			inBeanMethod := isBean && !jf.hasModifier(m, "static")

			for _, create := range jf.descendantsOfType(m, "object_creation_expression") {
				tn := jf.childByField(create, "type")
				if tn == nil {
					continue
				}
				st := simpleType(jf.text(tn))
				inLoop := jf.isInsideLoop(create)
				if alwaysExpensiveCtors[st] && (inLoop || inBeanMethod) {
					out = append(out, jf.makeFinding("AOG-PERF-003", "Expensive object created repeatedly",
						model.CategoryPerformance, model.SeverityMajor, create,
						fmt.Sprintf("new %s() created repeatedly (%s).", st, loopOrBean(inLoop)),
						fmt.Sprintf("Create %s once (as a bean or static/instance field) and reuse it.", st)))
				} else if loopOnlyCtors[st] && inLoop {
					out = append(out, jf.makeFinding("AOG-PERF-003", "Expensive object created repeatedly",
						model.CategoryPerformance, model.SeverityMajor, create,
						fmt.Sprintf("new %s() created inside a loop.", st),
						"Use a shared immutable DateTimeFormatter or create the formatter before the loop."))
				}
			}

			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if !ok {
					continue
				}
				inLoop := jf.isInsideLoop(call)
				rec := simpleType(ci.receiver)
				switch {
				case (rec == "JAXBContext" && ci.name == "newInstance") && (inLoop || inBeanMethod),
					(rec == "HttpClient" && (ci.name == "newHttpClient" || ci.name == "newBuilder")) && (inLoop || inBeanMethod),
					(rec == "WebClient" && (ci.name == "create" || ci.name == "builder")) && (inLoop || inBeanMethod):
					out = append(out, jf.makeFinding("AOG-PERF-003", "Expensive object created repeatedly",
						model.CategoryPerformance, model.SeverityMajor, call,
						fmt.Sprintf("%s.%s() invoked repeatedly (%s).", rec, ci.name, loopOrBean(inLoop)),
						fmt.Sprintf("Create %s once as a shared field/bean and reuse it.", rec)))
				case inLoop && ((rec == "DateTimeFormatter" && ci.name == "ofPattern") || (rec == "DocumentBuilderFactory" && ci.name == "newInstance")):
					out = append(out, jf.makeFinding("AOG-PERF-003", "Expensive object created repeatedly",
						model.CategoryPerformance, model.SeverityMajor, call,
						fmt.Sprintf("%s.%s() invoked inside a loop.", rec, ci.name),
						"Build it once before the loop (or as a static final field) and reuse it."))
				}
			}
		}
	}
	return out
}

func loopOrBean(inLoop bool) string {
	if inLoop {
		return "inside a loop"
	}
	return "per request in a singleton bean method"
}

// AOG-PERF-004: Unbuffered stream I/O (FileInputStream/FileReader/FileOutputStream/FileWriter read()/write(int) in loop).
func (jf *javaFile) perf004UnbufferedStreamIO() []model.Finding {
	unbufferedTypes := map[string]bool{
		"FileInputStream": true, "FileReader": true, "FileOutputStream": true, "FileWriter": true,
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		// Also include try-with-resources resource declarations.
		for _, res := range jf.descendantsOfType(m, "resource") {
			tn := jf.childByField(res, "type")
			nn := jf.childByField(res, "name")
			if tn != nil && nn != nil {
				vars[jf.text(nn)] = varBinding{
					name:     jf.text(nn),
					typeName: simpleType(jf.text(tn)),
					initNode: jf.childByField(res, "value"),
					declNode: res,
				}
			}
		}
		reported := make(map[string]bool)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			if !jf.isInsideLoop(call) {
				continue
			}
			ci, ok := jf.parseCall(call)
			if !ok || ci.recNode == nil || jf.nodeType(ci.recNode) != "identifier" {
				continue
			}
			recName := jf.text(ci.recNode)
			vb, ok := vars[recName]
			if !ok {
				continue
			}
			isUnbuf := unbufferedTypes[vb.typeName]
			if !isUnbuf && vb.initNode != nil {
				initTxt := jf.text(vb.initNode)
				if !strings.Contains(initTxt, "Buffered") {
					for ut := range unbufferedTypes {
						if strings.Contains(initTxt, "new "+ut) {
							isUnbuf = true
							break
						}
					}
				}
			}
			if !isUnbuf {
				continue
			}
			// Single-byte/char read() (0 args) or write(int) (1 arg, not byte[]/char[]/String)
			isByteByByte := (ci.name == "read" && len(ci.args) == 0) ||
				(ci.name == "write" && len(ci.args) == 1 && !jf.isArrayOrStringExpr(ci.args[0], vars))
			if isByteByByte && !reported[recName] {
				reported[recName] = true
				out = append(out, jf.makeFinding("AOG-PERF-004", "Unbuffered stream I/O",
					model.CategoryPerformance, model.SeverityMajor, call,
					fmt.Sprintf("Unbuffered %s '%s' calls %s() inside a loop (one syscall per byte/char).", vb.typeName, recName, ci.name),
					"Wrap the stream in BufferedInputStream/BufferedReader/BufferedOutputStream/BufferedWriter or use a byte[] buffer."))
			}
		}
	}
	return out
}

func (jf *javaFile) isArrayOrStringExpr(expr *gotreesitter.Node, vars map[string]varBinding) bool {
	if expr == nil {
		return false
	}
	if jf.nodeType(expr) == "string_literal" {
		return true
	}
	if jf.nodeType(expr) == "identifier" {
		if vb, ok := vars[jf.text(expr)]; ok {
			return vb.typeName == "String" || strings.Contains(vb.rawType, "[]")
		}
	}
	return false
}

// AOG-PERF-005: Linear lookup (contains/indexOf/remove(Object)) on a List inside a loop.
func (jf *javaFile) perf005LinearLookupInLoop() []model.Finding {
	listTypes := map[string]bool{"List": true, "ArrayList": true, "LinkedList": true, "CopyOnWriteArrayList": true}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			if !jf.isInsideLoop(call) {
				continue
			}
			ci, ok := jf.parseCall(call)
			if !ok || (ci.name != "contains" && ci.name != "indexOf" && ci.name != "remove") {
				continue
			}
			if ci.name == "remove" && len(ci.args) == 1 && jf.text(ci.args[0]) == "0" {
				continue // handled by AOG-PERF-006
			}
			if ci.recNode == nil || jf.nodeType(ci.recNode) != "identifier" {
				continue
			}
			vb, ok := vars[jf.text(ci.recNode)]
			if !ok || !listTypes[vb.typeName] {
				continue
			}
			out = append(out, jf.makeFinding("AOG-PERF-005", "Linear lookup in loop",
				model.CategoryPerformance, model.SeverityInfo, call,
				fmt.Sprintf("%s.%s() performs an O(n) lookup on %s inside a loop.", vb.name, ci.name, vb.typeName),
				"Convert the list to a HashSet/HashMap before the loop for O(1) lookups."))
		}
	}
	return out
}

// AOG-PERF-006: Head removal on ArrayList in loop (list.remove(0)).
func (jf *javaFile) perf006ArrayListRemoveZeroInLoop() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			if !jf.isInsideLoop(call) {
				continue
			}
			ci, ok := jf.parseCall(call)
			if !ok || ci.name != "remove" || len(ci.args) != 1 || strings.TrimSpace(jf.text(ci.args[0])) != "0" {
				continue
			}
			if ci.recNode == nil || jf.nodeType(ci.recNode) != "identifier" {
				continue
			}
			vb, ok := vars[jf.text(ci.recNode)]
			if !ok {
				continue
			}
			isArrayList := vb.typeName == "ArrayList" || (vb.typeName == "List" && (vb.initNode == nil || strings.Contains(jf.text(vb.initNode), "ArrayList")))
			if isArrayList {
				out = append(out, jf.makeFinding("AOG-PERF-006", "Head removal on ArrayList in loop",
					model.CategoryPerformance, model.SeverityInfo, call,
					fmt.Sprintf("%s.remove(0) shifts all remaining elements on every iteration.", vb.name),
					"Use an ArrayDeque and removeFirst() instead of ArrayList.remove(0)."))
			}
		}
	}
	return out
}

// AOG-PERF-007: Boxed accumulator (Long/Integer/Double) updated with += or ++ in a loop.
func (jf *javaFile) perf007BoxedAccumulatorInLoop() []model.Finding {
	boxed := map[string]bool{"Long": true, "Integer": true, "Double": true, "Float": true}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		reported := make(map[string]bool)
		checkTarget := func(target *gotreesitter.Node, node *gotreesitter.Node) {
			if target == nil || jf.nodeType(target) != "identifier" {
				return
			}
			loop := jf.enclosingLoop(node)
			if loop == nil {
				return
			}
			name := jf.text(target)
			vb, ok := vars[name]
			if !ok || !boxed[vb.typeName] || vb.isField || vb.isParam {
				return
			}
			if vb.declNode != nil && vb.declNode.StartByte() >= loop.StartByte() {
				return
			}
			if !reported[name] {
				reported[name] = true
				out = append(out, jf.makeFinding("AOG-PERF-007", "Boxed accumulator in loop",
					model.CategoryPerformance, model.SeverityInfo, node,
					fmt.Sprintf("Boxed %s variable '%s' is re-boxed on every loop iteration.", vb.typeName, name),
					fmt.Sprintf("Declare '%s' with the primitive type instead of %s.", name, vb.typeName)))
			}
		}
		for _, assign := range jf.descendantsOfType(m, "assignment_expression") {
			op := jf.childByField(assign, "operator")
			if op != nil && (jf.text(op) == "+=" || jf.text(op) == "-=" || jf.text(op) == "*=") {
				checkTarget(jf.childByField(assign, "left"), assign)
			}
		}
		for _, upd := range jf.descendantsOfType(m, "update_expression") {
			if upd.NamedChildCount() >= 1 {
				checkTarget(upd.NamedChild(0), upd)
			}
		}
	}
	return out
}

// AOG-PERF-008: Busy wait (while loop polling with Thread.sleep or empty spinning).
func (jf *javaFile) perf008BusyWait() []model.Finding {
	var out []model.Finding
	for _, wh := range jf.descendantsOfType(jf.tree.Root(), "while_statement") {
		body := jf.childByField(wh, "body")
		if body == nil {
			continue
		}
		stmts := bodyStatements(jf, body)
		bodyTxt := jf.text(body)
		if len(stmts) == 0 {
			out = append(out, jf.makeFinding("AOG-PERF-008", "Busy wait",
				model.CategoryPerformance, model.SeverityMajor, wh,
				"Empty while loop spins CPU continuously.",
				"Use wait()/notifyAll(), CountDownLatch, Condition, or a blocking call instead of busy waiting."))
			continue
		}
		if strings.Contains(bodyTxt, "Thread.sleep(") || strings.Contains(bodyTxt, ".sleep(") {
			// Skip if the body does meaningful work beyond sleeping/catching InterruptedException/checking a flag.
			calls := jf.descendantsOfType(body, "method_invocation")
			onlySleepAndCheck := true
			for _, c := range calls {
				if ci, ok := jf.parseCall(c); ok {
					switch ci.name {
					case "sleep", "interrupt", "currentThread", "isEmpty", "get", "size", "isDone", "isReady", "nanoTime", "currentTimeMillis":
						continue
					default:
						onlySleepAndCheck = false
					}
				}
			}
			if onlySleepAndCheck {
				out = append(out, jf.makeFinding("AOG-PERF-008", "Busy wait",
					model.CategoryPerformance, model.SeverityMajor, wh,
					"while loop polls with Thread.sleep() instead of waiting on a concurrency primitive.",
					"Use CountDownLatch, CompletableFuture, Condition, or a blocking queue instead of polling with sleep()."))
			}
		}
	}
	return out
}

// AOG-PERF-009: Whole file or stream materialized in a loop.
func (jf *javaFile) perf009WholeFileInLoop() []model.Finding {
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		if !jf.isInsideLoop(call) {
			continue
		}
		ci, ok := jf.parseCall(call)
		if !ok {
			continue
		}
		if simpleType(ci.receiver) == "Files" && (ci.name == "readAllBytes" || ci.name == "readAllLines" || ci.name == "readString") {
			out = append(out, jf.makeFinding("AOG-PERF-009", "Whole file or stream materialized in loop",
				model.CategoryPerformance, model.SeverityInfo, call,
				fmt.Sprintf("Files.%s() loads an entire file into memory inside a loop.", ci.name),
				"Read once outside the loop or stream line-by-line with Files.lines() / BufferedReader."))
		} else if ci.name == "readAllBytes" && len(ci.args) == 0 && ci.receiver != "" {
			out = append(out, jf.makeFinding("AOG-PERF-009", "Whole file or stream materialized in loop",
				model.CategoryPerformance, model.SeverityInfo, call,
				fmt.Sprintf("%s.readAllBytes() materializes an entire stream into memory inside a loop.", ci.receiver),
				"Stream in fixed-size chunks instead of buffering the entire stream per iteration."))
		}
	}
	return out
}
