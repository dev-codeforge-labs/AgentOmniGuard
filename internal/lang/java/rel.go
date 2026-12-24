package java

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/odvcencio/gotreesitter"
)

var (
	reQueryRec   = regexp.MustCompile(`(?i)(repo|repository|dao|mapper|jdbctemplate|jdbc|entitymanager|em|session|query)$`)
	reLoggerName = regexp.MustCompile(`(?i)^(log|logger|slf4j)$`)
	reDoubleLit  = regexp.MustCompile(`^[+-]?\d*\.\d+([eE][+-]?\d+)?[dDfF]?$|^[+-]?\d+[dDfF]$`)
)

var moneyWords = map[string]bool{
	"amount": true, "amt": true, "price": true, "balance": true, "cost": true,
	"total": true, "fee": true, "fees": true, "tax": true, "taxes": true,
	"salary": true, "payment": true, "money": true, "subtotal": true,
	"discount": true, "revenue": true, "profit": true, "currency": true,
}

func hasMoneyWord(ident string) bool {
	// Split camelCase / PascalCase / snake_case into lowercase words.
	var words []string
	start := 0
	for i := 0; i < len(ident); i++ {
		c := ident[i]
		if c == '_' || c == '$' {
			if i > start {
				words = append(words, strings.ToLower(ident[start:i]))
			}
			start = i + 1
		} else if i > start && c >= 'A' && c <= 'Z' && ident[i-1] >= 'a' && ident[i-1] <= 'z' {
			words = append(words, strings.ToLower(ident[start:i]))
			start = i
		}
	}
	if start < len(ident) {
		words = append(words, strings.ToLower(ident[start:]))
	}
	for _, w := range words {
		if moneyWords[w] {
			return true
		}
	}
	return false
}

func (jf *javaFile) checkReliability() []model.Finding {
	var out []model.Finding
	// Rules that apply to BOTH main and test code:
	out = append(out, jf.rel003ResourceNotClosed()...)
	out = append(out, jf.rel007StringEqualsOperator()...)
	out = append(out, jf.rel011ControlFlowInFinally()...)
	if jf.isTest {
		return out
	}
	out = append(out, jf.rel001SwallowedException()...)
	out = append(out, jf.rel002CatchThrowableOrError()...)
	out = append(out, jf.rel004CauseDropped()...)
	out = append(out, jf.rel005UncheckedOptionalGet()...)
	out = append(out, jf.rel006NullReturnedAsOptionalOrCollection()...)
	out = append(out, jf.rel008BigDecimalMisuse()...)
	out = append(out, jf.rel009FloatForMoney()...)
	out = append(out, jf.rel010InterruptStatusLost()...)
	out = append(out, jf.rel012SystemExitOutsideMain()...)
	out = append(out, jf.rel013EqualsWithoutHashCode()...)
	out = append(out, jf.rel014MutableStaticState()...)
	out = append(out, jf.rel015ToMapWithoutMerge()...)
	out = append(out, jf.rel016UnboxedMapGet()...)
	out = append(out, jf.rel017UncheckedQueryFirst()...)
	out = append(out, jf.rel018ExceptionLoggedWithoutThrowable()...)
	out = append(out, jf.rel019LogPlaceholderMismatch()...)
	return out
}

// catchTypes returns the simple exception type names caught by a catch_clause.
func (jf *javaFile) catchTypes(cc *gotreesitter.Node) ([]string, string) {
	param := jf.childrenOfType(cc, "catch_formal_parameter")
	if len(param) == 0 {
		return nil, ""
	}
	var types []string
	for _, ct := range jf.descendantsOfType(param[0], "type_identifier", "scoped_type_identifier") {
		types = append(types, simpleType(jf.text(ct)))
	}
	varName := ""
	if nn := jf.childByField(param[0], "name"); nn != nil {
		varName = jf.text(nn)
	}
	return types, varName
}

// AOG-REL-001: Exception swallowed.
func (jf *javaFile) rel001SwallowedException() []model.Finding {
	broad := map[string]bool{"Exception": true, "Throwable": true, "RuntimeException": true}
	var out []model.Finding
	for _, cc := range jf.descendantsOfType(jf.tree.Root(), "catch_clause") {
		body := jf.childByField(cc, "body")
		if body == nil {
			continue
		}
		types, excVar := jf.catchTypes(cc)
		isBroad := false
		for _, t := range types {
			if broad[t] {
				isBroad = true
				break
			}
		}
		stmts := bodyStatements(jf, body)
		sev := model.SeverityMajor
		if isBroad {
			sev = model.SeverityCritical
		}
		if len(stmts) == 0 {
			out = append(out, jf.makeFinding("AOG-REL-001", "Exception swallowed",
				model.CategoryReliability, sev, cc,
				"Empty catch block silently swallows the exception.",
				"Rethrow the exception, log it with the stack trace, or return an explicit fallback."))
			continue
		}
		// Broad catch (Exception/Throwable) that neither rethrows, logs, nor returns/assigns.
		if isBroad {
			bTxt := jf.text(body)
			hasThrow := len(jf.descendantsOfType(body, "throw_statement")) > 0
			hasReturn := len(jf.descendantsOfType(body, "return_statement")) > 0
			hasAssign := len(jf.descendantsOfType(body, "assignment_expression")) > 0
			hasLogOrUse := excVar != "" && strings.Contains(bTxt, excVar) &&
				(strings.Contains(bTxt, "log") || strings.Contains(bTxt, "Log") || strings.Contains(bTxt, "print") || strings.Contains(bTxt, "handle") || strings.Contains(bTxt, "record") || strings.Contains(bTxt, "add"))
			if !hasThrow && !hasReturn && !hasAssign && !hasLogOrUse {
				out = append(out, jf.makeFinding("AOG-REL-001", "Exception swallowed",
					model.CategoryReliability, sev, cc,
					"Broad catch block neither rethrows, logs the exception, nor returns a fallback.",
					"Rethrow, log with the exception attached, or handle the failure explicitly."))
			}
		}
	}
	return out
}

// AOG-REL-002: Catching Throwable or Error without rethrow.
func (jf *javaFile) rel002CatchThrowableOrError() []model.Finding {
	fatal := map[string]bool{"Throwable": true, "Error": true, "OutOfMemoryError": true, "StackOverflowError": true}
	var out []model.Finding
	for _, cc := range jf.descendantsOfType(jf.tree.Root(), "catch_clause") {
		body := jf.childByField(cc, "body")
		if body == nil {
			continue
		}
		types, _ := jf.catchTypes(cc)
		caughtFatal := ""
		for _, t := range types {
			if fatal[t] {
				caughtFatal = t
				break
			}
		}
		if caughtFatal == "" {
			continue
		}
		if len(jf.descendantsOfType(body, "throw_statement")) == 0 {
			out = append(out, jf.makeFinding("AOG-REL-002", "Catching Throwable or Error",
				model.CategoryReliability, model.SeverityMajor, cc,
				fmt.Sprintf("Catching %s without rethrowing masks JVM-level errors.", caughtFatal),
				"Catch a narrower Exception subtype, or rethrow after cleanup/logging."))
		}
	}
	return out
}

// AOG-REL-003: Resource not closed.
func (jf *javaFile) rel003ResourceNotClosed() []model.Finding {
	closeableTypes := map[string]bool{
		"InputStream": true, "OutputStream": true, "FileInputStream": true, "FileOutputStream": true,
		"BufferedInputStream": true, "BufferedOutputStream": true, "DataInputStream": true, "DataOutputStream": true,
		"ObjectInputStream": true, "ObjectOutputStream": true, "ZipInputStream": true, "ZipOutputStream": true,
		"Reader": true, "Writer": true, "FileReader": true, "FileWriter": true,
		"BufferedReader": true, "BufferedWriter": true, "InputStreamReader": true, "OutputStreamWriter": true,
		"PrintWriter": true, "Scanner": true, "RandomAccessFile": true, "ZipFile": true, "JarFile": true,
		"Socket": true, "ServerSocket": true, "Connection": true, "Statement": true,
		"PreparedStatement": true, "CallableStatement": true, "ResultSet": true,
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		mTxt := jf.text(m)
		for _, lv := range jf.descendantsOfType(m, "local_variable_declaration") {
			if jf.ancestorOfType(lv, "resource_specification") != nil {
				continue
			}
			tn := jf.childByField(lv, "type")
			if tn == nil {
				continue
			}
			st := simpleType(jf.text(tn))
			for _, d := range jf.childrenOfType(lv, "variable_declarator") {
				nn := jf.childByField(d, "name")
				vn := jf.childByField(d, "value")
				if nn == nil || vn == nil {
					continue
				}
				name := jf.text(nn)
				valTxt := jf.text(vn)
				isCloseable := closeableTypes[st] ||
					(st == "Stream" && (strings.Contains(valTxt, "Files.lines(") || strings.Contains(valTxt, "Files.list(") || strings.Contains(valTxt, "Files.walk(") || strings.Contains(valTxt, "Files.find(")))
				if !isCloseable {
					// Handle `var` with new FileInputStream(...) or Files.newBufferedReader(...) or conn.prepareStatement(...)
					if st == "var" {
						if jf.nodeType(vn) == "object_creation_expression" {
							if ctn := jf.childByField(vn, "type"); ctn != nil && closeableTypes[simpleType(jf.text(ctn))] {
								isCloseable = true
								st = simpleType(jf.text(ctn))
							}
						} else if strings.Contains(valTxt, "Files.new") || strings.Contains(valTxt, "Files.lines(") ||
							strings.Contains(valTxt, "prepareStatement(") || strings.Contains(valTxt, "createStatement(") ||
							strings.Contains(valTxt, "executeQuery(") || strings.Contains(valTxt, "getConnection(") {
							isCloseable = true
						}
					}
				}
				if !isCloseable {
					continue
				}
				// Must actually allocate/open a resource (not merely null or another existing param).
				if valTxt == "null" || jf.nodeType(vn) == "identifier" {
					continue
				}
				// Exempt: returned, stored in a field, handed to another try-with-resources resource, or closed in finally.
				if jf.resourceEscapesOrClosed(m, name, mTxt) {
					continue
				}
				out = append(out, jf.makeFinding("AOG-REL-003", "Resource not closed",
					model.CategoryReliability, model.SeverityCritical, lv,
					fmt.Sprintf("Closeable resource '%s' (%s) is not managed by try-with-resources or closed in finally.", name, st),
					fmt.Sprintf("Declare '%s' inside a try (...) resource header or close it in a finally block.", name)))
			}
		}
	}
	return out
}

func (jf *javaFile) resourceEscapesOrClosed(m *gotreesitter.Node, name, _ string) bool {
	// Returned?
	for _, ret := range jf.descendantsOfType(m, "return_statement") {
		for _, id := range jf.descendantsOfType(ret, "identifier") {
			if jf.text(id) == name {
				return true
			}
		}
	}
	// Stored in a field (this.x = name)?
	for _, assign := range jf.descendantsOfType(m, "assignment_expression") {
		left := jf.childByField(assign, "left")
		right := jf.childByField(assign, "right")
		if left != nil && right != nil && strings.Contains(jf.text(left), "this.") && strings.TrimSpace(jf.text(right)) == name {
			return true
		}
	}
	// Handed to a try-with-resources header (Java 9 `try (name)` or `try (var wrap = new BufferedReader(name))`)?
	for _, rspec := range jf.descendantsOfType(m, "resource_specification") {
		for _, id := range jf.descendantsOfType(rspec, "identifier") {
			if jf.text(id) == name {
				return true
			}
		}
	}
	// Closed in a finally block?
	for _, fin := range jf.descendantsOfType(m, "finally_clause") {
		ft := jf.text(fin)
		if strings.Contains(ft, name+".close(") || strings.Contains(ft, "closeQuietly("+name) || strings.Contains(ft, "close("+name) {
			return true
		}
	}
	// Wrapped into another local closeable that is itself managed in try-with-resources (checked above) — also check direct wrapper variable:
	for _, lv := range jf.descendantsOfType(m, "local_variable_declaration") {
		for _, d := range jf.childrenOfType(lv, "variable_declarator") {
			vn := jf.childByField(d, "value")
			nn := jf.childByField(d, "name")
			if vn != nil && nn != nil && jf.text(nn) != name && jf.nodeType(vn) == "object_creation_expression" {
				for _, id := range jf.descendantsOfType(vn, "identifier") {
					if jf.text(id) == name {
						return true // ownership transferred to wrapper (wrapper is checked by the outer loop)
					}
				}
			}
		}
	}
	return false
}

// AOG-REL-004: Cause dropped when rethrowing.
func (jf *javaFile) rel004CauseDropped() []model.Finding {
	var out []model.Finding
	for _, cc := range jf.descendantsOfType(jf.tree.Root(), "catch_clause") {
		body := jf.childByField(cc, "body")
		if body == nil {
			continue
		}
		_, excVar := jf.catchTypes(cc)
		if excVar == "" {
			continue
		}
		bTxt := jf.text(body)
		if strings.Contains(bTxt, "initCause("+excVar) || strings.Contains(bTxt, "addSuppressed("+excVar) {
			continue
		}
		// Collect local variables constructed with `new ...(...)` inside this catch block.
		catchLocals := make(map[string]*gotreesitter.Node)
		for _, lv := range jf.descendantsOfType(body, "local_variable_declaration") {
			if jf.ancestorOfType(lv, "catch_clause") != cc {
				continue
			}
			for _, d := range jf.childrenOfType(lv, "variable_declarator") {
				nn := jf.childByField(d, "name")
				vn := jf.childByField(d, "value")
				if nn != nil && vn != nil && jf.nodeType(vn) == "object_creation_expression" {
					catchLocals[jf.text(nn)] = vn
				}
			}
		}
		for _, thr := range jf.descendantsOfType(body, "throw_statement") {
			// Skip nested catch clauses inside this catch.
			if jf.ancestorOfType(thr, "catch_clause") != cc {
				continue
			}
			var createNode *gotreesitter.Node
			if creates := jf.descendantsOfType(thr, "object_creation_expression"); len(creates) > 0 {
				createNode = creates[0]
			} else if thr.NamedChildCount() == 1 && jf.nodeType(thr.NamedChild(0)) == "identifier" {
				if c, ok := catchLocals[jf.text(thr.NamedChild(0))]; ok {
					createNode = c
				}
			}
			if createNode == nil {
				continue // rethrowing existing exception (`throw e;`)
			}
			args := jf.argNodes(jf.childByField(createNode, "arguments"))
			passedExc := false
			for _, a := range args {
				if strings.TrimSpace(jf.text(a)) == excVar {
					passedExc = true
					break
				}
			}
			if !passedExc {
				out = append(out, jf.makeFinding("AOG-REL-004", "Cause dropped when rethrowing",
					model.CategoryReliability, model.SeverityMajor, thr,
					fmt.Sprintf("New exception thrown in catch(%s) does not pass '%s' as its cause.", excVar, excVar),
					fmt.Sprintf("Pass '%s' to the exception constructor (or call initCause(%s)) to preserve the stack trace.", excVar, excVar)))
			}
		}
	}
	return out
}

// AOG-REL-005: Unchecked Optional.get().
func (jf *javaFile) rel005UncheckedOptionalGet() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		mTxt := jf.text(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || ci.name != "get" || len(ci.args) != 0 || ci.recNode == nil {
				continue
			}
			isOpt := false
			recName := ""
			if jf.nodeType(ci.recNode) == "identifier" {
				recName = jf.text(ci.recNode)
				if vb, ok := vars[recName]; ok && vb.typeName == "Optional" {
					isOpt = true
				}
			} else {
				// Chained call like repo.findById(id).get() or stream.findFirst().get()
				if rci, ok := jf.parseCall(ci.recNode); ok {
					switch rci.name {
					case "findById", "findFirst", "findAny", "reduce", "min", "max", "ofNullable", "of":
						isOpt = true
					}
				}
			}
			if !isOpt {
				continue
			}
			if recName != "" && (strings.Contains(mTxt, recName+".isPresent()") || strings.Contains(mTxt, recName+".isEmpty()")) {
				continue
			}
			out = append(out, jf.makeFinding("AOG-REL-005", "Unchecked Optional.get",
				model.CategoryReliability, model.SeverityMajor, call,
				"Optional.get() called without checking isPresent()/isEmpty() first.",
				"Use orElse(...), orElseGet(...), orElseThrow(...), or guard with isPresent()."))
		}
	}
	return out
}

// AOG-REL-006: Null returned as Optional, List, Set, Map, Collection, or Stream.
func (jf *javaFile) rel006NullReturnedAsOptionalOrCollection() []model.Finding {
	nonNullReturns := map[string]bool{
		"Optional": true, "List": true, "Set": true, "Map": true, "Collection": true, "Stream": true,
		"ArrayList": true, "HashSet": true, "HashMap": true, "SortedSet": true, "NavigableMap": true,
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		retTypeNode := jf.childByField(m, "type")
		if retTypeNode == nil {
			continue
		}
		rt := simpleType(jf.text(retTypeNode))
		if !nonNullReturns[rt] {
			continue
		}
		for _, ret := range jf.descendantsOfType(m, "return_statement") {
			if jf.ancestorOfType(ret, "method_declaration", "lambda_expression") != m {
				continue
			}
			if strings.TrimSpace(jf.text(ret)) == "return null;" {
				out = append(out, jf.makeFinding("AOG-REL-006", "Null returned as Optional or collection",
					model.CategoryReliability, model.SeverityCritical, ret,
					fmt.Sprintf("Method returning %s returns null instead of an empty value.", rt),
					"Return Optional.empty(), List.of()/Set.of()/Map.of(), or Stream.empty() instead of null."))
			}
		}
	}
	return out
}

// AOG-REL-007: String compared with == or != (neither side null).
func (jf *javaFile) rel007StringEqualsOperator() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, bin := range jf.descendantsOfType(m, "binary_expression") {
			op := jf.childByField(bin, "operator")
			if op == nil {
				continue
			}
			opTxt := jf.text(op)
			if opTxt != "==" && opTxt != "!=" {
				continue
			}
			left := jf.childByField(bin, "left")
			right := jf.childByField(bin, "right")
			if left == nil || right == nil {
				continue
			}
			if jf.nodeType(left) == "null_literal" || jf.nodeType(right) == "null_literal" {
				continue
			}
			if jf.isStringExpr(left, vars) && jf.isStringExpr(right, vars) {
				out = append(out, jf.makeFinding("AOG-REL-007", "String compared with ==",
					model.CategoryReliability, model.SeverityCritical, bin,
					fmt.Sprintf("Strings compared by reference with '%s'.", opTxt),
					"Use Objects.equals(a, b) or a.equals(b) to compare String contents."))
			}
		}
	}
	return out
}

func (jf *javaFile) isStringExpr(n *gotreesitter.Node, vars map[string]varBinding) bool {
	if n == nil {
		return false
	}
	switch jf.nodeType(n) {
	case "string_literal", "text_block":
		return true
	case "identifier":
		if vb, ok := vars[jf.text(n)]; ok {
			return vb.typeName == "String"
		}
	case "method_invocation":
		if ci, ok := jf.parseCall(n); ok {
			switch ci.name {
			case "toString", "trim", "strip", "toLowerCase", "toUpperCase", "substring", "valueOf":
				return ci.name != "valueOf" || ci.receiver == "String"
			}
		}
	}
	return false
}

// AOG-REL-008: BigDecimal misuse (new BigDecimal(double), BigDecimal.equals, divide(x) without RoundingMode/MathContext).
func (jf *javaFile) rel008BigDecimalMisuse() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, create := range jf.descendantsOfType(m, "object_creation_expression") {
			tn := jf.childByField(create, "type")
			if tn == nil || simpleType(jf.text(tn)) != "BigDecimal" {
				continue
			}
			args := jf.argNodes(jf.childByField(create, "arguments"))
			if len(args) == 1 && jf.isDoubleOrFloatExpr(args[0], vars) {
				out = append(out, jf.makeFinding("AOG-REL-008", "BigDecimal misuse",
					model.CategoryReliability, model.SeverityMajor, create,
					"new BigDecimal(double) captures binary floating-point rounding error.",
					`Use BigDecimal.valueOf(double) or new BigDecimal("...") with a String literal.`))
			}
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || ci.recNode == nil {
				continue
			}
			if !jf.isBigDecimalExpr(ci.recNode, vars) {
				continue
			}
			if ci.name == "equals" && len(ci.args) == 1 {
				out = append(out, jf.makeFinding("AOG-REL-008", "BigDecimal misuse",
					model.CategoryReliability, model.SeverityMajor, call,
					"BigDecimal.equals() considers scale (1.0 != 1.00).",
					"Use a.compareTo(b) == 0 for numerical equality."))
			}
			if ci.name == "divide" && len(ci.args) == 1 {
				out = append(out, jf.makeFinding("AOG-REL-008", "BigDecimal misuse",
					model.CategoryReliability, model.SeverityMajor, call,
					"BigDecimal.divide() without RoundingMode or MathContext throws ArithmeticException on non-terminating decimals.",
					"Pass a scale and RoundingMode, e.g. a.divide(b, 2, RoundingMode.HALF_UP)."))
			}
		}
	}
	return out
}

func (jf *javaFile) isDoubleOrFloatExpr(n *gotreesitter.Node, vars map[string]varBinding) bool {
	if n == nil {
		return false
	}
	t := jf.nodeType(n)
	if t == "decimal_floating_point_literal" {
		return true
	}
	if reDoubleLit.MatchString(strings.TrimSpace(jf.text(n))) {
		return true
	}
	if t == "identifier" {
		if vb, ok := vars[jf.text(n)]; ok {
			return vb.typeName == "double" || vb.typeName == "float" || vb.typeName == "Double" || vb.typeName == "Float"
		}
	}
	return false
}

func (jf *javaFile) isBigDecimalExpr(n *gotreesitter.Node, vars map[string]varBinding) bool {
	if n == nil {
		return false
	}
	if jf.nodeType(n) == "identifier" {
		if vb, ok := vars[jf.text(n)]; ok {
			return vb.typeName == "BigDecimal"
		}
	}
	if jf.nodeType(n) == "object_creation_expression" {
		if tn := jf.childByField(n, "type"); tn != nil && simpleType(jf.text(tn)) == "BigDecimal" {
			return true
		}
	}
	if ci, ok := jf.parseCall(n); ok && simpleType(ci.receiver) == "BigDecimal" {
		return true
	}
	return false
}

// AOG-REL-009: Floating point for money.
func (jf *javaFile) rel009FloatForMoney() []model.Finding {
	floats := map[string]bool{"double": true, "float": true, "Double": true, "Float": true}
	var out []model.Finding
	checkDecl := func(typeNode, nameNode, reportNode *gotreesitter.Node) {
		if typeNode == nil || nameNode == nil {
			return
		}
		st := simpleType(jf.text(typeNode))
		if !floats[st] {
			return
		}
		name := jf.text(nameNode)
		if hasMoneyWord(name) {
			out = append(out, jf.makeFinding("AOG-REL-009", "Floating point for money",
				model.CategoryReliability, model.SeverityMajor, reportNode,
				fmt.Sprintf("Monetary variable '%s' uses binary floating-point type %s.", name, st),
				"Use BigDecimal or an integer minor-unit representation (e.g. long cents)."))
		}
	}
	for _, f := range jf.descendantsOfType(jf.tree.Root(), "field_declaration", "local_variable_declaration") {
		tn := jf.childByField(f, "type")
		for _, d := range jf.childrenOfType(f, "variable_declarator") {
			checkDecl(tn, jf.childByField(d, "name"), f)
		}
	}
	for _, fp := range jf.descendantsOfType(jf.tree.Root(), "formal_parameter") {
		checkDecl(jf.childByField(fp, "type"), jf.childByField(fp, "name"), fp)
	}
	return out
}

// AOG-REL-010: Interrupt status lost.
func (jf *javaFile) rel010InterruptStatusLost() []model.Finding {
	var out []model.Finding
	for _, cc := range jf.descendantsOfType(jf.tree.Root(), "catch_clause") {
		types, _ := jf.catchTypes(cc)
		isInterrupted := false
		for _, t := range types {
			if t == "InterruptedException" {
				isInterrupted = true
				break
			}
		}
		if !isInterrupted {
			continue
		}
		body := jf.childByField(cc, "body")
		if body == nil {
			continue
		}
		bTxt := jf.text(body)
		if strings.Contains(bTxt, ".interrupt()") || len(jf.descendantsOfType(body, "throw_statement")) > 0 {
			continue
		}
		out = append(out, jf.makeFinding("AOG-REL-010", "Interrupt status lost",
			model.CategoryReliability, model.SeverityMajor, cc,
			"InterruptedException caught without restoring the interrupt flag or rethrowing.",
			"Call Thread.currentThread().interrupt() before returning or rethrow the exception."))
	}
	return out
}

// AOG-REL-011: Control flow in finally (return/throw/break/continue inside finally).
func (jf *javaFile) rel011ControlFlowInFinally() []model.Finding {
	var out []model.Finding
	for _, fin := range jf.descendantsOfType(jf.tree.Root(), "finally_clause") {
		for _, stmt := range jf.descendantsOfType(fin, "return_statement", "throw_statement", "break_statement", "continue_statement") {
			// Ignore break/continue inside a loop nested inside finally, or return inside a lambda inside finally.
			if jf.ancestorOfType(stmt, "lambda_expression", "method_declaration") != jf.ancestorOfType(fin, "lambda_expression", "method_declaration") {
				continue
			}
			nt := jf.nodeType(stmt)
			if (nt == "break_statement" || nt == "continue_statement") {
				if lp := jf.enclosingLoop(stmt); lp != nil && lp.StartByte() > fin.StartByte() {
					continue
				}
			}
			out = append(out, jf.makeFinding("AOG-REL-011", "Control flow in finally",
				model.CategoryReliability, model.SeverityCritical, stmt,
				fmt.Sprintf("%s inside a finally block silently discards exceptions from try/catch.", strings.TrimSuffix(nt, "_statement")),
				"Move control flow after the try/finally statement and keep finally for resource cleanup only."))
		}
	}
	return out
}

// AOG-REL-012: System.exit or Runtime.halt outside main().
func (jf *javaFile) rel012SystemExitOutsideMain() []model.Finding {
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok {
			continue
		}
		isExit := (ci.receiver == "System" && ci.name == "exit") || (strings.Contains(ci.receiver, "Runtime") && ci.name == "halt")
		if !isExit {
			continue
		}
		if m := jf.ancestorOfType(call, "method_declaration"); jf.isMainMethod(m) {
			continue
		}
		out = append(out, jf.makeFinding("AOG-REL-012", "System.exit outside main",
			model.CategoryReliability, model.SeverityMajor, call,
			fmt.Sprintf("%s.%s() terminates the entire JVM from outside main().", ci.receiver, ci.name),
			"Throw an exception or return an error code and let main() decide the exit status."))
	}
	return out
}

// AOG-REL-013: Class overrides equals() without hashCode() or vice versa.
func (jf *javaFile) rel013EqualsWithoutHashCode() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		var eqNode, hcNode *gotreesitter.Node
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			mn := jf.childByField(m, "name")
			if mn == nil {
				continue
			}
			params := jf.childrenOfType(jf.childByField(m, "parameters"), "formal_parameter")
			switch jf.text(mn) {
			case "equals":
				if len(params) == 1 && simpleType(jf.text(jf.childByField(params[0], "type"))) == "Object" {
					eqNode = m
				}
			case "hashCode":
				if len(params) == 0 {
					hcNode = m
				}
			}
		}
		if eqNode != nil && hcNode == nil {
			out = append(out, jf.makeFinding("AOG-REL-013", "equals without hashCode",
				model.CategoryReliability, model.SeverityMajor, eqNode,
				"Class overrides equals(Object) without overriding hashCode().",
				"Implement hashCode() consistently with equals() (or use a Java record)."))
		} else if hcNode != nil && eqNode == nil {
			out = append(out, jf.makeFinding("AOG-REL-013", "equals without hashCode",
				model.CategoryReliability, model.SeverityMajor, hcNode,
				"Class overrides hashCode() without overriding equals(Object).",
				"Implement equals(Object) consistently with hashCode()."))
		}
	}
	return out
}

// AOG-REL-014: Mutable static state exposed (public static non-final, or public static final array/mutable collection).
func (jf *javaFile) rel014MutableStaticState() []model.Finding {
	mutableColls := map[string]bool{
		"ArrayList": true, "HashMap": true, "HashSet": true, "LinkedList": true,
		"LinkedHashMap": true, "LinkedHashSet": true, "TreeMap": true, "TreeSet": true,
		"Date": true,
	}
	var out []model.Finding
	for _, f := range jf.descendantsOfType(jf.tree.Root(), "field_declaration") {
		if !jf.hasModifier(f, "public") || !jf.hasModifier(f, "static") {
			continue
		}
		tn := jf.childByField(f, "type")
		if tn == nil {
			continue
		}
		rawT := jf.text(tn)
		st := simpleType(rawT)
		isFinal := jf.hasModifier(f, "final")
		if !isFinal {
			out = append(out, jf.makeFinding("AOG-REL-014", "Mutable static state exposed",
				model.CategoryReliability, model.SeverityMajor, f,
				"public static field is not final and can be mutated by any caller without synchronization.",
				"Make the field private or final (immutable)."))
			continue
		}
		// public static final array or mutable collection initialized with `new ArrayList/HashMap/...`
		if strings.Contains(rawT, "[]") || mutableColls[st] {
			out = append(out, jf.makeFinding("AOG-REL-014", "Mutable static state exposed",
				model.CategoryReliability, model.SeverityMajor, f,
				fmt.Sprintf("public static final %s exposes mutable internal state.", rawT),
				"Use List.of()/Set.of()/Map.of(), Collections.unmodifiable*, or make the field private."))
			continue
		}
		if st == "List" || st == "Set" || st == "Map" {
			ft := jf.text(f)
			if strings.Contains(ft, "new ArrayList") || strings.Contains(ft, "new HashMap") || strings.Contains(ft, "new HashSet") || strings.Contains(ft, "new LinkedHashMap") {
				out = append(out, jf.makeFinding("AOG-REL-014", "Mutable static state exposed",
					model.CategoryReliability, model.SeverityMajor, f,
					"public static final collection is backed by a mutable instance.",
					"Replace with List.of()/Set.of()/Map.of() or wrap in Collections.unmodifiable*."))
			}
		}
	}
	return out
}

// AOG-REL-015: Collectors.toMap(k, v) without a merge function.
func (jf *javaFile) rel015ToMapWithoutMerge() []model.Finding {
	reEnumValuesCall := regexp.MustCompile(`\b[A-Z][A-Za-z0-9_]*\.values\(\)`)
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok || ci.name != "toMap" || len(ci.args) != 2 {
			continue
		}
		if ci.receiver != "" && simpleType(ci.receiver) != "Collectors" {
			continue
		}
		if jf.ancestorOfType(call, "static_initializer") != nil {
			continue
		}
		// Exempt static final enum lookup maps and EnumType.values() / unqualified values() inside enum_declaration.
		stmt := jf.ancestorOfType(call, "local_variable_declaration", "return_statement", "expression_statement", "field_declaration")
		stmtTxt := ""
		if stmt != nil {
			stmtTxt = jf.text(stmt)
		}
		if reEnumValuesCall.MatchString(stmtTxt) {
			continue
		}
		if jf.ancestorOfType(call, "enum_declaration") != nil && strings.Contains(stmtTxt, "values()") {
			continue
		}
		// Exempt map.entrySet().stream().collect(toMap(Map.Entry::getKey, ...))
		keyArg := strings.ToLower(jf.text(ci.args[0]))
		if strings.Contains(stmtTxt, ".entrySet()") && (strings.Contains(keyArg, "getkey") || strings.Contains(keyArg, "entry::getkey")) {
			continue
		}
		if strings.Contains(keyArg, "::getid") || strings.HasSuffix(keyArg, "::id") || strings.Contains(keyArg, ".getid()") || strings.HasSuffix(keyArg, ".id()") {
			continue
		}
		out = append(out, jf.makeFinding("AOG-REL-015", "toMap without a merge function",
			model.CategoryReliability, model.SeverityInfo, call,
			"Collectors.toMap(key, value) throws IllegalStateException on duplicate keys.",
			"Add a merge function, e.g. Collectors.toMap(k, v, (first, second) -> first)."))
	}
	return out
}

// AOG-REL-016: Unboxing a possibly absent map.get(key) value.
func (jf *javaFile) rel016UnboxedMapGet() []model.Finding {
	prims := map[string]bool{"int": true, "long": true, "double": true, "float": true, "boolean": true, "short": true, "byte": true, "char": true}
	mapTypes := map[string]bool{"Map": true, "HashMap": true, "ConcurrentHashMap": true, "LinkedHashMap": true, "TreeMap": true, "ConcurrentMap": true}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		mTxt := jf.text(m)
		retPrim := false
		if rt := jf.childByField(m, "type"); rt != nil && prims[simpleType(jf.text(rt))] {
			retPrim = true
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || ci.name != "get" || len(ci.args) != 1 || ci.recNode == nil || jf.nodeType(ci.recNode) != "identifier" {
				continue
			}
			mapName := jf.text(ci.recNode)
			vb, ok := vars[mapName]
			if !ok || !mapTypes[vb.typeName] {
				continue
			}
			if strings.Contains(mTxt, mapName+".containsKey(") {
				continue
			}
			parent := call.Parent()
			if parent == nil {
				continue
			}
			unboxed := false
			switch jf.nodeType(parent) {
			case "variable_declarator":
				if lv := parent.Parent(); lv != nil && jf.nodeType(lv) == "local_variable_declaration" {
					if tn := jf.childByField(lv, "type"); tn != nil && prims[simpleType(jf.text(tn))] {
						unboxed = true
					}
				}
			case "return_statement":
				if retPrim && jf.ancestorOfType(parent, "method_declaration", "lambda_expression") == m {
					unboxed = true
				}
			case "binary_expression":
				if op := jf.childByField(parent, "operator"); op != nil {
					switch jf.text(op) {
					case "+", "-", "*", "/", "%", "<", "<=", ">", ">=":
						unboxed = true
					}
				}
			}
			if unboxed {
				out = append(out, jf.makeFinding("AOG-REL-016", "Unboxing a possibly absent map value",
					model.CategoryReliability, model.SeverityInfo, call,
					fmt.Sprintf("%s.get(...) is unboxed to a primitive without checking containsKey() or null.", mapName),
					fmt.Sprintf("Use %s.getOrDefault(key, defaultValue) or check for null first.", mapName)))
			}
		}
	}
	return out
}

// AOG-REL-017: Unchecked first element of a query result.
func (jf *javaFile) rel017UncheckedQueryFirst() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		mTxt := jf.text(m)
		// Identify locals initialized from a query receiver call.
		queryVars := make(map[string]bool)
		for name, vb := range vars {
			if vb.initNode != nil && jf.isQueryCall(vb.initNode) {
				queryVars[name] = true
			}
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || ci.recNode == nil {
				continue
			}
			isFirstAccess := (ci.name == "get" && len(ci.args) == 1 && strings.TrimSpace(jf.text(ci.args[0])) == "0") ||
				(ci.name == "getFirst" && len(ci.args) == 0) ||
				(ci.name == "next" && len(ci.args) == 0 && strings.HasSuffix(ci.receiver, ".iterator()"))
			if !isFirstAccess {
				continue
			}
			targetVar := ""
			directQuery := false
			if jf.nodeType(ci.recNode) == "identifier" {
				n := jf.text(ci.recNode)
				if queryVars[n] {
					targetVar = n
				}
			} else if strings.HasSuffix(ci.receiver, ".iterator()") {
				if iterCall, ok := jf.parseCall(ci.recNode); ok && iterCall.recNode != nil {
					if jf.nodeType(iterCall.recNode) == "identifier" && queryVars[jf.text(iterCall.recNode)] {
						targetVar = jf.text(iterCall.recNode)
					} else if jf.isQueryCall(iterCall.recNode) {
						directQuery = true
					}
				}
			} else if jf.isQueryCall(ci.recNode) {
				directQuery = true
			}
			if !directQuery && targetVar == "" {
				continue
			}
			// Exempt when inside a try block catching IndexOutOfBoundsException / NoSuchElementException.
			if ts := jf.ancestorOfType(call, "try_statement"); ts != nil {
				tsTxt := jf.text(ts)
				if strings.Contains(tsTxt, "IndexOutOfBoundsException") || strings.Contains(tsTxt, "NoSuchElementException") {
					continue
				}
			}
			if targetVar != "" {
				if strings.Contains(mTxt, targetVar+".isEmpty()") || strings.Contains(mTxt, targetVar+".size()") ||
					strings.Contains(mTxt, "isEmpty("+targetVar+")") || strings.Contains(mTxt, "isNotEmpty("+targetVar+")") {
					continue
				}
			}
			out = append(out, jf.makeFinding("AOG-REL-017", "Unchecked first element of a query result",
				model.CategoryReliability, model.SeverityMajor, call,
				"First element of a query result accessed without checking that the result is non-empty.",
				"Check isEmpty() first, or use stream().findFirst().orElseThrow(...) / a findFirstBy... query."))
		}
	}
	return out
}

func (jf *javaFile) isQueryCall(n *gotreesitter.Node) bool {
	ci, ok := jf.parseCall(n)
	if !ok {
		return false
	}
	if reQueryRec.MatchString(simpleType(ci.receiver)) {
		return true
	}
	if ci.name == "getResultList" || ci.name == "queryForList" {
		return true
	}
	return false
}

// AOG-REL-018: Exception logged without passing the exception itself.
func (jf *javaFile) rel018ExceptionLoggedWithoutThrowable() []model.Finding {
	errLogMethods := map[string]bool{"error": true, "severe": true}
	var out []model.Finding
	for _, cc := range jf.descendantsOfType(jf.tree.Root(), "catch_clause") {
		body := jf.childByField(cc, "body")
		if body == nil {
			continue
		}
		_, excVar := jf.catchTypes(cc)
		if excVar == "" {
			continue
		}
		// Skip if the catch block rethrows or preserves the cause elsewhere (e.g. errors.add(e.getCause())).
		if len(jf.descendantsOfType(body, "throw_statement")) > 0 {
			continue
		}
		bTxt := jf.text(body)
		if strings.Contains(bTxt, excVar+".getCause()") || strings.Contains(bTxt, excVar+".getStackTrace()") {
			continue
		}
		for _, call := range jf.descendantsOfType(body, "method_invocation") {
			if jf.ancestorOfType(call, "catch_clause") != cc {
				continue
			}
			ci, ok := jf.parseCall(call)
			if !ok || !errLogMethods[ci.name] || !reLoggerName.MatchString(simpleType(ci.receiver)) {
				continue
			}
			usesMsg := false
			passesExc := false
			for _, a := range ci.args {
				t := strings.TrimSpace(jf.text(a))
				if t == excVar {
					passesExc = true
				}
				if strings.Contains(t, excVar+".getMessage()") || strings.Contains(t, excVar+".toString()") {
					usesMsg = true
				}
			}
			if usesMsg && !passesExc {
				out = append(out, jf.makeFinding("AOG-REL-018", "Exception logged without the exception",
					model.CategoryReliability, model.SeverityMajor, call,
					fmt.Sprintf("Logger logs %s.getMessage()/toString() without passing '%s' (stack trace lost).", excVar, excVar),
					fmt.Sprintf("Pass '%s' as the final logger argument, e.g. %s.%s(\"message\", %s).", excVar, ci.receiver, ci.name, excVar)))
			}
		}
	}
	return out
}

// AOG-REL-019: SLF4J log placeholders '{}' do not match argument count.
func (jf *javaFile) rel019LogPlaceholderMismatch() []model.Finding {
	slfMethods := map[string]bool{"trace": true, "debug": true, "info": true, "warn": true, "error": true}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		// Also include catch exception variable names in this method.
		catchVars := make(map[string]bool)
		for _, cc := range jf.descendantsOfType(m, "catch_clause") {
			if _, ev := jf.catchTypes(cc); ev != "" {
				catchVars[ev] = true
			}
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || !slfMethods[ci.name] || !reLoggerName.MatchString(simpleType(ci.receiver)) {
				continue
			}
			if len(ci.args) < 1 {
				continue
			}
			msgIdx := 0
			// Skip optional SLF4J Marker first argument if second arg is the format string.
			if jf.nodeType(ci.args[0]) != "string_literal" {
				if len(ci.args) >= 2 && jf.nodeType(ci.args[1]) == "string_literal" {
					msgIdx = 1
				} else {
					continue
				}
			}
			fmtStr := unquoteJavaString(jf.text(ci.args[msgIdx]))
			// Strip SLF4J escaped braces `\\{}` (Java literal for `\{}`) before counting placeholders.
			cleanFmt := strings.ReplaceAll(fmtStr, `\\{}`, "")
			placeholders := strings.Count(cleanFmt, "{}")
			provided := len(ci.args) - msgIdx - 1
			if provided == placeholders {
				continue
			}
			// Trailing Throwable does not need a placeholder in SLF4J.
			if provided == placeholders+1 && provided > 0 {
				lastArg := ci.args[len(ci.args)-1]
				if jf.looksLikeThrowableArg(lastArg, vars, catchVars) {
					continue
				}
			}
			// Ignore simple `log.error("failed", e)` already covered above, and ignore `log.info("msg")` (0==0).
			out = append(out, jf.makeFinding("AOG-REL-019", "Log placeholders do not match arguments",
				model.CategoryReliability, model.SeverityMajor, call,
				fmt.Sprintf("Log format string has %d '{}' placeholder(s) but %d argument(s) were passed.", placeholders, provided),
				"Match the number of '{}' placeholders to the non-Throwable arguments."))
		}
	}
	return out
}

func (jf *javaFile) looksLikeThrowableArg(arg *gotreesitter.Node, vars map[string]varBinding, catchVars map[string]bool) bool {
	if arg == nil {
		return false
	}
	t := strings.TrimSpace(jf.text(arg))
	if catchVars[t] {
		return true
	}
	if jf.nodeType(arg) == "identifier" {
		if vb, ok := vars[t]; ok {
			if strings.HasSuffix(vb.typeName, "Exception") || strings.HasSuffix(vb.typeName, "Error") || vb.typeName == "Throwable" {
				return true
			}
		}
		if t == "e" || t == "ex" || t == "err" || t == "t" || t == "cause" || t == "throwable" || strings.HasSuffix(strings.ToLower(t), "exception") {
			return true
		}
	}
	if jf.nodeType(arg) == "object_creation_expression" {
		if tn := jf.childByField(arg, "type"); tn != nil {
			st := simpleType(jf.text(tn))
			if strings.HasSuffix(st, "Exception") || strings.HasSuffix(st, "Error") || st == "Throwable" {
				return true
			}
		}
	}
	// Helper call wrapping a caught exception variable, e.g. Helper.mostSpecific(dve)
	if jf.nodeType(arg) == "method_invocation" {
		for _, id := range jf.descendantsOfType(arg, "identifier") {
			if catchVars[jf.text(id)] {
				return true
			}
		}
	}
	return false
}
