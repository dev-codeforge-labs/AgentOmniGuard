package typescript

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
	"github.com/odvcencio/gotreesitter"
)

type tsFile struct {
	relPath string
	src     string
	lines   []string
	tree    *syntax.ParsedTree
	isTest  bool
	isTS    bool
	stack   *project.Stack
	cfg     *config.Config
}

func newTSFile(relPath string, content []byte, tree *syntax.ParsedTree, isTest bool, stack *project.Stack, cfg *config.Config) *tsFile {
	src := string(content)
	return &tsFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		tree:    tree,
		isTest:  isTest,
		isTS:    isTSFile(relPath),
		stack:   stack,
		cfg:     cfg,
	}
}

func (tf *tsFile) nt(n *gotreesitter.Node) string  { return tf.tree.TypeOf(n) }
func (tf *tsFile) txt(n *gotreesitter.Node) string { return tf.tree.TextOf(n) }
func (tf *tsFile) linesOf(n *gotreesitter.Node) (int, int) {
	return tf.tree.LinesOf(n)
}
func (tf *tsFile) childByField(n *gotreesitter.Node, f string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(f, tf.tree.GLang)
}

func (tf *tsFile) lineText(line int) string {
	if line < 1 || line > len(tf.lines) {
		return ""
	}
	return strings.TrimSpace(tf.lines[line-1])
}

func (tf *tsFile) descendants(root *gotreesitter.Node, types ...string) []*gotreesitter.Node {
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
		if want[tf.nt(n)] {
			out = append(out, n)
		}
		for i := 0; i < n.ChildCount(); i++ {
			walk(n.Child(i))
		}
	}
	walk(root)
	return out
}

func (tf *tsFile) ancestor(n *gotreesitter.Node, types ...string) *gotreesitter.Node {
	want := make(map[string]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		if want[tf.nt(p)] {
			return p
		}
	}
	return nil
}

func (tf *tsFile) isInsideLoop(n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch tf.nt(p) {
		case "for_statement", "for_in_statement", "while_statement", "do_statement":
			return true
		case "function_declaration", "method_definition", "arrow_function", "function_expression":
			return false
		}
	}
	return false
}

func (tf *tsFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n *gotreesitter.Node, msg, fix string) model.Finding {
	sl, el := tf.linesOf(n)
	col := 1
	if n != nil {
		col = int(n.StartPoint().Column) + 1
	}
	return tf.makeFindingAt(ruleID, title, cat, sev, sl, col, el, msg, fix)
}

func (tf *tsFile) makeFindingAt(ruleID, title string, cat model.Category, sev model.Severity, line, col, endLine int, msg, fix string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "typescript",
		File:        tf.relPath,
		Line:        line,
		Column:      col,
		EndLine:     endLine,
		Message:     msg,
		Remediation: fix,
		Snippet:     tf.lineText(line),
		Fingerprint: change.ComputeFingerprint(ruleID, tf.relPath, msg),
	}
}

func (tf *tsFile) callArgNodes(call *gotreesitter.Node) []*gotreesitter.Node {
	args := tf.childByField(call, "arguments")
	if args == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < args.NamedChildCount(); i++ {
		out = append(out, args.NamedChild(i))
	}
	return out
}

func unquoteJSString(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '`' && s[len(s)-1] == '`')) {
		return s[1 : len(s)-1]
	}
	return s
}

func isJSDynamicString(tf *tsFile, n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	switch tf.nt(n) {
	case "template_string":
		return len(tf.descendants(n, "template_substitution")) > 0
	case "binary_expression":
		return strings.Contains(tf.txt(n), "+") && !isJSConstExpr(tf, n)
	}
	return false
}

func isJSConstExpr(tf *tsFile, n *gotreesitter.Node) bool {
	if n == nil {
		return true
	}
	switch tf.nt(n) {
	case "string":
		return true
	case "template_string":
		return len(tf.descendants(n, "template_substitution")) == 0
	case "binary_expression":
		return isJSConstExpr(tf, tf.childByField(n, "left")) && isJSConstExpr(tf, tf.childByField(n, "right"))
	}
	return false
}

// --- Security Rules (AOG-SEC-001, 002, 003, 005, 007, 008, 010 + AOG-TS-004 DOM XSS) ---

var (
	reJSSQLKeyword   = regexp.MustCompile(`(?i)\b(select|insert|update|delete|drop|alter|create|merge|with)\b`)
	reJSSQLCall      = regexp.MustCompile(`(?i)(?:^|\.)(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)$`)
	reJSSQLRecv      = regexp.MustCompile(`(?i)(db|pool|conn|connection|client|prisma|knex|sequelize|sql|tx|pg|mysql|sqlite)`)
	reJSPlaceholder  = regexp.MustCompile(`(?i)^(todo|fixme|changeme|lorem ipsum.*|foo|bar|your-api-key|xxx)$`)
	reJSHardHost     = regexp.MustCompile(`(?i)\b(?:https?|ws|wss|redis|amqp|mongodb|postgres|postgresql|mysql)://(?:[^@\s]+@)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`)
	reJSTodoImpl     = regexp.MustCompile(`(?i)(?://|/\*)\s*todo:?\s*(implement|add|complete|finish|write)\b`)
	reTSIgnore       = regexp.MustCompile(`(?i)@ts-(?:ignore|nocheck)\b(.*)$`)
	reNotImplErr     = regexp.MustCompile(`(?i)not\s+implemented|unimplemented|todo`)
)

func (tf *tsFile) checkSecurity() []model.Finding {
	var out []model.Finding
	out = append(out, tf.sec008HardcodedSecrets()...)
	if tf.isTest {
		return out
	}

	root := tf.tree.Root()

	// Track local variables assigned dynamic SQL (const q = `SELECT ... ${id}`; db.query(q))
	dynSQLVars := make(map[string]bool)
	for _, vd := range tf.descendants(root, "variable_declarator") {
		name := tf.childByField(vd, "name")
		val := tf.childByField(vd, "value")
		if name != nil && val != nil && isJSDynamicString(tf, val) && reJSSQLKeyword.MatchString(tf.txt(val)) {
			dynSQLVars[strings.TrimSpace(tf.txt(name))] = true
		}
	}

	for _, call := range tf.descendants(root, "call_expression") {
		fn := tf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(tf.txt(fn))
		args := tf.callArgNodes(call)

		// AOG-SEC-001: SQL built dynamically via template literal or `+`
		if reJSSQLCall.MatchString(fnTxt) && (strings.Contains(fnTxt, "RawUnsafe") || reJSSQLRecv.MatchString(fnTxt)) && len(args) >= 1 {
			a0 := args[0]
			isDyn := isJSDynamicString(tf, a0) && reJSSQLKeyword.MatchString(tf.txt(a0))
			if !isDyn && tf.nt(a0) == "identifier" && dynSQLVars[strings.TrimSpace(tf.txt(a0))] {
				isDyn = true
			}
			if isDyn {
				out = append(out, tf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
					model.CategorySecurity, model.SeverityBlocker, call,
					fmt.Sprintf("SQL passed to %s() is built dynamically via template literal or concatenation.", fnTxt),
					"Use parameterized placeholders ($1 / ?) or Prisma's tagged template $queryRaw`...`."))
			}
		}

		// AOG-SEC-002: child_process exec/execSync or spawn(..., { shell: true })
		if isJSExecCall(fnTxt) && len(args) >= 1 && !isJSConstExpr(tf, args[0]) {
			out = append(out, tf.makeFinding("AOG-SEC-002", "Command built from variable input",
				model.CategorySecurity, model.SeverityCritical, call,
				fmt.Sprintf("%s() executes a dynamic shell command string.", fnTxt),
				"Use execFile() / spawn() with an explicit argument array and shell: false."))
		} else if (fnTxt == "spawn" || fnTxt == "spawnSync" || strings.HasSuffix(fnTxt, ".spawn") || strings.HasSuffix(fnTxt, ".spawnSync")) && len(args) >= 2 {
			for _, a := range args[1:] {
				if strings.Contains(tf.txt(a), "shell") && regexp.MustCompile(`shell\s*:\s*true\b`).MatchString(tf.txt(a)) {
					out = append(out, tf.makeFinding("AOG-SEC-002", "Command built from variable input",
						model.CategorySecurity, model.SeverityCritical, call,
						fmt.Sprintf("%s() invoked with { shell: true } enables shell injection.", fnTxt),
						"Remove shell: true and pass executable + argument array directly."))
					break
				}
			}
		}

		// AOG-SEC-003: eval(...), setTimeout("code", ...), setInterval("code", ...), vm.runIn*
		if fnTxt == "eval" || fnTxt == "vm.runInNewContext" || fnTxt == "vm.runInThisContext" {
			out = append(out, tf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
				model.CategorySecurity, model.SeverityCritical, call,
				fmt.Sprintf("%s() executes arbitrary JavaScript code at runtime.", fnTxt),
				"Use JSON.parse() or an explicit safe dispatch table instead of dynamic code execution."))
		} else if (fnTxt == "setTimeout" || fnTxt == "setInterval") && len(args) >= 1 && (tf.nt(args[0]) == "string" || tf.nt(args[0]) == "template_string") {
			out = append(out, tf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
				model.CategorySecurity, model.SeverityCritical, call,
				fmt.Sprintf("%s() called with a code string acts like eval().", fnTxt),
				"Pass a function reference or arrow function instead of a string."))
		}

		// AOG-TS-004: document.write / document.writeln
		if fnTxt == "document.write" || fnTxt == "document.writeln" {
			out = append(out, tf.makeFinding("AOG-TS-004", "DOM XSS sink (innerHTML / outerHTML / document.write)",
				model.CategorySecurity, model.SeverityCritical, call,
				fmt.Sprintf("%s() injects raw HTML directly into the DOM and risks XSS.", fnTxt),
				"Create DOM nodes with textContent or use a framework template with automatic escaping."))
		}

		// AOG-SEC-005: crypto.createHash('md5'|'sha1') / crypto.createCipher(...)
		if strings.HasSuffix(fnTxt, "createHash") && len(args) >= 1 {
			algo := strings.ToLower(unquoteJSString(tf.txt(args[0])))
			if algo == "md5" || algo == "sha1" || algo == "sha-1" {
				out = append(out, tf.makeFinding("AOG-SEC-005", "Weak cryptography",
					model.CategorySecurity, model.SeverityCritical, call,
					fmt.Sprintf("Weak cryptographic hash algorithm %q in %s().", algo, fnTxt),
					"Use sha256 / sha512, or scrypt/argon2/bcrypt for passwords."))
			}
		} else if strings.HasSuffix(fnTxt, "createCipher") {
			out = append(out, tf.makeFinding("AOG-SEC-005", "Weak cryptography",
				model.CategorySecurity, model.SeverityCritical, call,
				"crypto.createCipher() uses weak key derivation (EVP_BytesToKey with MD5 and no IV).",
				"Use crypto.createCipheriv('aes-256-gcm', key, iv) with a random IV."))
		}

		// AOG-SEC-010: Sensitive identifier logged
		if isJSLogCall(fnTxt) {
			for _, a := range args {
				for _, id := range tf.descendants(a, "identifier") {
					name := strings.TrimSpace(tf.txt(id))
					if secrets.LooksLikeSecretName(name) {
						out = append(out, tf.makeFinding("AOG-SEC-010", "Sensitive data logged",
							model.CategorySecurity, model.SeverityMajor, call,
							fmt.Sprintf("Sensitive identifier '%s' is passed to %s().", name, fnTxt),
							"Remove sensitive fields from log statements or redact them first."))
						goto nextCall
					}
				}
			}
		}
	nextCall:
	}

	// AOG-SEC-003: new Function(...)
	for _, ne := range tf.descendants(root, "new_expression") {
		ctor := tf.childByField(ne, "constructor")
		if ctor != nil && strings.TrimSpace(tf.txt(ctor)) == "Function" {
			out = append(out, tf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
				model.CategorySecurity, model.SeverityCritical, ne,
				"new Function(...) compiles and executes arbitrary code strings like eval().",
				"Replace dynamic code generation with a regular function or lookup table."))
		}
	}

	// AOG-TS-004: .innerHTML = dynamic / .outerHTML = dynamic & AOG-SEC-007: NODE_TLS_REJECT_UNAUTHORIZED = '0'
	for _, as := range tf.descendants(root, "assignment_expression") {
		left := tf.childByField(as, "left")
		right := tf.childByField(as, "right")
		if left == nil || right == nil {
			continue
		}
		lt := strings.TrimSpace(tf.txt(left))
		rt := strings.TrimSpace(tf.txt(right))
		if (strings.HasSuffix(lt, ".innerHTML") || strings.HasSuffix(lt, ".outerHTML")) && !isJSConstExpr(tf, right) {
			out = append(out, tf.makeFinding("AOG-TS-004", "DOM XSS sink (innerHTML / outerHTML / document.write)",
				model.CategorySecurity, model.SeverityCritical, as,
				fmt.Sprintf("Assigning dynamic content to %s risks DOM XSS.", lt),
				"Use textContent for text, or sanitize HTML explicitly with DOMPurify before assigning."))
		}
		if strings.Contains(lt, "NODE_TLS_REJECT_UNAUTHORIZED") && (rt == "'0'" || rt == `"0"` || rt == "0") {
			out = append(out, tf.makeFinding("AOG-SEC-007", "TLS verification disabled",
				model.CategorySecurity, model.SeverityBlocker, as,
				"Setting NODE_TLS_REJECT_UNAUTHORIZED = '0' disables TLS verification process-wide.",
				"Remove this assignment and configure NODE_EXTRA_CA_CERTS for custom CAs."))
		}
	}

	// AOG-SEC-007: rejectUnauthorized: false
	for _, pair := range tf.descendants(root, "pair") {
		k := tf.childByField(pair, "key")
		v := tf.childByField(pair, "value")
		if k != nil && v != nil && unquoteJSString(tf.txt(k)) == "rejectUnauthorized" && strings.TrimSpace(tf.txt(v)) == "false" {
			out = append(out, tf.makeFinding("AOG-SEC-007", "TLS verification disabled",
				model.CategorySecurity, model.SeverityBlocker, pair,
				"rejectUnauthorized: false disables TLS certificate verification.",
				"Remove rejectUnauthorized: false and trust the server CA certificate instead."))
		}
	}

	return out
}

func isJSExecCall(fn string) bool {
	switch fn {
	case "exec", "execSync", "child_process.exec", "child_process.execSync", "cp.exec", "cp.execSync":
		return true
	}
	return false
}

func isJSLogCall(fn string) bool {
	dot := strings.LastIndexByte(fn, '.')
	if dot < 0 {
		return false
	}
	recv := strings.ToLower(fn[:dot])
	meth := fn[dot+1:]
	if !(recv == "console" || strings.HasSuffix(recv, "logger") || strings.HasSuffix(recv, "log")) {
		return false
	}
	switch meth {
	case "log", "info", "warn", "error", "debug", "trace":
		return true
	}
	return false
}

func (tf *tsFile) sec008HardcodedSecrets() []model.Finding {
	sev := model.SeverityBlocker
	if tf.isTest {
		sev = model.SeverityMajor
	}
	var out []model.Finding
	reported := make(map[int]bool)

	for _, lit := range tf.descendants(tf.tree.Root(), "string") {
		val := unquoteJSString(tf.txt(lit))
		if val == "" {
			continue
		}
		sl, _ := tf.linesOf(lit)
		if reported[sl] {
			continue
		}
		if formats := secrets.FindKnownFormats(val); len(formats) > 0 {
			reported[sl] = true
			out = append(out, tf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, lit,
				fmt.Sprintf("String literal contains a %s.", formats[0].Kind),
				"Load the secret from process.env or a secret manager and rotate it if committed."))
			continue
		}
		var varName string
		if vd := tf.ancestor(lit, "variable_declarator"); vd != nil && tf.childByField(vd, "value") == lit {
			if nn := tf.childByField(vd, "name"); nn != nil {
				varName = strings.TrimSpace(tf.txt(nn))
			}
		} else if p := tf.ancestor(lit, "pair"); p != nil && tf.childByField(p, "value") == lit {
			if kn := tf.childByField(p, "key"); kn != nil {
				varName = unquoteJSString(tf.txt(kn))
			}
		} else if as := tf.ancestor(lit, "assignment_expression"); as != nil && tf.childByField(as, "right") == lit {
			if ln := tf.childByField(as, "left"); ln != nil {
				varName = strings.TrimSpace(tf.txt(ln))
				if dot := strings.LastIndexByte(varName, '.'); dot >= 0 {
					varName = varName[dot+1:]
				}
			}
		}
		if varName != "" && secrets.IsHardcodedSecret(varName, val) {
			reported[sl] = true
			out = append(out, tf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, lit,
				fmt.Sprintf("Hard-coded secret literal assigned to '%s'.", varName),
				"Read credentials from environment variables or a secret manager instead of hard-coding them."))
		}
	}
	return out
}

// --- TypeScript / JavaScript Reliability & Resilience (AOG-TS-001, 002, 003, 005, 006) ---

func (tf *tsFile) checkTSReliabilityAndResilience() []model.Finding {
	if tf.isTest {
		return nil
	}
	var out []model.Finding
	root := tf.tree.Root()

	// AOG-TS-001: fetch / axios without timeout/signal
	// AOG-TS-002: .catch(() => {}) / .catch(() => null)
	// AOG-TS-006: floating unawaited fetch / axios statement
	for _, call := range tf.descendants(root, "call_expression") {
		fn := tf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(tf.txt(fn))
		args := tf.callArgNodes(call)

		// AOG-TS-001: fetch(url) or fetch(url, opts) without signal
		if fnTxt == "fetch" || fnTxt == "globalThis.fetch" || fnTxt == "window.fetch" {
			hasSignal := len(args) >= 2 && (strings.Contains(tf.txt(args[1]), "signal") || tf.nt(args[1]) == "identifier")
			if !hasSignal {
				out = append(out, tf.makeFinding("AOG-TS-001", "fetch or axios call without timeout/signal",
					model.CategoryResilience, model.SeverityCritical, call,
					"fetch() called without an AbortSignal timeout (can hang indefinitely).",
					"Pass { signal: AbortSignal.timeout(10_000) } (or an AbortController signal) to fetch()."))
			}
			// AOG-TS-006: floating unawaited fetch statement
			if isFloatingPromiseStmt(tf, call) {
				out = append(out, tf.makeFinding("AOG-TS-006", "Floating unawaited HTTP Promise",
					model.CategoryReliability, model.SeverityCritical, call,
					"fetch() Promise is neither awaited, returned, nor handled with .then()/.catch().",
					"Await the fetch() Promise or attach .then()/.catch() error handling."))
			}
		} else if isAxiosCall(fnTxt) {
			hasTimeout := false
			for _, a := range args {
				at := tf.txt(a)
				if strings.Contains(at, "timeout") || strings.Contains(at, "signal") {
					hasTimeout = true
					break
				}
			}
			if !hasTimeout {
				out = append(out, tf.makeFinding("AOG-TS-001", "fetch or axios call without timeout/signal",
					model.CategoryResilience, model.SeverityCritical, call,
					fmt.Sprintf("%s() called without a timeout or AbortSignal (axios defaults to infinite timeout).", fnTxt),
					"Configure { timeout: 10_000 } or { signal: AbortSignal.timeout(10_000) } on axios."))
			}
			if fnTxt != "axios.create" && isFloatingPromiseStmt(tf, call) {
				out = append(out, tf.makeFinding("AOG-TS-006", "Floating unawaited HTTP Promise",
					model.CategoryReliability, model.SeverityCritical, call,
					fmt.Sprintf("%s() Promise is neither awaited, returned, nor handled with .then()/.catch().", fnTxt),
					"Await the axios call or chain .catch() error handling."))
			}
		}

		// AOG-TS-002: .catch(() => {}) or .catch(() => null/undefined)
		if strings.HasSuffix(fnTxt, ".catch") && len(args) >= 1 {
			cb := args[0]
			if isEmptyOrNoopCallback(tf, cb) {
				out = append(out, tf.makeFinding("AOG-TS-002", "Empty catch block or swallowed Promise rejection",
					model.CategoryReliability, model.SeverityCritical, call,
					".catch() silently swallows Promise rejections with an empty no-op handler.",
					"Log the error, surface a user-visible failure state, or rethrow it."))
			}
		}
	}

	// AOG-TS-002: empty catch block
	for _, cc := range tf.descendants(root, "catch_clause") {
		body := tf.childByField(cc, "body")
		if body == nil {
			continue
		}
		stmts := 0
		for i := 0; i < body.NamedChildCount(); i++ {
			if tf.nt(body.NamedChild(i)) != "comment" {
				stmts++
			}
		}
		if stmts == 0 {
			out = append(out, tf.makeFinding("AOG-TS-002", "Empty catch block or swallowed Promise rejection",
				model.CategoryReliability, model.SeverityCritical, cc,
				"Empty catch block silently swallows exceptions.",
				"Log the error, handle it explicitly, or rethrow it."))
		}
	}

	// AOG-TS-003: @ts-ignore / @ts-nocheck without an explanation
	for _, c := range tf.descendants(root, "comment") {
		ct := tf.txt(c)
		if m := reTSIgnore.FindStringSubmatch(ct); m != nil {
			rest := strings.TrimSpace(strings.TrimSuffix(m[1], "*/"))
			rest = strings.TrimLeft(rest, ":- ")
			if len(rest) < 4 {
				out = append(out, tf.makeFinding("AOG-TS-003", "@ts-ignore or @ts-nocheck without explanation",
					model.CategoryReliability, model.SeverityMajor, c,
					"TypeScript suppression directive (@ts-ignore/@ts-nocheck) lacks an explanation.",
					"Fix the underlying type error, or use '// @ts-expect-error -- <reason>' explaining why."))
			}
		}
	}

	// AOG-TS-005: `as any` type-safety bypass in TypeScript files
	if tf.isTS {
		for _, asExpr := range tf.descendants(root, "as_expression") {
			t := strings.TrimSpace(tf.txt(asExpr))
			if strings.HasSuffix(t, " as any") {
				out = append(out, tf.makeFinding("AOG-TS-005", "Type safety bypassed with 'as any'",
					model.CategoryReliability, model.SeverityMajor, asExpr,
					"'as any' disables TypeScript type checking and hides runtime mismatches.",
					"Use a proper interface, generic type parameter, or 'unknown' with a runtime type guard."))
			}
		}
	}

	return out
}

func isAxiosCall(fn string) bool {
	switch fn {
	case "axios", "axios.get", "axios.post", "axios.put", "axios.delete", "axios.patch", "axios.head", "axios.request", "axios.create":
		return true
	}
	return false
}

func isFloatingPromiseStmt(tf *tsFile, call *gotreesitter.Node) bool {
	return call.Parent() != nil && tf.nt(call.Parent()) == "expression_statement"
}

func isEmptyOrNoopCallback(tf *tsFile, n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	nt := tf.nt(n)
	if nt != "arrow_function" && nt != "function_expression" {
		return false
	}
	body := tf.childByField(n, "body")
	if body == nil {
		return false
	}
	if tf.nt(body) == "statement_block" {
		stmts := 0
		for i := 0; i < body.NamedChildCount(); i++ {
			if tf.nt(body.NamedChild(i)) != "comment" {
				stmts++
			}
		}
		return stmts == 0
	}
	bt := strings.TrimSpace(tf.txt(body))
	return bt == "null" || bt == "undefined" || bt == "void 0"
}

// --- Performance, AI Debris & Config (AOG-PERF-002, AOG-AI-001/003/005, AOG-CFG-003) ---

func (tf *tsFile) checkPerformanceAndAI() []model.Finding {
	if tf.isTest {
		return nil
	}
	var out []model.Finding
	root := tf.tree.Root()
	lowPath := strings.ToLower(tf.relPath)
	base := strings.ToLower(filepath.Base(tf.relPath))
	isCLI := base == "cli.ts" || base == "cli.js" ||
		strings.Contains("/"+lowPath+"/", "/cli/") ||
		strings.Contains("/"+lowPath+"/", "/bin/") ||
		strings.Contains("/"+lowPath+"/", "/scripts/")

	// AOG-PERF-002: new RegExp(...) inside a loop
	for _, ne := range tf.descendants(root, "new_expression") {
		if !tf.isInsideLoop(ne) {
			continue
		}
		if ctor := tf.childByField(ne, "constructor"); ctor != nil && strings.TrimSpace(tf.txt(ctor)) == "RegExp" {
			out = append(out, tf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, ne,
				"new RegExp() compiled on every loop iteration.",
				"Hoist the RegExp literal or constant outside the loop."))
		}
	}

	// AOG-AI-001: console.log / console.debug / console.trace in production code
	if !isCLI {
		for _, call := range tf.descendants(root, "call_expression") {
			if fn := tf.childByField(call, "function"); fn != nil {
				ft := strings.TrimSpace(tf.txt(fn))
				if ft == "console.log" || ft == "console.debug" || ft == "console.trace" {
					out = append(out, tf.makeFinding("AOG-AI-001", "Console output in production code",
						model.CategoryAIDebris, model.SeverityMajor, call,
						fmt.Sprintf("%s() left in production code.", ft),
						"Remove debug console output or use a structured logger."))
				}
			}
		}
	}

	// AOG-AI-003: throw new Error('Not implemented') & // TODO implement
	for _, thr := range tf.descendants(root, "throw_statement") {
		if reNotImplErr.MatchString(tf.txt(thr)) {
			out = append(out, tf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityCritical, thr,
				"Function throws a 'Not implemented' stub error.",
				"Complete the implementation before finishing the turn."))
		}
	}
	for _, c := range tf.descendants(root, "comment") {
		if reJSTodoImpl.MatchString(tf.txt(c)) {
			out = append(out, tf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityMajor, c,
				"TODO implement comment left in production code.",
				"Complete the implementation before finishing the turn."))
		}
	}

	// AOG-AI-005 & AOG-CFG-003: Placeholder literals & hard-coded hosts
	for _, lit := range tf.descendants(root, "string") {
		if tf.ancestor(lit, "import_statement") != nil || (lit.Parent() != nil && tf.nt(lit.Parent()) == "export_statement") {
			continue
		}
		val := strings.TrimSpace(unquoteJSString(tf.txt(lit)))
		if val == "" {
			continue
		}
		if reJSPlaceholder.MatchString(val) || strings.Contains(strings.ToLower(val), "example.com") {
			out = append(out, tf.makeFinding("AOG-AI-005", "Placeholder literal",
				model.CategoryAIDebris, model.SeverityMajor, lit,
				fmt.Sprintf("Placeholder literal %q left in production code.", val),
				"Replace with a real value from environment variables or configuration."))
		} else if reJSHardHost.MatchString(val) && !strings.Contains(val, "${") {
			out = append(out, tf.makeFinding("AOG-CFG-003", "Hard-coded host",
				model.CategoryConfig, model.SeverityMajor, lit,
				fmt.Sprintf("Hard-coded host or connection URL %q in production code.", val),
				"Read the URL or DSN from environment variables (process.env / import.meta.env)."))
		}
	}

	return out
}
