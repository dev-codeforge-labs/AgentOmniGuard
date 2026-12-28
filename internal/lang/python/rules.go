package python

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

type pyFile struct {
	relPath string
	src     string
	lines   []string
	tree    *syntax.ParsedTree
	isTest  bool
	stack   *project.Stack
	cfg     *config.Config
}

func newPyFile(relPath string, content []byte, tree *syntax.ParsedTree, isTest bool, stack *project.Stack, cfg *config.Config) *pyFile {
	src := string(content)
	return &pyFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		tree:    tree,
		isTest:  isTest,
		stack:   stack,
		cfg:     cfg,
	}
}

func (pf *pyFile) nt(n *gotreesitter.Node) string  { return pf.tree.TypeOf(n) }
func (pf *pyFile) txt(n *gotreesitter.Node) string { return pf.tree.TextOf(n) }
func (pf *pyFile) linesOf(n *gotreesitter.Node) (int, int) {
	return pf.tree.LinesOf(n)
}
func (pf *pyFile) childByField(n *gotreesitter.Node, f string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(f, pf.tree.GLang)
}

func (pf *pyFile) lineText(line int) string {
	if line < 1 || line > len(pf.lines) {
		return ""
	}
	return strings.TrimSpace(pf.lines[line-1])
}

func (pf *pyFile) descendants(root *gotreesitter.Node, types ...string) []*gotreesitter.Node {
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
		if want[pf.nt(n)] {
			out = append(out, n)
		}
		for i := 0; i < n.ChildCount(); i++ {
			walk(n.Child(i))
		}
	}
	walk(root)
	return out
}

func (pf *pyFile) ancestor(n *gotreesitter.Node, types ...string) *gotreesitter.Node {
	want := make(map[string]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		if want[pf.nt(p)] {
			return p
		}
	}
	return nil
}

func (pf *pyFile) isInsideLoop(n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch pf.nt(p) {
		case "for_statement", "while_statement":
			return true
		case "function_definition", "class_definition", "lambda":
			return false
		}
	}
	return false
}

func (pf *pyFile) isInsideAsyncFunc(n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if pf.nt(p) == "function_definition" {
			return isAsyncFunction(pf, p)
		}
	}
	return false
}

func isAsyncFunction(pf *pyFile, fn *gotreesitter.Node) bool {
	if fn == nil {
		return false
	}
	t := strings.TrimSpace(pf.txt(fn))
	return strings.HasPrefix(t, "async ") || strings.HasPrefix(t, "async\t")
}

func (pf *pyFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n *gotreesitter.Node, msg, fix string) model.Finding {
	sl, el := pf.linesOf(n)
	col := 1
	if n != nil {
		col = int(n.StartPoint().Column) + 1
	}
	return pf.makeFindingAt(ruleID, title, cat, sev, sl, col, el, msg, fix)
}

func (pf *pyFile) makeFindingAt(ruleID, title string, cat model.Category, sev model.Severity, line, col, endLine int, msg, fix string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "python",
		File:        pf.relPath,
		Line:        line,
		Column:      col,
		EndLine:     endLine,
		Message:     msg,
		Remediation: fix,
		Snippet:     pf.lineText(line),
		Fingerprint: change.ComputeFingerprint(ruleID, pf.relPath, msg),
	}
}

// callArgs splits a call's argument_list into positional args and keyword args (name -> value node).
func (pf *pyFile) callArgs(call *gotreesitter.Node) (pos []*gotreesitter.Node, kw map[string]*gotreesitter.Node) {
	kw = make(map[string]*gotreesitter.Node)
	al := pf.childByField(call, "arguments")
	if al == nil {
		return nil, kw
	}
	for i := 0; i < al.NamedChildCount(); i++ {
		c := al.NamedChild(i)
		if pf.nt(c) == "keyword_argument" {
			k := pf.childByField(c, "name")
			v := pf.childByField(c, "value")
			if k != nil && v != nil {
				kw[strings.TrimSpace(pf.txt(k))] = v
			}
		} else {
			pos = append(pos, c)
		}
	}
	return pos, kw
}

func unquotePyString(raw string) string {
	s := strings.TrimSpace(raw)
	// Strip prefixes like r, f, b, u (up to 2 chars)
	for len(s) > 0 && (s[0] == 'r' || s[0] == 'R' || s[0] == 'f' || s[0] == 'F' || s[0] == 'b' || s[0] == 'B' || s[0] == 'u' || s[0] == 'U') {
		if len(s) >= 2 && (s[1] == '"' || s[1] == '\'' || s[1] == 'r' || s[1] == 'R' || s[1] == 'f' || s[1] == 'F' || s[1] == 'b' || s[1] == 'B') {
			s = s[1:]
		} else {
			break
		}
	}
	for _, q := range []string{`"""`, `'''`, `"`, `'`} {
		if strings.HasPrefix(s, q) && strings.HasSuffix(s, q) && len(s) >= 2*len(q) {
			return s[len(q) : len(s)-len(q)]
		}
	}
	return s
}

func isPyFStringWithInterp(pf *pyFile, n *gotreesitter.Node) bool {
	if n == nil || pf.nt(n) != "string" {
		return false
	}
	return len(pf.descendants(n, "interpolation")) > 0
}

func isPyConstExpr(pf *pyFile, n *gotreesitter.Node) bool {
	if n == nil {
		return true
	}
	switch pf.nt(n) {
	case "string":
		return !isPyFStringWithInterp(pf, n)
	case "concatenated_string":
		for i := 0; i < n.NamedChildCount(); i++ {
			if !isPyConstExpr(pf, n.NamedChild(i)) {
				return false
			}
		}
		return true
	case "binary_operator":
		l := pf.childByField(n, "left")
		r := pf.childByField(n, "right")
		return isPyConstExpr(pf, l) && isPyConstExpr(pf, r)
	}
	return false
}

func isPyDynamicString(pf *pyFile, n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	switch pf.nt(n) {
	case "string":
		return isPyFStringWithInterp(pf, n)
	case "concatenated_string":
		return !isPyConstExpr(pf, n)
	case "binary_operator":
		op := pf.childByField(n, "operator")
		if op == nil {
			t := pf.txt(n)
			return (strings.Contains(t, "+") || strings.Contains(t, "%")) && !isPyConstExpr(pf, n)
		}
		opTxt := strings.TrimSpace(pf.txt(op))
		return (opTxt == "+" || opTxt == "%") && !isPyConstExpr(pf, n)
	case "call":
		fn := pf.childByField(n, "function")
		if fn != nil && strings.HasSuffix(pf.txt(fn), ".format") {
			return true
		}
	}
	return false
}

// --- Security Rules (AOG-SEC-001, 002, 003, 005, 007, 008, 010) ---

var (
	rePySQLKeyword   = regexp.MustCompile(`(?i)\b(select|insert|update|delete|drop|alter|create|merge|with)\b`)
	rePySQLReceiver  = regexp.MustCompile(`(?i)(^|\.)(cur|cursor|conn|connection|db|session|engine|tx|conn_cursor)$`)
	rePyPlaceholder  = regexp.MustCompile(`(?i)^(todo|fixme|changeme|lorem ipsum.*|foo|bar|your-api-key|xxx)$`)
	rePyHardHost     = regexp.MustCompile(`(?i)\b(?:https?|ws|wss|redis|amqp|mongodb|postgres|postgresql|mysql|mariadb)://(?:[^@\s]+@)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`)
	rePyTodoImpl     = regexp.MustCompile(`(?i)#\s*todo:?\s*(implement|add|complete|finish|write)\b`)
	rePyORMReceiver  = regexp.MustCompile(`(?i)(session|db|cursor|cur|conn|repo|repository|\.objects)$`)
)

func (pf *pyFile) checkSecurity() []model.Finding {
	var out []model.Finding
	out = append(out, pf.sec008HardcodedSecrets()...)
	if pf.isTest {
		return out
	}

	root := pf.tree.Root()

	// Track local variables assigned a dynamic SQL string (e.g. q = f"SELECT ... {uid}"; cur.execute(q))
	dynamicSQLVars := make(map[string]bool)
	for _, assign := range pf.descendants(root, "assignment") {
		left := pf.childByField(assign, "left")
		right := pf.childByField(assign, "right")
		if left != nil && right != nil && pf.nt(left) == "identifier" {
			if isPyDynamicString(pf, right) && rePySQLKeyword.MatchString(pf.txt(right)) {
				dynamicSQLVars[strings.TrimSpace(pf.txt(left))] = true
			}
		}
	}

	for _, call := range pf.descendants(root, "call") {
		fn := pf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(pf.txt(fn))
		pos, kw := pf.callArgs(call)

		// AOG-SEC-001: SQL built dynamically in execute/executemany/raw/text
		if isPySQLExecCall(fnTxt) && len(pos) >= 1 {
			arg0 := pos[0]
			isDyn := isPyDynamicString(pf, arg0) && rePySQLKeyword.MatchString(pf.txt(arg0))
			if !isDyn && pf.nt(arg0) == "identifier" && dynamicSQLVars[strings.TrimSpace(pf.txt(arg0))] {
				isDyn = true
			}
			if isDyn {
				out = append(out, pf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
					model.CategorySecurity, model.SeverityBlocker, call,
					fmt.Sprintf("SQL passed to %s() is built dynamically via f-string, formatting, or concatenation.", fnTxt),
					"Use parameterized queries (e.g. cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or SQLAlchemy bindparams)."))
			}
		}

		// AOG-SEC-002: subprocess.*(..., shell=True) or os.system/os.popen with dynamic command
		if isPySubprocessCall(fnTxt) {
			if sh, ok := kw["shell"]; ok && strings.TrimSpace(pf.txt(sh)) == "True" {
				out = append(out, pf.makeFinding("AOG-SEC-002", "Command built from variable input",
					model.CategorySecurity, model.SeverityCritical, call,
					fmt.Sprintf("%s() invoked with shell=True enables shell injection.", fnTxt),
					"Pass an explicit argument list (e.g. subprocess.run(['cmd', arg], shell=False, check=True))."))
			}
		} else if fnTxt == "os.system" || fnTxt == "os.popen" {
			if len(pos) >= 1 && !isPyConstExpr(pf, pos[0]) {
				out = append(out, pf.makeFinding("AOG-SEC-002", "Command built from variable input",
					model.CategorySecurity, model.SeverityCritical, call,
					fmt.Sprintf("%s() executes a dynamically constructed shell command.", fnTxt),
					"Use subprocess.run([...], shell=False, check=True) with a list of arguments."))
			}
		}

		// AOG-SEC-003: pickle.loads/load, marshal.loads, yaml.load without SafeLoader, eval/exec
		switch fnTxt {
		case "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads", "marshal.load":
			out = append(out, pf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
				model.CategorySecurity, model.SeverityCritical, call,
				fmt.Sprintf("%s() can execute arbitrary code when given untrusted input.", fnTxt),
				"Use JSON (json.loads) or a safe schema-validated format instead of pickle/marshal."))
		case "yaml.load", "yaml.unsafe_load", "yaml.full_load":
			safe := false
			if fnTxt == "yaml.load" {
				if loader, ok := kw["Loader"]; ok {
					lt := pf.txt(loader)
					safe = strings.Contains(lt, "SafeLoader") || strings.Contains(lt, "BaseLoader") || strings.Contains(lt, "CSafeLoader")
				} else if len(pos) >= 2 {
					lt := pf.txt(pos[1])
					safe = strings.Contains(lt, "SafeLoader") || strings.Contains(lt, "BaseLoader") || strings.Contains(lt, "CSafeLoader")
				}
			}
			if !safe {
				out = append(out, pf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
					model.CategorySecurity, model.SeverityCritical, call,
					fmt.Sprintf("%s() without SafeLoader can instantiate arbitrary Python objects.", fnTxt),
					"Use yaml.safe_load(...) or pass Loader=yaml.SafeLoader."))
			}
		case "eval", "exec":
			if len(pos) >= 1 && !isPyConstExpr(pf, pos[0]) {
				out = append(out, pf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
					model.CategorySecurity, model.SeverityCritical, call,
					fmt.Sprintf("%s() executes dynamic Python code and enables arbitrary code execution.", fnTxt),
					"Use ast.literal_eval() for literals or an explicit dispatch map."))
			}
		}

		// AOG-SEC-005: hashlib.md5 / hashlib.sha1 (exempt usedforsecurity=False)
		if fnTxt == "hashlib.md5" || fnTxt == "hashlib.sha1" {
			if ufs, ok := kw["usedforsecurity"]; !ok || strings.TrimSpace(pf.txt(ufs)) != "False" {
				out = append(out, pf.makeFinding("AOG-SEC-005", "Weak cryptography",
					model.CategorySecurity, model.SeverityCritical, call,
					fmt.Sprintf("%s() uses a cryptographically broken hash algorithm.", fnTxt),
					"Use hashlib.sha256() / sha512(), or pass usedforsecurity=False for non-security checksums."))
			}
		} else if fnTxt == "hashlib.new" && len(pos) >= 1 {
			algo := strings.ToLower(unquotePyString(pf.txt(pos[0])))
			if algo == "md5" || algo == "sha1" || algo == "sha-1" {
				if ufs, ok := kw["usedforsecurity"]; !ok || strings.TrimSpace(pf.txt(ufs)) != "False" {
					out = append(out, pf.makeFinding("AOG-SEC-005", "Weak cryptography",
						model.CategorySecurity, model.SeverityCritical, call,
						fmt.Sprintf("hashlib.new(%q) uses a cryptographically broken hash algorithm.", algo),
						"Use hashlib.sha256() / sha512() or argon2/bcrypt for passwords."))
				}
			}
		}

		// AOG-SEC-007: verify=False in requests/httpx or ssl._create_unverified_context
		if v, ok := kw["verify"]; ok && strings.TrimSpace(pf.txt(v)) == "False" {
			if isPyHTTPClientCall(fnTxt) || strings.HasPrefix(fnTxt, "httpx.") || strings.Contains(strings.ToLower(fnTxt), "client") || strings.Contains(strings.ToLower(fnTxt), "session") {
				out = append(out, pf.makeFinding("AOG-SEC-007", "TLS verification disabled",
					model.CategorySecurity, model.SeverityBlocker, call,
					fmt.Sprintf("%s(..., verify=False) disables TLS certificate verification.", fnTxt),
					"Remove verify=False and pass a CA bundle path (verify='/path/to/ca.pem') if using a private CA."))
			}
		}
		if fnTxt == "ssl._create_unverified_context" {
			out = append(out, pf.makeFinding("AOG-SEC-007", "TLS verification disabled",
				model.CategorySecurity, model.SeverityBlocker, call,
				"ssl._create_unverified_context() disables TLS certificate validation.",
				"Use ssl.create_default_context() instead."))
		}

		// AOG-SEC-010: Sensitive data logged via logger.* / logging.*
		if isPyLogCall(fnTxt) {
			al := pf.childByField(call, "arguments")
			for _, id := range pf.descendants(al, "identifier") {
				name := strings.TrimSpace(pf.txt(id))
				if secrets.LooksLikeSecretName(name) {
					out = append(out, pf.makeFinding("AOG-SEC-010", "Sensitive data logged",
						model.CategorySecurity, model.SeverityMajor, call,
						fmt.Sprintf("Sensitive identifier '%s' is passed to %s().", name, fnTxt),
						"Omit sensitive values from logs or redact them before logging."))
					break
				}
			}
		}
	}

	// AOG-SEC-007: ctx.check_hostname = False or ctx.verify_mode = ssl.CERT_NONE
	for _, assign := range pf.descendants(root, "assignment") {
		left := pf.childByField(assign, "left")
		right := pf.childByField(assign, "right")
		if left == nil || right == nil {
			continue
		}
		lt := strings.TrimSpace(pf.txt(left))
		rt := strings.TrimSpace(pf.txt(right))
		if (strings.HasSuffix(lt, ".check_hostname") && rt == "False") ||
			(strings.HasSuffix(lt, ".verify_mode") && strings.Contains(rt, "CERT_NONE")) {
			out = append(out, pf.makeFinding("AOG-SEC-007", "TLS verification disabled",
				model.CategorySecurity, model.SeverityBlocker, assign,
				fmt.Sprintf("Assignment '%s = %s' disables TLS verification.", lt, rt),
				"Keep hostname checking enabled and verify_mode set to ssl.CERT_REQUIRED."))
		}
	}

	return out
}

func isPySQLExecCall(fn string) bool {
	if fn == "text" || fn == "sqlalchemy.text" || fn == "sa.text" {
		return true
	}
	dot := strings.LastIndexByte(fn, '.')
	if dot < 0 {
		return false
	}
	method := fn[dot+1:]
	recv := fn[:dot]
	switch method {
	case "execute", "executemany", "executescript":
		return rePySQLReceiver.MatchString(recv) || strings.Contains(strings.ToLower(recv), "db") || strings.Contains(strings.ToLower(recv), "sql") || strings.Contains(strings.ToLower(recv), "cur")
	case "raw":
		return strings.HasSuffix(recv, ".objects")
	}
	return false
}

func isPySubprocessCall(fn string) bool {
	switch fn {
	case "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output":
		return true
	}
	return false
}

func isPyHTTPClientCall(fn string) bool {
	switch fn {
	case "requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.options", "requests.request",
		"httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.patch", "httpx.head", "httpx.options", "httpx.request",
		"urllib.request.urlopen", "urlopen":
		return true
	}
	return false
}

func isPyLogCall(fn string) bool {
	dot := strings.LastIndexByte(fn, '.')
	if dot < 0 {
		return false
	}
	recv := strings.ToLower(fn[:dot])
	meth := fn[dot+1:]
	if !(strings.HasSuffix(recv, "logger") || strings.HasSuffix(recv, "log") || recv == "logging") {
		return false
	}
	switch meth {
	case "debug", "info", "warning", "warn", "error", "critical", "exception":
		return true
	}
	return false
}

func (pf *pyFile) sec008HardcodedSecrets() []model.Finding {
	sev := model.SeverityBlocker
	if pf.isTest {
		sev = model.SeverityMajor
	}
	var out []model.Finding
	reported := make(map[int]bool)

	for _, lit := range pf.descendants(pf.tree.Root(), "string") {
		if isPyFStringWithInterp(pf, lit) {
			continue
		}
		val := unquotePyString(pf.txt(lit))
		if val == "" {
			continue
		}
		sl, _ := pf.linesOf(lit)
		if reported[sl] {
			continue
		}
		if formats := secrets.FindKnownFormats(val); len(formats) > 0 {
			reported[sl] = true
			out = append(out, pf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, lit,
				fmt.Sprintf("String literal contains a %s.", formats[0].Kind),
				"Load the secret from environment variables (os.environ) or a secret manager and rotate it if committed."))
			continue
		}
		if assign := pf.ancestor(lit, "assignment"); assign != nil {
			right := pf.childByField(assign, "right")
			if right == lit {
				if left := pf.childByField(assign, "left"); left != nil {
					varName := strings.TrimSpace(pf.txt(left))
					if dot := strings.LastIndexByte(varName, '.'); dot >= 0 {
						varName = varName[dot+1:]
					}
					if secrets.IsHardcodedSecret(varName, val) {
						reported[sl] = true
						out = append(out, pf.makeFinding("AOG-SEC-008", "Hard-coded secret",
							model.CategorySecret, sev, lit,
							fmt.Sprintf("Hard-coded secret literal assigned to '%s'.", varName),
							"Read credentials from environment variables or a secret manager instead of hard-coding them."))
					}
				}
			}
		}
	}
	return out
}

// --- Python Reliability, Async & ORM (AOG-PY-001..006) ---

func (pf *pyFile) checkPythonReliabilityAndAsync() []model.Finding {
	if pf.isTest {
		return nil
	}
	var out []model.Finding
	root := pf.tree.Root()

	// AOG-PY-001 (HTTP without timeout), AOG-PY-004 (open without with),
	// AOG-PY-005 (blocking call in async def), AOG-PY-006 (ORM query in loop)
	for _, call := range pf.descendants(root, "call") {
		fn := pf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(pf.txt(fn))
		_, kw := pf.callArgs(call)

		// AOG-PY-001: requests.*/httpx.*/urlopen() without timeout=
		if isPyHTTPClientCall(fnTxt) {
			if _, hasTimeout := kw["timeout"]; !hasTimeout {
				out = append(out, pf.makeFinding("AOG-PY-001", "HTTP client call without timeout",
					model.CategoryResilience, model.SeverityCritical, call,
					fmt.Sprintf("%s() called without an explicit timeout= argument (can hang indefinitely).", fnTxt),
					"Pass an explicit timeout (e.g. timeout=10 or timeout=(3.05, 10))."))
			}
		}

		// AOG-PY-004: open(...) called outside a `with` statement
		if fnTxt == "open" && pf.ancestor(call, "with_statement") == nil {
			// Exempt `return open(...)`
			if pf.ancestor(call, "return_statement") == nil {
				// Also exempt if the assigned variable is closed in the enclosing function
				closed := false
				if assign := pf.ancestor(call, "assignment"); assign != nil {
					if left := pf.childByField(assign, "left"); left != nil {
						v := strings.TrimSpace(pf.txt(left))
						if fnNode := pf.ancestor(call, "function_definition"); fnNode != nil {
							if strings.Contains(pf.txt(fnNode), v+".close()") {
								closed = true
							}
						}
					}
				}
				if !closed {
					out = append(out, pf.makeFinding("AOG-PY-004", "open() used without with context manager",
						model.CategoryReliability, model.SeverityCritical, call,
						"open() is used outside a 'with' context manager; file descriptors may leak on exception.",
						"Wrap file access in 'with open(...) as f:'."))
				}
			}
		}

		// AOG-PY-005: blocking calls inside `async def`
		if pf.isInsideAsyncFunc(call) {
			if fnTxt == "time.sleep" || strings.HasPrefix(fnTxt, "requests.") || fnTxt == "urllib.request.urlopen" {
				fix := "Use 'await asyncio.sleep(...)' instead of time.sleep() inside async functions."
				if fnTxt != "time.sleep" {
					fix = "Use an async HTTP client (httpx.AsyncClient or aiohttp) instead of blocking synchronous HTTP calls."
				}
				out = append(out, pf.makeFinding("AOG-PY-005", "Blocking call inside async def",
					model.CategoryConcurrency, model.SeverityCritical, call,
					fmt.Sprintf("Blocking call %s() inside an async function stalls the asyncio event loop.", fnTxt),
					fix))
			}
		}

		// AOG-PY-006: SQLAlchemy / Django ORM / DB query inside a loop (N+1)
		if pf.isInsideLoop(call) && isPyORMQueryCall(fnTxt) {
			out = append(out, pf.makeFinding("AOG-PY-006", "ORM or database query inside a loop (N+1)",
				model.CategoryFramework, model.SeverityMajor, call,
				fmt.Sprintf("Database/ORM query %s() inside a loop triggers N+1 queries.", fnTxt),
				"Batch the lookup outside the loop (select_related / prefetch_related / WHERE id IN (...))."))
		}
	}

	// AOG-PY-002: bare `except:` or `except Exception:` with only `pass` / `...`
	for _, ec := range pf.descendants(root, "except_clause") {
		if isBareExcept(pf, ec) {
			out = append(out, pf.makeFinding("AOG-PY-002", "Bare except or swallowed Exception",
				model.CategoryReliability, model.SeverityCritical, ec,
				"Bare 'except:' catches SystemExit and KeyboardInterrupt and hides bugs.",
				"Catch a specific exception type (e.g. 'except ValueError as exc:') and log or handle it."))
			continue
		}
		if isBroadExceptSwallowed(pf, ec) {
			out = append(out, pf.makeFinding("AOG-PY-002", "Bare except or swallowed Exception",
				model.CategoryReliability, model.SeverityCritical, ec,
				"Broad except block silently swallows exceptions with 'pass' or '...'.",
				"Log the exception with logger.exception(...), re-raise, or narrow and handle it explicitly."))
		}
	}

	// AOG-PY-003: Mutable default arguments in function definitions
	for _, dp := range pf.descendants(root, "default_parameter", "typed_default_parameter") {
		val := pf.childByField(dp, "value")
		if val == nil {
			continue
		}
		valType := pf.nt(val)
		valTxt := strings.TrimSpace(pf.txt(val))
		isMutable := valType == "list" || valType == "dictionary" || valType == "set" ||
			valTxt == "list()" || valTxt == "dict()" || valTxt == "set()"
		if isMutable {
			name := ""
			if nn := pf.childByField(dp, "name"); nn != nil {
				name = strings.TrimSpace(pf.txt(nn))
			}
			out = append(out, pf.makeFinding("AOG-PY-003", "Mutable default argument",
				model.CategoryReliability, model.SeverityCritical, dp,
				fmt.Sprintf("Parameter '%s' uses mutable default value %s, which is shared across calls.", name, valTxt),
				fmt.Sprintf("Default '%s' to None and initialize inside the function ('if %s is None: %s = ...').", name, name, name)))
		}
	}

	return out
}

func isBareExcept(pf *pyFile, ec *gotreesitter.Node) bool {
	// A bare except has only the `block` as a named child (no exception type/as_pattern before `:`).
	header := pf.txt(ec)
	if nl := strings.IndexByte(header, '\n'); nl >= 0 {
		header = header[:nl]
	}
	header = strings.TrimSpace(header)
	return header == "except:" || strings.HasPrefix(header, "except:")
}

func isBroadExceptSwallowed(pf *pyFile, ec *gotreesitter.Node) bool {
	header := pf.txt(ec)
	if nl := strings.IndexByte(header, '\n'); nl >= 0 {
		header = header[:nl]
	}
	if !strings.Contains(header, "Exception") && !strings.Contains(header, "BaseException") {
		return false
	}
	var block *gotreesitter.Node
	for i := 0; i < ec.NamedChildCount(); i++ {
		if pf.nt(ec.NamedChild(i)) == "block" {
			block = ec.NamedChild(i)
			break
		}
	}
	if block == nil {
		return false
	}
	meaningful := 0
	for i := 0; i < block.NamedChildCount(); i++ {
		c := block.NamedChild(i)
		ct := pf.nt(c)
		if ct == "comment" || ct == "pass_statement" {
			continue
		}
		if ct == "expression_statement" && strings.TrimSpace(pf.txt(c)) == "..." {
			continue
		}
		meaningful++
	}
	return meaningful == 0
}

func isPyORMQueryCall(fn string) bool {
	dot := strings.LastIndexByte(fn, '.')
	if dot < 0 {
		return false
	}
	recv := fn[:dot]
	meth := fn[dot+1:]
	if !rePyORMReceiver.MatchString(recv) {
		return false
	}
	switch meth {
	case "query", "execute", "scalar", "scalars", "get", "filter", "filter_by", "all", "first", "count", "exists", "select_related", "raw":
		return true
	}
	return false
}

// --- Performance, AI Debris & Config (AOG-PERF-001/002, AOG-AI-001/003/005, AOG-CFG-003) ---

func (pf *pyFile) checkPerformanceAndAI() []model.Finding {
	if pf.isTest {
		return nil
	}
	var out []model.Finding
	root := pf.tree.Root()
	base := strings.ToLower(filepath.Base(pf.relPath))
	isCLI := base == "cli.py" || base == "main.py" || base == "__main__.py" || base == "manage.py" ||
		strings.Contains("/"+strings.ToLower(pf.relPath)+"/", "/cli/") ||
		strings.Contains("/"+strings.ToLower(pf.relPath)+"/", "/scripts/")

	// AOG-PERF-001: string += inside a loop
	for _, fn := range pf.descendants(root, "function_definition") {
		strVars := make(map[string]uint32)
		for _, assign := range pf.descendants(fn, "assignment") {
			left := pf.childByField(assign, "left")
			right := pf.childByField(assign, "right")
			if left != nil && right != nil && pf.nt(left) == "identifier" && pf.nt(right) == "string" {
				strVars[strings.TrimSpace(pf.txt(left))] = assign.StartByte()
			}
		}
		for _, aug := range pf.descendants(fn, "augmented_assignment") {
			if !pf.isInsideLoop(aug) {
				continue
			}
			op := pf.childByField(aug, "operator")
			if op != nil && strings.TrimSpace(pf.txt(op)) != "+=" {
				continue
			}
			left := pf.childByField(aug, "left")
			if left != nil {
				v := strings.TrimSpace(pf.txt(left))
				if pos, ok := strVars[v]; ok {
					loop := pf.ancestor(aug, "for_statement", "while_statement")
					if loop != nil && pos < loop.StartByte() {
						out = append(out, pf.makeFinding("AOG-PERF-001", "String concatenation in loop",
							model.CategoryPerformance, model.SeverityMajor, aug,
							fmt.Sprintf("String '%s' is concatenated with '+=' inside a loop.", v),
							"Collect chunks in a list and join them once after the loop with ''.join(parts)."))
					}
				}
			}
		}
	}

	// AOG-PERF-002: re.compile(...) inside a loop
	// AOG-AI-001: print(...) in production code
	for _, call := range pf.descendants(root, "call") {
		fn := pf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(pf.txt(fn))
		if fnTxt == "re.compile" && pf.isInsideLoop(call) {
			out = append(out, pf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, call,
				"re.compile() is called inside a loop.",
				"Move re.compile(...) to module scope or outside the loop."))
		}
		if fnTxt == "print" && !isCLI && !isInsideMainGuard(pf, call) {
			out = append(out, pf.makeFinding("AOG-AI-001", "Console output in production code",
				model.CategoryAIDebris, model.SeverityMajor, call,
				"print() writes directly to stdout in production code.",
				"Use Python's logging module (logger.info / logger.debug) instead."))
		}
	}

	// AOG-AI-003: raise NotImplementedError outside @abstractmethod / Protocol, and `# TODO implement`
	for _, r := range pf.descendants(root, "raise_statement") {
		if strings.Contains(pf.txt(r), "NotImplementedError") {
			if isAbstractMethod(pf, r) {
				continue
			}
			out = append(out, pf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityCritical, r,
				"Function raises NotImplementedError stub.",
				"Complete the implementation (or decorate with @abstractmethod if intentionally abstract)."))
		}
	}
	for _, c := range pf.descendants(root, "comment") {
		if rePyTodoImpl.MatchString(pf.txt(c)) {
			out = append(out, pf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityMajor, c,
				"TODO implement comment left in production code.",
				"Complete the implementation before finishing the turn."))
		}
	}

	// AOG-AI-005 & AOG-CFG-003: Placeholder literals & hard-coded hosts
	for _, lit := range pf.descendants(root, "string") {
		if isPyFStringWithInterp(pf, lit) || isDocstring(pf, lit) {
			continue
		}
		val := strings.TrimSpace(unquotePyString(pf.txt(lit)))
		if val == "" {
			continue
		}
		if rePyPlaceholder.MatchString(val) || strings.Contains(strings.ToLower(val), "example.com") {
			out = append(out, pf.makeFinding("AOG-AI-005", "Placeholder literal",
				model.CategoryAIDebris, model.SeverityMajor, lit,
				fmt.Sprintf("Placeholder literal %q left in production code.", val),
				"Replace with a real value from configuration or environment variables."))
		} else if rePyHardHost.MatchString(val) && !strings.Contains(val, "%s") && !strings.Contains(val, "{") {
			out = append(out, pf.makeFinding("AOG-CFG-003", "Hard-coded host",
				model.CategoryConfig, model.SeverityMajor, lit,
				fmt.Sprintf("Hard-coded host or connection URL %q in production code.", val),
				"Read the URL or DSN from environment variables or application settings."))
		}
	}

	return out
}

func isInsideMainGuard(pf *pyFile, n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if pf.nt(p) == "if_statement" {
			cond := pf.childByField(p, "condition")
			if cond != nil && strings.Contains(pf.txt(cond), "__name__") && strings.Contains(pf.txt(cond), "__main__") {
				return true
			}
		}
	}
	return false
}

func isAbstractMethod(pf *pyFile, n *gotreesitter.Node) bool {
	if dd := pf.ancestor(n, "decorated_definition"); dd != nil {
		if strings.Contains(pf.txt(dd), "abstractmethod") {
			return true
		}
	}
	if cls := pf.ancestor(n, "class_definition"); cls != nil {
		if sc := pf.childByField(cls, "superclasses"); sc != nil {
			st := pf.txt(sc)
			if strings.Contains(st, "Protocol") || strings.Contains(st, "ABC") {
				return true
			}
		}
	}
	return false
}

func isDocstring(pf *pyFile, lit *gotreesitter.Node) bool {
	es := lit.Parent()
	if es == nil || pf.nt(es) != "expression_statement" {
		return false
	}
	parent := es.Parent()
	if parent == nil {
		return false
	}
	pt := pf.nt(parent)
	if pt != "module" && pt != "block" {
		return false
	}
	return parent.NamedChildCount() > 0 && parent.NamedChild(0) == es
}
