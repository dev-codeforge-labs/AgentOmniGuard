package csharp

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
	"github.com/odvcencio/gotreesitter"
)

type csFile struct {
	relPath string
	src     string
	lines   []string
	tree    *syntax.ParsedTree
	isTest  bool
	stack   *project.Stack
	cfg     *config.Config
}

func newCSFile(relPath string, content []byte, tree *syntax.ParsedTree, isTest bool, stack *project.Stack, cfg *config.Config) *csFile {
	src := string(content)
	return &csFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		tree:    tree,
		isTest:  isTest,
		stack:   stack,
		cfg:     cfg,
	}
}

func (cf *csFile) nt(n *gotreesitter.Node) string  { return cf.tree.TypeOf(n) }
func (cf *csFile) txt(n *gotreesitter.Node) string { return cf.tree.TextOf(n) }
func (cf *csFile) linesOf(n *gotreesitter.Node) (int, int) {
	return cf.tree.LinesOf(n)
}
func (cf *csFile) childByField(n *gotreesitter.Node, f string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(f, cf.tree.GLang)
}

func (cf *csFile) lineText(line int) string {
	if line < 1 || line > len(cf.lines) {
		return ""
	}
	return strings.TrimSpace(cf.lines[line-1])
}

func (cf *csFile) descendants(root *gotreesitter.Node, types ...string) []*gotreesitter.Node {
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
		if want[cf.nt(n)] {
			out = append(out, n)
		}
		for i := 0; i < n.ChildCount(); i++ {
			walk(n.Child(i))
		}
	}
	walk(root)
	return out
}

func (cf *csFile) ancestor(n *gotreesitter.Node, types ...string) *gotreesitter.Node {
	want := make(map[string]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		if want[cf.nt(p)] {
			return p
		}
	}
	return nil
}

func (cf *csFile) isInsideLoop(n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch cf.nt(p) {
		case "for_statement", "foreach_statement", "while_statement", "do_statement":
			return true
		case "method_declaration", "constructor_declaration", "class_declaration", "local_function_statement":
			return false
		}
	}
	return false
}

func (cf *csFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n *gotreesitter.Node, msg, fix string) model.Finding {
	sl, el := cf.linesOf(n)
	col := 1
	if n != nil {
		col = int(n.StartPoint().Column) + 1
	}
	return cf.makeFindingAt(ruleID, title, cat, sev, sl, col, el, msg, fix)
}

func (cf *csFile) makeFindingAt(ruleID, title string, cat model.Category, sev model.Severity, line, col, endLine int, msg, fix string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "csharp",
		File:        cf.relPath,
		Line:        line,
		Column:      col,
		EndLine:     endLine,
		Message:     msg,
		Remediation: fix,
		Snippet:     cf.lineText(line),
		Fingerprint: change.ComputeFingerprint(ruleID, cf.relPath, msg),
	}
}

func (cf *csFile) hasAttribute(decl *gotreesitter.Node, names ...string) bool {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
		want[n+"Attribute"] = true
	}
	for i := 0; i < decl.ChildCount(); i++ {
		c := decl.Child(i)
		if cf.nt(c) != "attribute_list" {
			continue
		}
		for _, attr := range cf.descendants(c, "attribute") {
			if nn := cf.childByField(attr, "name"); nn != nil {
				raw := strings.TrimSpace(cf.txt(nn))
				if dot := strings.LastIndexByte(raw, '.'); dot >= 0 {
					raw = raw[dot+1:]
				}
				if want[raw] {
					return true
				}
			}
		}
	}
	return false
}

func (cf *csFile) hasModifier(decl *gotreesitter.Node, mod string) bool {
	for i := 0; i < decl.ChildCount(); i++ {
		c := decl.Child(i)
		if cf.nt(c) == "modifier" && strings.TrimSpace(cf.txt(c)) == mod {
			return true
		}
	}
	return false
}

func unquoteCSString(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "@")
	s = strings.TrimPrefix(s, "$")
	s = strings.TrimPrefix(s, "@")
	if strings.HasPrefix(s, `"""`) && strings.HasSuffix(s, `"""`) && len(s) >= 6 {
		return strings.TrimSpace(s[3 : len(s)-3])
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		return s[1 : len(s)-1]
	}
	return s
}

func isCSDynamicString(cf *csFile, n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	switch cf.nt(n) {
	case "interpolated_string_expression":
		return strings.Contains(cf.txt(n), "{")
	case "binary_expression":
		t := cf.txt(n)
		return strings.Contains(t, "+") && !isCSConstConcat(cf, n)
	case "invocation_expression":
		t := cf.txt(n)
		return strings.Contains(t, "string.Format(") || strings.Contains(t, "String.Format(") || strings.Contains(t, "string.Concat(")
	}
	return false
}

func isCSConstConcat(cf *csFile, n *gotreesitter.Node) bool {
	if n == nil {
		return true
	}
	switch cf.nt(n) {
	case "string_literal", "verbatim_string_literal", "raw_string_literal":
		return true
	case "binary_expression":
		l := cf.childByField(n, "left")
		r := cf.childByField(n, "right")
		return isCSConstConcat(cf, l) && isCSConstConcat(cf, r)
	}
	return false
}

// --- Security (AOG-SEC-001, 002, 003, 005, 007, 008, 010, 012, 015) ---

var (
	reCSSQLCall     = regexp.MustCompile(`\b(FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|Query|QueryAsync|QueryFirst|QueryFirstAsync|QuerySingle|Execute|ExecuteAsync)\s*\(`)
	reCSWeakCrypto  = regexp.MustCompile(`\b(MD5\.Create|SHA1\.Create|DES\.Create|TripleDES\.Create|RC2\.Create|new\s+MD5CryptoServiceProvider|new\s+SHA1Managed|CipherMode\.ECB)\b`)
	reCSUnsafeDeser = regexp.MustCompile(`\b(BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|TypeNameHandling\.(All|Auto|Objects|Arrays))\b`)
	reCSTLSBypass   = regexp.MustCompile(`(ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback)\s*=\s*[^;]*=>\s*true|DangerousAcceptAnyServerCertificateValidator`)
	reCSShellProc   = regexp.MustCompile(`(?i)(cmd(\.exe)?|sh|/bin/sh|bash|/bin/bash|powershell(\.exe)?|pwsh)`)
	reCSMoneyName   = regexp.MustCompile(`(?i)(^|_)(amount|price|balance|cost|total|fee|tax|salary|payment|money|subtotal|discount|revenue|profit)`)
	reCSHardHost    = regexp.MustCompile(`(?i)\b(?:https?|ws|wss|redis|amqp|mongodb)://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b|(?i)\bServer\s*=\s*[^;]+;\s*Database\s*=`)
	reCSTodoImpl    = regexp.MustCompile(`(?i)\btodo:?\s*(implement|add|complete|finish|write)\b`)
)

func (cf *csFile) checkSecurity() []model.Finding {
	var out []model.Finding
	out = append(out, cf.sec008HardcodedSecrets()...)
	if cf.isTest {
		return out
	}

	root := cf.tree.Root()

	// AOG-SEC-001: SQL concatenation / interpolation in SqlCommand, FromSqlRaw, ExecuteSqlRaw, Dapper, CommandText
	for _, create := range cf.descendants(root, "object_creation_expression") {
		tn := cf.childByField(create, "type")
		if tn == nil || !strings.HasSuffix(strings.TrimSpace(cf.txt(tn)), "SqlCommand") {
			continue
		}
		args := cf.descendants(cf.childByField(create, "arguments"), "argument")
		if len(args) >= 1 && args[0].NamedChildCount() >= 1 && isCSDynamicString(cf, args[0].NamedChild(0)) {
			out = append(out, cf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
				model.CategorySecurity, model.SeverityBlocker, create,
				"SqlCommand constructed with concatenated or interpolated SQL string.",
				"Use parameterized queries (@param) with cmd.Parameters.AddWithValue / Parameters.Add."))
		}
	}
	for _, assign := range cf.descendants(root, "assignment_expression") {
		left := cf.childByField(assign, "left")
		right := cf.childByField(assign, "right")
		if left != nil && strings.HasSuffix(cf.txt(left), "CommandText") && isCSDynamicString(cf, right) {
			out = append(out, cf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
				model.CategorySecurity, model.SeverityBlocker, assign,
				"CommandText assigned a dynamically concatenated or interpolated SQL string.",
				"Keep CommandText constant with @param placeholders and bind parameters separately."))
		}
	}
	for _, inv := range cf.descendants(root, "invocation_expression") {
		t := cf.txt(inv)
		if !reCSSQLCall.MatchString(t) {
			continue
		}
		fnNode := cf.childByField(inv, "function")
		if fnNode == nil {
			continue
		}
		fnTxt := cf.txt(fnNode)
		isEF := strings.HasSuffix(fnTxt, "FromSqlRaw") || strings.HasSuffix(fnTxt, "ExecuteSqlRaw") || strings.HasSuffix(fnTxt, "ExecuteSqlRawAsync")
		isDapper := strings.Contains(strings.ToLower(fnTxt), "conn.") || strings.Contains(strings.ToLower(fnTxt), "connection.") || strings.Contains(strings.ToLower(fnTxt), "db.")
		if !isEF && !isDapper {
			continue
		}
		args := cf.descendants(cf.childByField(inv, "arguments"), "argument")
		if len(args) >= 1 && args[0].NamedChildCount() >= 1 && isCSDynamicString(cf, args[0].NamedChild(0)) {
			out = append(out, cf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
				model.CategorySecurity, model.SeverityBlocker, inv,
				fmt.Sprintf("SQL passed to %s() is built dynamically by interpolation or concatenation.", fnTxt),
				"Use FromSqlInterpolated / ExecuteSqlInterpolated or Dapper @param bindings."))
		}
	}

	// AOG-SEC-002: Process.Start with shell + dynamic argument
	for _, inv := range cf.descendants(root, "invocation_expression") {
		fn := cf.childByField(inv, "function")
		if fn == nil || !strings.HasSuffix(cf.txt(fn), "Process.Start") {
			continue
		}
		args := cf.descendants(cf.childByField(inv, "arguments"), "argument")
		if len(args) >= 2 && reCSShellProc.MatchString(cf.txt(args[0])) && args[1].NamedChildCount() >= 1 && isCSDynamicString(cf, args[1].NamedChild(0)) {
			out = append(out, cf.makeFinding("AOG-SEC-002", "Command built from variable input",
				model.CategorySecurity, model.SeverityCritical, inv,
				"Process.Start invokes a shell with a dynamically built argument string.",
				"Use ProcessStartInfo with UseShellExecute = false and ArgumentList.Add(...) without a shell."))
		}
	}

	// AOG-SEC-003, AOG-SEC-005, AOG-SEC-007 (high-precision line/AST checks)
	for i, line := range cf.lines {
		ln := i + 1
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") || strings.HasPrefix(trim, "using ") {
			continue
		}
		if m := reCSUnsafeDeser.FindString(line); m != "" {
			out = append(out, cf.makeFindingAt("AOG-SEC-003", "Unsafe deserialization",
				model.CategorySecurity, model.SeverityCritical, ln, 1, ln,
				fmt.Sprintf("Use of unsafe serializer/setting %q allows arbitrary type instantiation.", m),
				"Use System.Text.Json or Newtonsoft.Json with TypeNameHandling.None."))
		}
		if m := reCSWeakCrypto.FindString(line); m != "" {
			out = append(out, cf.makeFindingAt("AOG-SEC-005", "Weak cryptography",
				model.CategorySecurity, model.SeverityCritical, ln, 1, ln,
				fmt.Sprintf("Weak cryptographic algorithm or mode (%s).", m),
				"Use SHA256/SHA512, AesGcm, or Rfc2898DeriveBytes/Argon2 for passwords."))
		}
		if reCSTLSBypass.MatchString(line) {
			out = append(out, cf.makeFindingAt("AOG-SEC-007", "TLS verification disabled",
				model.CategorySecurity, model.SeverityBlocker, ln, 1, ln,
				"TLS server certificate validation is unconditionally bypassed.",
				"Remove the certificate validation bypass and trust the CA via the system certificate store."))
		}
	}

	// AOG-SEC-010: Sensitive data logged via _logger.Log* / Console.Write*
	for _, inv := range cf.descendants(root, "invocation_expression") {
		fn := cf.childByField(inv, "function")
		if fn == nil {
			continue
		}
		fnTxt := cf.txt(fn)
		if !(strings.Contains(fnTxt, ".LogInformation") || strings.Contains(fnTxt, ".LogWarning") ||
			strings.Contains(fnTxt, ".LogError") || strings.Contains(fnTxt, ".LogDebug") ||
			strings.Contains(fnTxt, ".LogTrace") || strings.Contains(fnTxt, "Console.Write")) {
			continue
		}
		for _, id := range cf.descendants(cf.childByField(inv, "arguments"), "identifier") {
			name := cf.txt(id)
			if secrets.NamesSecretHolder(name) {
				out = append(out, cf.makeFinding("AOG-SEC-010", "Sensitive data logged",
					model.CategorySecurity, model.SeverityMajor, inv,
					fmt.Sprintf("Sensitive identifier '%s' is passed to %s().", name, fnTxt),
					"Omit sensitive values from logs or log a redacted placeholder."))
				break
			}
		}
	}

	// AOG-SEC-012: Permissive CORS with credentials
	for _, m := range cf.descendants(root, "method_declaration") {
		mTxt := cf.txt(m)
		if strings.Contains(mTxt, "AllowAnyOrigin()") && strings.Contains(mTxt, "AllowCredentials()") {
			out = append(out, cf.makeFinding("AOG-SEC-012", "Permissive CORS with credentials",
				model.CategorySecurity, model.SeverityCritical, m,
				"ASP.NET Core CORS policy combines AllowAnyOrigin() with AllowCredentials().",
				"Replace AllowAnyOrigin() with WithOrigins(...) listing explicit trusted origins."))
		}
	}

	// AOG-SEC-015: ASP.NET Core controller endpoint missing [Authorize] when siblings have it
	httpAttrs := []string{"HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "Route"}
	authAttrs := []string{"Authorize", "AllowAnonymous"}
	for _, cls := range cf.descendants(root, "class_declaration") {
		if !cf.hasAttribute(cls, "ApiController", "Controller", "Route") {
			continue
		}
		if cf.hasAttribute(cls, authAttrs...) {
			continue
		}
		var actions, unprotected []*gotreesitter.Node
		for _, m := range cf.descendants(cls, "method_declaration") {
			if cf.ancestor(m, "class_declaration") != cls {
				continue
			}
			if !cf.hasAttribute(m, httpAttrs...) {
				continue
			}
			actions = append(actions, m)
			if !cf.hasAttribute(m, authAttrs...) {
				unprotected = append(unprotected, m)
			}
		}
		if len(actions) >= 3 && len(unprotected) == 1 {
			out = append(out, cf.makeFinding("AOG-SEC-015", "Endpoint without authorization where siblings have it",
				model.CategorySecurity, model.SeverityMajor, unprotected[0],
				"Controller action is the only endpoint in this controller without [Authorize] or [AllowAnonymous].",
				"Add [Authorize] (or [AllowAnonymous] if intentionally public)."))
		}
	}

	return out
}

// assignedTo returns the name of the variable or property that gets the literal as its value. In
// config["Auth:Key"] and Environment.GetEnvironmentVariable("API_KEY_2") the literal only names the value.
func (cf *csFile) assignedTo(lit *gotreesitter.Node) string {
	for n := lit.Parent(); n != nil; n = n.Parent() {
		switch cf.nt(n) {
		case "variable_declarator":
			return cf.txt(cf.childByField(n, "name"))
		case "assignment_expression":
			name := cf.txt(cf.childByField(n, "left"))
			return name[strings.LastIndexByte(name, '.')+1:]
		case "argument_list":
			// These turn the text into the value: Encoding.UTF8.GetBytes("..."), new ApiKey("...").
			call := n.Parent()
			fn := cf.txt(cf.childByField(call, "function"))
			if cf.nt(call) != "object_creation_expression" && !strings.HasSuffix(fn, "GetBytes") && !strings.HasSuffix(fn, "FromBase64String") {
				return ""
			}
		case "bracketed_argument_list", "lambda_expression", "initializer_expression", "block":
			return ""
		}
	}
	return ""
}

func (cf *csFile) sec008HardcodedSecrets() []model.Finding {
	sev := model.SeverityBlocker
	if cf.isTest {
		sev = model.SeverityMajor
	}
	var out []model.Finding
	reported := make(map[int]bool)

	for _, lit := range cf.descendants(cf.tree.Root(), "string_literal", "verbatim_string_literal") {
		val := unquoteCSString(cf.txt(lit))
		sl, _ := cf.linesOf(lit)
		if reported[sl] {
			continue
		}
		varName := cf.assignedTo(lit)
		if problem := secrets.InCode(varName, val); problem != "" {
			reported[sl] = true
			out = append(out, cf.makeFinding("AOG-SEC-008", "Hard-coded secret", model.CategorySecret, sev, lit, problem,
				"Load the secret from IConfiguration, User Secrets or a secret manager, and rotate it if it was committed."))
		}
	}
	return out
}

// --- Async, HttpClient & IDisposable (AOG-CS-001..004) ---

func (cf *csFile) checkAsyncAndResources() []model.Finding {
	if cf.isTest {
		return nil
	}
	var out []model.Finding
	root := cf.tree.Root()

	disposableTypes := map[string]bool{
		"FileStream": true, "StreamReader": true, "StreamWriter": true,
		"SqlConnection": true, "SqlCommand": true, "SqlDataReader": true,
		"NpgsqlConnection": true, "MySqlConnection": true, "SqliteConnection": true,
		"TcpClient": true, "Socket": true, "HttpResponseMessage": true,
	}

	for _, m := range cf.descendants(root, "method_declaration") {
		isAsync := cf.hasModifier(m, "async")
		retNode := cf.childByField(m, "returns")
		if retNode == nil {
			retNode = cf.childByField(m, "type")
		}
		retTxt := ""
		if retNode != nil {
			retTxt = strings.TrimSpace(cf.txt(retNode))
		}
		mTxt := cf.txt(m)

		// AOG-CS-001: async void (exempt WinForms/WPF event handlers with EventArgs)
		if isAsync && retTxt == "void" && !strings.Contains(mTxt, "EventArgs") {
			out = append(out, cf.makeFinding("AOG-CS-001", "async void method",
				model.CategoryReliability, model.SeverityCritical, m,
				"async void methods cannot be awaited and crash the process on unhandled exceptions.",
				"Return Task instead of void (async Task)."))
		}

		// AOG-CS-002: Blocking .Result / .Wait() / .GetAwaiter().GetResult()
		for _, ma := range cf.descendants(m, "member_access_expression") {
			nm := cf.childByField(ma, "name")
			if nm == nil {
				continue
			}
			member := cf.txt(nm)
			if member == "Result" {
				// Avoid false positives on ActionResult/IActionResult/Task.FromResult
				parentTxt := ""
				if ma.Parent() != nil {
					parentTxt = cf.txt(ma.Parent())
				}
				if strings.Contains(parentTxt, "Task.FromResult") {
					continue
				}
				out = append(out, cf.makeFinding("AOG-CS-002", "Blocking wait on Task (.Result / .Wait())",
					model.CategoryConcurrency, model.SeverityCritical, ma,
					"Sync-over-async '.Result' blocks the thread and risks deadlocks in ASP.NET/UI contexts.",
					"Make the enclosing method async and 'await' the Task instead."))
			} else if member == "Wait" || member == "GetResult" {
				if inv := ma.Parent(); inv != nil && cf.nt(inv) == "invocation_expression" {
					if member == "Wait" && len(cf.descendants(cf.childByField(inv, "arguments"), "argument")) == 0 {
						out = append(out, cf.makeFinding("AOG-CS-002", "Blocking wait on Task (.Result / .Wait())",
							model.CategoryConcurrency, model.SeverityCritical, inv,
							"Blocking .Wait() on a Task risks thread-pool starvation and deadlocks.",
							"Use 'await' asynchronously instead of .Wait()."))
					} else if member == "GetResult" && strings.Contains(cf.txt(ma), "GetAwaiter()") {
						out = append(out, cf.makeFinding("AOG-CS-002", "Blocking wait on Task (.Result / .Wait())",
							model.CategoryConcurrency, model.SeverityCritical, inv,
							".GetAwaiter().GetResult() blocks synchronously on an async Task.",
							"Propagate async/await instead of blocking synchronously."))
					}
				}
			}
		}

		// AOG-CS-003: new HttpClient() inside a method/loop (socket exhaustion) or without Timeout
		for _, create := range cf.descendants(m, "object_creation_expression") {
			tn := cf.childByField(create, "type")
			if tn == nil || strings.TrimSpace(cf.txt(tn)) != "HttpClient" {
				continue
			}
			inLoop := cf.isInsideLoop(create)
			hasTimeout := strings.Contains(cf.txt(create), "Timeout") || strings.Contains(mTxt, ".Timeout")
			if inLoop || !hasTimeout {
				reason := "new HttpClient() created per call without Timeout (risks socket exhaustion and infinite hangs)."
				if inLoop {
					reason = "new HttpClient() created inside a loop causes socket exhaustion (TIME_WAIT)."
				}
				out = append(out, cf.makeFinding("AOG-CS-003", "HttpClient instantiated per call or without Timeout",
					model.CategoryResilience, model.SeverityCritical, create, reason,
					"Inject IHttpClientFactory (or share a single static/DI HttpClient) and configure Timeout."))
			}
		}

		// AOG-CS-004: IDisposable local created without `using`
		for _, decl := range cf.descendants(m, "local_declaration_statement") {
			declTxt := strings.TrimSpace(cf.txt(decl))
			if strings.HasPrefix(declTxt, "using ") || cf.ancestor(decl, "using_statement") != nil {
				continue
			}
			for _, create := range cf.descendants(decl, "object_creation_expression") {
				tn := cf.childByField(create, "type")
				if tn == nil {
					continue
				}
				st := strings.TrimSpace(cf.txt(tn))
				if dot := strings.LastIndexByte(st, '.'); dot >= 0 {
					st = st[dot+1:]
				}
				if !disposableTypes[st] {
					continue
				}
				// Find declared local variable name
				varName := ""
				if vd := cf.ancestor(create, "variable_declarator"); vd != nil {
					if nn := cf.childByField(vd, "name"); nn != nil {
						varName = cf.txt(nn)
					}
				}
				if varName != "" && (strings.Contains(mTxt, "return "+varName+";") || strings.Contains(mTxt, varName+".Dispose(") || strings.Contains(mTxt, varName+".DisposeAsync(")) {
					continue
				}
				out = append(out, cf.makeFinding("AOG-CS-004", "IDisposable resource not disposed with using",
					model.CategoryReliability, model.SeverityCritical, decl,
					fmt.Sprintf("IDisposable %s '%s' is not wrapped in a 'using' declaration or statement.", st, varName),
					fmt.Sprintf("Prefix the declaration with 'using var %s = new %s(...);'.", varName, st)))
			}
		}
	}
	return out
}

// --- EF Core & Reliability (AOG-CS-005..007, AOG-REL-001, AOG-REL-009) ---

func (cf *csFile) checkEFCoreAndReliability() []model.Finding {
	if cf.isTest {
		return nil
	}
	var out []model.Finding
	root := cf.tree.Root()

	// AOG-REL-001 (empty catch) & AOG-CS-005 (`throw ex;` losing stack trace)
	for _, cc := range cf.descendants(root, "catch_clause") {
		body := cf.childByField(cc, "body")
		if body == nil {
			continue
		}
		stmtCount := 0
		for i := 0; i < body.NamedChildCount(); i++ {
			if cf.nt(body.NamedChild(i)) != "comment" {
				stmtCount++
			}
		}
		if stmtCount == 0 {
			out = append(out, cf.makeFinding("AOG-REL-001", "Exception swallowed",
				model.CategoryReliability, model.SeverityCritical, cc,
				"Empty catch block silently swallows the exception.",
				"Rethrow, log the exception with ILogger.LogError(ex, ...), or handle it explicitly."))
			continue
		}
		// Extract caught variable name from catch_declaration `(Exception ex)`
		excVar := ""
		for _, cd := range cf.descendants(cc, "catch_declaration") {
			if nn := cf.childByField(cd, "name"); nn != nil {
				excVar = cf.txt(nn)
			}
		}
		if excVar != "" {
			for _, thr := range cf.descendants(body, "throw_statement") {
				if cf.ancestor(thr, "catch_clause") != cc {
					continue
				}
				if strings.TrimSpace(cf.txt(thr)) == "throw "+excVar+";" {
					out = append(out, cf.makeFinding("AOG-CS-005", "throw ex resets original stack trace",
						model.CategoryReliability, model.SeverityMajor, thr,
						fmt.Sprintf("'throw %s;' resets the original exception stack trace.", excVar),
						"Use bare 'throw;' to rethrow while preserving the original stack trace."))
				}
			}
		}
	}

	// AOG-REL-009: double / float used for monetary fields/locals/params (C# has decimal!)
	for _, decl := range cf.descendants(root, "field_declaration", "local_declaration_statement", "property_declaration", "parameter") {
		t := cf.txt(decl)
		if !regexp.MustCompile(`\b(double|float|Double|Single)\b`).MatchString(t) {
			continue
		}
		for _, id := range cf.descendants(decl, "identifier") {
			if reCSMoneyName.MatchString(cf.txt(id)) {
				out = append(out, cf.makeFinding("AOG-REL-009", "Floating point for money",
					model.CategoryReliability, model.SeverityMajor, decl,
					fmt.Sprintf("Monetary variable '%s' uses binary floating-point instead of decimal.", cf.txt(id)),
					"Use C#'s exact 'decimal' type for monetary amounts."))
				break
			}
		}
	}

	// AOG-CS-006 (EF Core N+1 in loop) & AOG-CS-007 (ToList().Where(...) in-memory filtering)
	efQueryMethods := map[string]bool{
		"Find": true, "FindAsync": true, "First": true, "FirstAsync": true,
		"FirstOrDefault": true, "FirstOrDefaultAsync": true, "Single": true, "SingleAsync": true,
		"SingleOrDefault": true, "SingleOrDefaultAsync": true, "ToList": true, "ToListAsync": true,
		"Any": true, "AnyAsync": true, "Count": true, "CountAsync": true, "SaveChanges": true, "SaveChangesAsync": true,
	}
	reEFRec := regexp.MustCompile(`(?i)(_?db|_?context|_?dbContext|repository|repo)\b`)

	for _, inv := range cf.descendants(root, "invocation_expression") {
		invTxt := cf.txt(inv)
		// AOG-CS-007: .ToList().Where( or .AsEnumerable().Where(
		if strings.Contains(invTxt, ".ToList().Where(") || strings.Contains(invTxt, ".AsEnumerable().Where(") ||
			strings.Contains(invTxt, ".ToArray().Where(") {
			out = append(out, cf.makeFinding("AOG-CS-007", "EF Core ToList() before Where() filters in memory",
				model.CategoryFramework, model.SeverityMajor, inv,
				"Materializing with ToList()/AsEnumerable() before Where() fetches the entire table into memory.",
				"Apply .Where(...) on the IQueryable before calling .ToList() / .ToListAsync()."))
		}
		// AOG-CS-006: EF Core / repository query inside a loop
		if cf.isInsideLoop(inv) {
			fn := cf.childByField(inv, "function")
			if fn != nil && cf.nt(fn) == "member_access_expression" {
				if nm := cf.childByField(fn, "name"); nm != nil && efQueryMethods[cf.txt(nm)] {
					if reEFRec.MatchString(cf.txt(fn)) {
						out = append(out, cf.makeFinding("AOG-CS-006", "EF Core query inside a loop (N+1)",
							model.CategoryFramework, model.SeverityMajor, inv,
							fmt.Sprintf("EF Core/repository call '%s()' inside a loop triggers N+1 database queries.", cf.txt(nm)),
							"Fetch all required entities in a single query before the loop (.Where(x => ids.Contains(x.Id)) or .Include(...))."))
					}
				}
			}
		}
	}

	return out
}

// --- Performance, AI Debris & Config (AOG-PERF-001/002, AOG-AI-001/003/005, AOG-CFG-003) ---

func (cf *csFile) checkPerformanceAndAI() []model.Finding {
	if cf.isTest {
		return nil
	}
	var out []model.Finding
	root := cf.tree.Root()
	isCLI := strings.Contains("/"+strings.ToLower(cf.relPath)+"/", "/cli/") || strings.EqualFold(filepath.Base(cf.relPath), "Program.cs")

	// AOG-PERF-001: string += inside a loop
	for _, m := range cf.descendants(root, "method_declaration") {
		strVars := make(map[string]uint32)
		for _, lds := range cf.descendants(m, "local_declaration_statement") {
			t := strings.TrimSpace(cf.txt(lds))
			if strings.HasPrefix(t, "string ") || strings.HasPrefix(t, "String ") {
				for _, vd := range cf.descendants(lds, "variable_declarator") {
					if nn := cf.childByField(vd, "name"); nn != nil {
						strVars[cf.txt(nn)] = lds.StartByte()
					}
				}
			}
		}
		for _, assign := range cf.descendants(m, "assignment_expression") {
			if !cf.isInsideLoop(assign) {
				continue
			}
			if !strings.Contains(cf.txt(assign), "+=") {
				continue
			}
			left := cf.childByField(assign, "left")
			if left != nil {
				if pos, ok := strVars[strings.TrimSpace(cf.txt(left))]; ok {
					loop := cf.ancestor(assign, "for_statement", "foreach_statement", "while_statement", "do_statement")
					if loop != nil && pos < loop.StartByte() {
						out = append(out, cf.makeFinding("AOG-PERF-001", "String concatenation in loop",
							model.CategoryPerformance, model.SeverityMajor, assign,
							fmt.Sprintf("String '%s' is concatenated with '+=' inside a loop.", cf.txt(left)),
							"Use StringBuilder before the loop and Append() inside."))
					}
				}
			}
		}
	}

	// AOG-PERF-002: new Regex(...) or Regex.Match/IsMatch inside a loop
	for _, create := range cf.descendants(root, "object_creation_expression") {
		if !cf.isInsideLoop(create) {
			continue
		}
		if tn := cf.childByField(create, "type"); tn != nil && strings.TrimSpace(cf.txt(tn)) == "Regex" {
			out = append(out, cf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
				model.CategoryPerformance, model.SeverityMajor, create,
				"new Regex() instantiated inside a loop.",
				"Move Regex to a static readonly field (or [GeneratedRegex]) outside the loop."))
		}
	}

	// AOG-AI-001: Console.WriteLine / Console.Write outside Main/Program.cs
	if !isCLI {
		for _, inv := range cf.descendants(root, "invocation_expression") {
			if fn := cf.childByField(inv, "function"); fn != nil {
				ft := cf.txt(fn)
				if ft == "Console.WriteLine" || ft == "Console.Write" || ft == "Console.Error.WriteLine" {
					if m := cf.ancestor(inv, "method_declaration"); m != nil {
						if mn := cf.childByField(m, "name"); mn != nil && cf.txt(mn) == "Main" {
							continue
						}
					}
					out = append(out, cf.makeFinding("AOG-AI-001", "Console output in production code",
						model.CategoryAIDebris, model.SeverityMajor, inv,
						fmt.Sprintf("%s() writes directly to stdout/stderr in production code.", ft),
						"Log through Microsoft.Extensions.Logging.ILogger<T>."))
				}
			}
		}
	}

	// AOG-AI-003: throw new NotImplementedException() & // TODO implement
	for _, thr := range cf.descendants(root, "throw_statement", "throw_expression") {
		if strings.Contains(cf.txt(thr), "NotImplementedException") {
			out = append(out, cf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityCritical, thr,
				"Method throws NotImplementedException stub.",
				"Implement the method completely before finishing the turn."))
		}
	}
	for _, c := range cf.descendants(root, "comment") {
		if reCSTodoImpl.MatchString(cf.txt(c)) {
			out = append(out, cf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityMajor, c,
				"TODO implement comment left in production code.",
				"Complete the implementation before finishing the turn."))
		}
	}

	// AOG-AI-005 & AOG-CFG-003: Placeholder literals & hard-coded hosts
	for _, lit := range cf.descendants(root, "string_literal", "verbatim_string_literal") {
		if cf.ancestor(lit, "attribute") != nil {
			continue
		}
		val := strings.TrimSpace(unquoteCSString(cf.txt(lit)))
		if val == "" {
			continue
		}
		if lang.IsPlaceholderLiteral(val) {
			out = append(out, cf.makeFinding("AOG-AI-005", "Placeholder literal",
				model.CategoryAIDebris, model.SeverityMajor, lit,
				fmt.Sprintf("Placeholder literal %q left in production code.", val),
				"Replace with a real value from IConfiguration."))
		} else if reCSHardHost.MatchString(val) && !strings.Contains(val, "{0}") {
			out = append(out, cf.makeFinding("AOG-CFG-003", "Hard-coded host",
				model.CategoryConfig, model.SeverityMajor, lit,
				fmt.Sprintf("Hard-coded host or connection string %q in production code.", val),
				"Read the URL or connection string from IConfiguration / appsettings.json."))
		}
	}

	return out
}
