package rust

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

type rustFile struct {
	relPath string
	src     string
	lines   []string
	tree    *syntax.ParsedTree
	isTest  bool
	stack   *project.Stack
	cfg     *config.Config
}

func newRustFile(relPath string, content []byte, tree *syntax.ParsedTree, isTest bool, stack *project.Stack, cfg *config.Config) *rustFile {
	src := string(content)
	return &rustFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		tree:    tree,
		isTest:  isTest,
		stack:   stack,
		cfg:     cfg,
	}
}

func (rf *rustFile) nt(n *gotreesitter.Node) string  { return rf.tree.TypeOf(n) }
func (rf *rustFile) txt(n *gotreesitter.Node) string { return rf.tree.TextOf(n) }
func (rf *rustFile) linesOf(n *gotreesitter.Node) (int, int) {
	return rf.tree.LinesOf(n)
}
func (rf *rustFile) childByField(n *gotreesitter.Node, f string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(f, rf.tree.GLang)
}

func (rf *rustFile) lineText(line int) string {
	if line < 1 || line > len(rf.lines) {
		return ""
	}
	return strings.TrimSpace(rf.lines[line-1])
}

func (rf *rustFile) descendants(root *gotreesitter.Node, types ...string) []*gotreesitter.Node {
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

func (rf *rustFile) ancestor(n *gotreesitter.Node, types ...string) *gotreesitter.Node {
	want := make(map[string]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		if want[rf.nt(p)] {
			return p
		}
	}
	return nil
}

// precedingAttributes returns all consecutive `attribute_item` siblings immediately before item.
func (rf *rustFile) precedingAttributes(item *gotreesitter.Node) []string {
	if item == nil || item.Parent() == nil {
		return nil
	}
	parent := item.Parent()
	idx := -1
	for i := 0; i < parent.NamedChildCount(); i++ {
		if parent.NamedChild(i) == item {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return nil
	}
	var attrs []string
	for i := idx - 1; i >= 0; i-- {
		sib := parent.NamedChild(i)
		t := rf.nt(sib)
		if t == "attribute_item" {
			attrs = append(attrs, rf.txt(sib))
		} else if t == "line_comment" || t == "block_comment" {
			continue
		} else {
			break
		}
	}
	return attrs
}

func (rf *rustFile) hasAttrMatching(item *gotreesitter.Node, re *regexp.Regexp) bool {
	for _, a := range rf.precedingAttributes(item) {
		if re.MatchString(a) {
			return true
		}
	}
	return false
}

var (
	reCfgTestAttr = regexp.MustCompile(`#\[\s*cfg\s*\(\s*test\s*\)\s*\]`)
	reTestAttr    = regexp.MustCompile(`#\[\s*(?:[A-Za-z0-9_]+::)*test(?:\s*\([^\)]*\))?\s*\]`)
	reIgnoreAttr  = regexp.MustCompile(`#\[\s*ignore(?:\s*=\s*"[^"]*")?\s*\]`)
)

// isInTestCode reports whether n is in a test file, inside a #[cfg(test)] module/item, or inside a #[test] fn.
func (rf *rustFile) isInTestCode(n *gotreesitter.Node) bool {
	if rf.isTest {
		return true
	}
	for p := n; p != nil; p = p.Parent() {
		t := rf.nt(p)
		if t == "mod_item" && rf.hasAttrMatching(p, reCfgTestAttr) {
			return true
		}
		if t == "function_item" && (rf.hasAttrMatching(p, reTestAttr) || rf.hasAttrMatching(p, reCfgTestAttr)) {
			return true
		}
	}
	return false
}

func (rf *rustFile) isInsideLoop(n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch rf.nt(p) {
		case "for_expression", "while_expression", "loop_expression":
			return true
		case "function_item", "closure_expression":
			return false
		}
	}
	return false
}

func (rf *rustFile) isInsideAsyncFn(n *gotreesitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if rf.nt(p) == "function_item" {
			return isAsyncFn(rf, p)
		}
	}
	return false
}

func isAsyncFn(rf *rustFile, fn *gotreesitter.Node) bool {
	if fn == nil {
		return false
	}
	for i := 0; i < fn.ChildCount(); i++ {
		c := fn.Child(i)
		if rf.nt(c) == "function_modifiers" && strings.Contains(rf.txt(c), "async") {
			return true
		}
		if rf.nt(c) == "async" {
			return true
		}
	}
	head := rf.txt(fn)
	if nl := strings.IndexByte(head, '{'); nl >= 0 {
		head = head[:nl]
	}
	return strings.Contains(head, "async fn ")
}

func (rf *rustFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n *gotreesitter.Node, msg, fix string) model.Finding {
	sl, el := rf.linesOf(n)
	col := 1
	if n != nil {
		col = int(n.StartPoint().Column) + 1
	}
	return rf.makeFindingAt(ruleID, title, cat, sev, sl, col, el, msg, fix)
}

func (rf *rustFile) makeFindingAt(ruleID, title string, cat model.Category, sev model.Severity, line, col, endLine int, msg, fix string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "rust",
		File:        rf.relPath,
		Line:        line,
		Column:      col,
		EndLine:     endLine,
		Message:     msg,
		Remediation: fix,
		Snippet:     rf.lineText(line),
		Fingerprint: change.ComputeFingerprint(ruleID, rf.relPath, msg),
	}
}

func unquoteRustString(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "b")
	if strings.HasPrefix(s, "r") {
		rest := s[1:]
		hashes := 0
		for hashes < len(rest) && rest[hashes] == '#' {
			hashes++
		}
		if hashes < len(rest) && rest[hashes] == '"' {
			inner := rest[hashes+1:]
			suffix := `"` + strings.Repeat("#", hashes)
			if strings.HasSuffix(inner, suffix) {
				return inner[:len(inner)-len(suffix)]
			}
		}
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		return s[1 : len(s)-1]
	}
	return s
}

// --- Security Rules (AOG-SEC-001, 002, 005, 007, 008, 010) ---

var (
	reRsSQLKeyword  = regexp.MustCompile(`(?i)\b(select|insert|update|delete|drop|alter|create|merge|with)\b`)
	reRsSQLCall     = regexp.MustCompile(`(?:sqlx::query(?:_as|_scalar)?|diesel::sql_query|\.execute|\.query|\.query_one|\.query_opt|\.query_row)$`)
	reRsWeakCrypto  = regexp.MustCompile(`\b(Md5::new|md5::compute|Sha1::new|sha1::Sha1|Des::new)\b`)
	reRsShellBin    = regexp.MustCompile(`(?i)"(?:sh|/bin/sh|bash|/bin/bash|cmd|cmd\.exe|powershell|pwsh)"`)
	reRsPlaceholder = regexp.MustCompile(`(?i)^(todo|fixme|changeme|lorem ipsum.*|foo|bar|your-api-key|xxx)$`)
	reRsHardHost    = regexp.MustCompile(`(?i)\b(?:https?|ws|wss|redis|amqp|mongodb|postgres|postgresql|mysql)://(?:[^@\s]+@)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`)
	reRsTodoImpl    = regexp.MustCompile(`(?i)//\s*todo:?\s*(implement|add|complete|finish|write)\b`)
)

func (rf *rustFile) checkSecurity() []model.Finding {
	var out []model.Finding
	out = append(out, rf.sec008HardcodedSecrets()...)

	root := rf.tree.Root()

	// Track local variables bound to format!("SELECT ... {}")
	dynSQLVars := make(map[string]bool)
	for _, ld := range rf.descendants(root, "let_declaration") {
		if rf.isInTestCode(ld) {
			continue
		}
		pat := rf.childByField(ld, "pattern")
		val := rf.childByField(ld, "value")
		if pat != nil && val != nil {
			vt := rf.txt(val)
			if strings.Contains(vt, "format!(") && reRsSQLKeyword.MatchString(vt) {
				name := strings.TrimSpace(strings.TrimPrefix(rf.txt(pat), "mut "))
				if name != "" {
					dynSQLVars[name] = true
				}
			}
		}
	}

	for _, call := range rf.descendants(root, "call_expression") {
		if rf.isInTestCode(call) {
			continue
		}
		fn := rf.childByField(call, "function")
		args := rf.childByField(call, "arguments")
		if fn == nil || args == nil {
			continue
		}
		fnTxt := strings.TrimSpace(rf.txt(fn))
		argsTxt := rf.txt(args)

		// AOG-SEC-001: Dynamic SQL via format!() passed to sqlx/diesel/postgres/rusqlite execute/query
		if reRsSQLCall.MatchString(fnTxt) {
			isDyn := strings.Contains(argsTxt, "format!(") && reRsSQLKeyword.MatchString(argsTxt)
			if !isDyn && args.NamedChildCount() >= 1 {
				firstArg := strings.TrimSpace(strings.TrimPrefix(rf.txt(args.NamedChild(0)), "&"))
				if dynSQLVars[firstArg] {
					isDyn = true
				}
			}
			if isDyn {
				out = append(out, rf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
					model.CategorySecurity, model.SeverityBlocker, call,
					fmt.Sprintf("SQL passed to %s() is built dynamically with format!().", fnTxt),
					"Use bind parameters (sqlx::query(\"SELECT ... WHERE id = $1\").bind(id) or rusqlite params![])."))
			}
		}

		// AOG-SEC-002: Command::new("sh") with dynamic format! or variable command arg
		if strings.HasSuffix(fnTxt, "Command::new") && reRsShellBin.MatchString(argsTxt) {
			// Look at the enclosing statement/expression chain for `.arg(...)`
			stmtTxt := rf.txt(call)
			if stmt := rf.ancestor(call, "let_declaration", "expression_statement", "return_expression"); stmt != nil {
				stmtTxt = rf.txt(stmt)
			}
			if strings.Contains(stmtTxt, "format!(") || (strings.Contains(stmtTxt, ".arg(") && !strings.Contains(stmtTxt, `.arg("-c").arg("`)) {
				out = append(out, rf.makeFinding("AOG-SEC-002", "Command built from variable input",
					model.CategorySecurity, model.SeverityCritical, call,
					"Command::new invokes a shell with a dynamically built command string.",
					"Invoke the target executable directly with Command::new(bin).arg(a).arg(b) instead of spawning a shell."))
			}
		}

		// AOG-SEC-007: TLS verification disabled in reqwest / native-tls
		if strings.HasSuffix(fnTxt, ".danger_accept_invalid_certs") || strings.HasSuffix(fnTxt, ".danger_accept_invalid_hostnames") {
			if strings.Contains(argsTxt, "true") {
				out = append(out, rf.makeFinding("AOG-SEC-007", "TLS verification disabled",
					model.CategorySecurity, model.SeverityBlocker, call,
					fmt.Sprintf("%s(true) disables TLS certificate/hostname verification.", fnTxt),
					"Remove danger_accept_invalid_certs(true) and add the CA certificate via add_root_certificate()."))
			}
		}
	}

	// AOG-SEC-005: Weak cryptography (Md5 / Sha1 / Des)
	for i, line := range rf.lines {
		ln := i + 1
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "use ") {
			continue
		}
		if m := reRsWeakCrypto.FindString(line); m != "" {
			if !rf.isTest {
				out = append(out, rf.makeFindingAt("AOG-SEC-005", "Weak cryptography",
					model.CategorySecurity, model.SeverityCritical, ln, 1, ln,
					fmt.Sprintf("Weak cryptographic algorithm (%s).", m),
					"Use Sha256 / Sha512 / Blake3 or Argon2 for password hashing."))
			}
		}
	}

	// AOG-SEC-010: Sensitive identifier logged via tracing::* / log::* macros
	for _, mac := range rf.descendants(root, "macro_invocation") {
		if rf.isInTestCode(mac) {
			continue
		}
		mn := rf.childByField(mac, "macro")
		if mn == nil {
			continue
		}
		mTxt := strings.TrimSpace(rf.txt(mn))
		if !isRustLogMacro(mTxt) {
			continue
		}
		for _, id := range rf.descendants(mac, "identifier") {
			name := strings.TrimSpace(rf.txt(id))
			if name == mTxt {
				continue
			}
			if secrets.LooksLikeSecretName(name) {
				out = append(out, rf.makeFinding("AOG-SEC-010", "Sensitive data logged",
					model.CategorySecurity, model.SeverityMajor, mac,
					fmt.Sprintf("Sensitive identifier '%s' is passed to %s!().", name, mTxt),
					"Omit sensitive values from log/tracing events or redact them."))
				break
			}
		}
	}

	return out
}

func isRustLogMacro(m string) bool {
	if idx := strings.LastIndex(m, "::"); idx >= 0 {
		prefix := m[:idx]
		name := m[idx+2:]
		if prefix == "log" || prefix == "tracing" {
			switch name {
			case "trace", "debug", "info", "warn", "error":
				return true
			}
		}
	}
	return false
}

func (rf *rustFile) sec008HardcodedSecrets() []model.Finding {
	var out []model.Finding
	reported := make(map[int]bool)

	for _, lit := range rf.descendants(rf.tree.Root(), "string_literal", "raw_string_literal") {
		val := unquoteRustString(rf.txt(lit))
		if val == "" {
			continue
		}
		sl, _ := rf.linesOf(lit)
		if reported[sl] {
			continue
		}
		sev := model.SeverityBlocker
		if rf.isInTestCode(lit) {
			sev = model.SeverityMajor
		}
		if formats := secrets.FindKnownFormats(val); len(formats) > 0 {
			reported[sl] = true
			out = append(out, rf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, lit,
				fmt.Sprintf("String literal contains a %s.", formats[0].Kind),
				"Load the secret from environment variables (std::env::var) or a secret manager and rotate it if committed."))
			continue
		}
		var varName string
		if ld := rf.ancestor(lit, "let_declaration"); ld != nil {
			if p := rf.childByField(ld, "pattern"); p != nil {
				varName = strings.TrimSpace(strings.TrimPrefix(rf.txt(p), "mut "))
			}
		} else if ci := rf.ancestor(lit, "const_item", "static_item"); ci != nil {
			if n := rf.childByField(ci, "name"); n != nil {
				varName = strings.TrimSpace(rf.txt(n))
			}
		}
		if varName != "" && secrets.IsHardcodedSecret(varName, val) {
			reported[sl] = true
			out = append(out, rf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, lit,
				fmt.Sprintf("Hard-coded secret literal bound to '%s'.", varName),
				"Load credentials from std::env::var or a secret manager instead of hard-coding them."))
		}
	}
	return out
}

// --- Rust Safety, Async & Resilience (AOG-RS-001..005) ---

func (rf *rustFile) checkRustSafetyAndAsync() []model.Finding {
	var out []model.Finding
	root := rf.tree.Root()
	isMainFile := strings.EqualFold(filepath.Base(rf.relPath), "main.rs") || strings.EqualFold(filepath.Base(rf.relPath), "build.rs")

	// AOG-RS-001: .unwrap() / .expect(...) in production code (outside #[cfg(test)], #[test], and fn main())
	// AOG-RS-004: blocking calls inside async fn
	// AOG-RS-005: reqwest client without timeout
	for _, call := range rf.descendants(root, "call_expression") {
		if rf.isInTestCode(call) {
			continue
		}
		fn := rf.childByField(call, "function")
		if fn == nil {
			continue
		}
		fnTxt := strings.TrimSpace(rf.txt(fn))

		// AOG-RS-001: .unwrap() / .expect(...)
		if rf.nt(fn) == "field_expression" {
			field := rf.childByField(fn, "field")
			if field != nil {
				m := strings.TrimSpace(rf.txt(field))
				if m == "unwrap" || m == "expect" {
					// Exempt fn main() in main.rs/build.rs
					inMainFn := false
					if fnItem := rf.ancestor(call, "function_item"); fnItem != nil {
						if nn := rf.childByField(fnItem, "name"); nn != nil && strings.TrimSpace(rf.txt(nn)) == "main" && isMainFile {
							inMainFn = true
						}
					}
					if !inMainFn {
						out = append(out, rf.makeFinding("AOG-RS-001", ".unwrap() or .expect() in production code",
							model.CategoryReliability, model.SeverityCritical, call,
							fmt.Sprintf(".%s() panics and crashes the thread/process on Err or None.", m),
							"Propagate errors with '?' or handle None/Err explicitly with match / unwrap_or_else."))
					}
				}
			}
		}

		// AOG-RS-004: Blocking calls inside async fn
		if rf.isInsideAsyncFn(call) {
			if isRustBlockingCall(fnTxt) {
				out = append(out, rf.makeFinding("AOG-RS-004", "Blocking call inside async fn",
					model.CategoryConcurrency, model.SeverityCritical, call,
					fmt.Sprintf("Blocking call %s() inside an async fn stalls the async executor worker thread.", fnTxt),
					"Use the async equivalent (tokio::time::sleep, tokio::fs, async reqwest::Client) or tokio::task::spawn_blocking."))
			}
		}

		// AOG-RS-005: reqwest::Client::new() / reqwest::get() / reqwest::Client::builder() without timeout
		if fnTxt == "reqwest::Client::new" || fnTxt == "reqwest::get" || fnTxt == "reqwest::blocking::Client::new" || fnTxt == "reqwest::blocking::get" {
			out = append(out, rf.makeFinding("AOG-RS-005", "reqwest HTTP client without timeout",
				model.CategoryResilience, model.SeverityCritical, call,
				fmt.Sprintf("%s() has no default request timeout and can hang indefinitely.", fnTxt),
				"Build a shared client with reqwest::Client::builder().timeout(Duration::from_secs(10)).build()."))
		} else if fnTxt == "reqwest::Client::builder" || fnTxt == "reqwest::blocking::Client::builder" {
			chainTxt := rf.txt(call)
			if stmt := rf.ancestor(call, "let_declaration", "expression_statement", "return_expression"); stmt != nil {
				chainTxt = rf.txt(stmt)
			}
			if !strings.Contains(chainTxt, ".timeout(") && !strings.Contains(chainTxt, ".connect_timeout(") {
				out = append(out, rf.makeFinding("AOG-RS-005", "reqwest HTTP client without timeout",
					model.CategoryResilience, model.SeverityCritical, call,
					"reqwest::Client::builder() does not configure .timeout(...) or .connect_timeout(...).",
					"Chain .timeout(Duration::from_secs(10)) on the reqwest ClientBuilder."))
			}
		}
	}

	// AOG-RS-002: unsafe block without a preceding `// SAFETY:` comment
	for _, ub := range rf.descendants(root, "unsafe_block") {
		if rf.isInTestCode(ub) {
			continue
		}
		sl, _ := rf.linesOf(ub)
		hasSafety := false
		startCheck := sl - 4
		if startCheck < 1 {
			startCheck = 1
		}
		for ln := startCheck; ln <= sl; ln++ {
			if strings.Contains(strings.ToUpper(rf.lineText(ln)), "SAFETY:") {
				hasSafety = true
				break
			}
		}
		if !hasSafety && strings.Contains(strings.ToUpper(rf.txt(ub)), "SAFETY:") {
			hasSafety = true
		}
		if !hasSafety {
			out = append(out, rf.makeFinding("AOG-RS-002", "unsafe block without SAFETY comment",
				model.CategorySecurity, model.SeverityCritical, ub,
				"unsafe block lacks a '// SAFETY:' comment justifying its invariants.",
				"Eliminate unsafe if safe Rust suffices, or document the invariants in a '// SAFETY: ...' comment right above the block."))
		}
	}

	// AOG-RS-003: std::sync::Mutex / RwLock guard held across `.await` in an async fn
	for _, fnItem := range rf.descendants(root, "function_item") {
		if rf.isInTestCode(fnItem) || !isAsyncFn(rf, fnItem) {
			continue
		}
		body := rf.childByField(fnItem, "body")
		if body == nil {
			continue
		}
		// Skip if the file clearly imports tokio::sync::Mutex and not std::sync
		usesTokioMutexOnly := strings.Contains(rf.src, "tokio::sync::") && !strings.Contains(rf.src, "std::sync::")
		if usesTokioMutexOnly {
			continue
		}
		out = append(out, rf.checkMutexAcrossAwait(body)...)
	}

	return out
}

func (rf *rustFile) checkMutexAcrossAwait(block *gotreesitter.Node) []model.Finding {
	var out []model.Finding
	// Check each block/scope where a `let guard = x.lock()...;` is followed by an `.await` before `drop(guard)`
	for _, b := range append([]*gotreesitter.Node{block}, rf.descendants(block, "block")...) {
		heldGuard := ""
		var guardNode *gotreesitter.Node
		for i := 0; i < b.NamedChildCount(); i++ {
			stmt := b.NamedChild(i)
			sTxt := rf.txt(stmt)
			if rf.nt(stmt) == "let_declaration" {
				val := rf.childByField(stmt, "value")
				if val != nil {
					vt := rf.txt(val)
					// Exclude async .lock().await (tokio/futures Mutex)
					if (strings.Contains(vt, ".lock()") || strings.Contains(vt, ".read()") || strings.Contains(vt, ".write()")) && !strings.Contains(vt, ".await") {
						if pat := rf.childByField(stmt, "pattern"); pat != nil {
							heldGuard = strings.TrimSpace(strings.TrimPrefix(rf.txt(pat), "mut "))
							guardNode = stmt
						}
					}
				}
				continue
			}
			if heldGuard != "" {
				if strings.Contains(sTxt, "drop("+heldGuard+")") {
					heldGuard = ""
					guardNode = nil
					continue
				}
				if len(rf.descendants(stmt, "await_expression")) > 0 {
					out = append(out, rf.makeFinding("AOG-RS-003", "std::sync lock guard held across .await",
						model.CategoryConcurrency, model.SeverityCritical, guardNode,
						fmt.Sprintf("Lock guard '%s' is held across an .await point, risking deadlocks and Send errors.", heldGuard),
						"Drop the std::sync guard before .await (scope it in { ... } or call drop(guard)), or use tokio::sync::Mutex."))
					heldGuard = ""
					guardNode = nil
				}
			}
		}
	}
	return out
}

func isRustBlockingCall(fn string) bool {
	switch fn {
	case "std::thread::sleep", "thread::sleep",
		"std::fs::read", "std::fs::read_to_string", "std::fs::write", "std::fs::File::open", "std::fs::File::create",
		"fs::read", "fs::read_to_string", "fs::write", "File::open", "File::create":
		return true
	}
	return strings.HasPrefix(fn, "reqwest::blocking::")
}

// --- Performance, AI Debris & Config (AOG-PERF-002, AOG-AI-001/003/005, AOG-CFG-003) ---

func (rf *rustFile) checkPerformanceAndAI() []model.Finding {
	var out []model.Finding
	root := rf.tree.Root()
	lowPath := strings.ToLower(rf.relPath)
	base := strings.ToLower(filepath.Base(rf.relPath))
	isCLI := base == "main.rs" || base == "build.rs" ||
		strings.Contains("/"+lowPath+"/", "/bin/") ||
		strings.Contains("/"+lowPath+"/", "/cli/") ||
		strings.Contains("/"+lowPath+"/", "/examples/")

	// AOG-PERF-002: Regex::new(...) inside a loop
	for _, call := range rf.descendants(root, "call_expression") {
		if rf.isInTestCode(call) || !rf.isInsideLoop(call) {
			continue
		}
		if fn := rf.childByField(call, "function"); fn != nil {
			ft := strings.TrimSpace(rf.txt(fn))
			if ft == "Regex::new" || ft == "regex::Regex::new" {
				out = append(out, rf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
					model.CategoryPerformance, model.SeverityMajor, call,
					"Regex::new() compiled on every loop iteration.",
					"Hoist the compiled Regex into a std::sync::LazyLock / OnceLock outside the loop."))
			}
		}
	}

	// AOG-AI-001 (println!/eprintln!/dbg!) & AOG-AI-003 (todo!/unimplemented!)
	for _, mac := range rf.descendants(root, "macro_invocation") {
		if rf.isInTestCode(mac) {
			continue
		}
		mn := rf.childByField(mac, "macro")
		if mn == nil {
			continue
		}
		mTxt := strings.TrimSpace(rf.txt(mn))
		switch mTxt {
		case "dbg":
			out = append(out, rf.makeFinding("AOG-AI-001", "Console output in production code",
				model.CategoryAIDebris, model.SeverityMajor, mac,
				"dbg!() debug macro left in production code.",
				"Remove dbg!() or replace with tracing::debug! / log::debug!."))
		case "println", "eprintln", "print":
			if !isCLI {
				out = append(out, rf.makeFinding("AOG-AI-001", "Console output in production code",
					model.CategoryAIDebris, model.SeverityMajor, mac,
					fmt.Sprintf("%s!() writes directly to stdout/stderr in library/service code.", mTxt),
					"Use tracing or log macros instead of println!/eprintln!."))
			}
		case "todo", "unimplemented":
			out = append(out, rf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityCritical, mac,
				fmt.Sprintf("%s!() stub panics at runtime.", mTxt),
				"Complete the implementation before finishing the turn."))
		}
	}

	// AOG-AI-003: // TODO implement comment
	for _, c := range rf.descendants(root, "line_comment", "block_comment") {
		if rf.isInTestCode(c) {
			continue
		}
		if reRsTodoImpl.MatchString(rf.txt(c)) {
			out = append(out, rf.makeFinding("AOG-AI-003", "Unimplemented stub",
				model.CategoryAIDebris, model.SeverityMajor, c,
				"TODO implement comment left in production code.",
				"Complete the implementation before finishing the turn."))
		}
	}

	// AOG-AI-005 & AOG-CFG-003: Placeholder literals & hard-coded hosts
	for _, lit := range rf.descendants(root, "string_literal", "raw_string_literal") {
		if rf.isInTestCode(lit) {
			continue
		}
		val := strings.TrimSpace(unquoteRustString(rf.txt(lit)))
		if val == "" {
			continue
		}
		if reRsPlaceholder.MatchString(val) || strings.Contains(strings.ToLower(val), "example.com") {
			out = append(out, rf.makeFinding("AOG-AI-005", "Placeholder literal",
				model.CategoryAIDebris, model.SeverityMajor, lit,
				fmt.Sprintf("Placeholder literal %q left in production code.", val),
				"Replace with a real value from configuration or environment variables."))
		} else if reRsHardHost.MatchString(val) && !strings.Contains(val, "{") {
			out = append(out, rf.makeFinding("AOG-CFG-003", "Hard-coded host",
				model.CategoryConfig, model.SeverityMajor, lit,
				fmt.Sprintf("Hard-coded host or connection URL %q in production code.", val),
				"Read the URL or DSN from configuration or std::env::var."))
		}
	}

	return out
}
