package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
)

type goFile struct {
	relPath string
	src     string
	lines   []string
	fset    *token.FileSet
	file    *ast.File
	isTest  bool
	stack   *project.Stack
	cfg     *config.Config
	imports map[string]string // alias/pkgName -> full import path
}

func newGoFile(relPath string, content []byte, fset *token.FileSet, file *ast.File, isTest bool, stack *project.Stack, cfg *config.Config) *goFile {
	src := string(content)
	gf := &goFile{
		relPath: filepath.ToSlash(relPath),
		src:     src,
		lines:   strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n"),
		fset:    fset,
		file:    file,
		isTest:  isTest,
		stack:   stack,
		cfg:     cfg,
		imports: make(map[string]string),
	}
	for _, imp := range file.Imports {
		pathVal, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := filepath.Base(pathVal)
		if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		}
		gf.imports[alias] = pathVal
	}
	return gf
}

func (gf *goFile) pos(n ast.Node) (int, int) {
	if n == nil {
		return 1, 1
	}
	p := gf.fset.Position(n.Pos())
	return p.Line, p.Column
}

func (gf *goFile) lineText(line int) string {
	if line < 1 || line > len(gf.lines) {
		return ""
	}
	return strings.TrimSpace(gf.lines[line-1])
}

func (gf *goFile) nodeText(n ast.Node) string {
	if n == nil {
		return ""
	}
	start := gf.fset.Position(n.Pos()).Offset
	end := gf.fset.Position(n.End()).Offset
	if start < 0 || end > len(gf.src) || start > end {
		return ""
	}
	return gf.src[start:end]
}

func (gf *goFile) makeFinding(ruleID, title string, cat model.Category, sev model.Severity, n ast.Node, msg, fix string) model.Finding {
	line, col := gf.pos(n)
	return gf.makeFindingAt(ruleID, title, cat, sev, line, col, msg, fix)
}

func (gf *goFile) makeFindingAt(ruleID, title string, cat model.Category, sev model.Severity, line, col int, msg, fix string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Title:       title,
		Category:    cat,
		Severity:    sev,
		Engine:      "ast",
		Language:    "go",
		File:        gf.relPath,
		Line:        line,
		Column:      col,
		EndLine:     line,
		Message:     msg,
		Remediation: fix,
		Snippet:     gf.lineText(line),
		Fingerprint: change.ComputeFingerprint(ruleID, gf.relPath, msg),
	}
}

func (gf *goFile) hasImport(pkgPath string) bool {
	for _, p := range gf.imports {
		if p == pkgPath {
			return true
		}
	}
	return false
}

// --- Security rules (AOG-SEC-001, 002, 005, 006, 007, 008, 010) ---

var (
	reGoSecretName  = regexp.MustCompile(`(?i)(token|password|passwd|pwd|secret|salt|nonce|otp|session|api[_-]?key|access[_-]?key|private[_-]?key|credential)`)
	reGoPlaceholder = regexp.MustCompile(`(?i)^(todo|fixme|changeme|lorem ipsum.*|foo|bar|your-api-key|xxx)$`)
	reGoHardHost    = regexp.MustCompile(`(?i)\b(?:https?|ws|wss|redis|rediss|amqp|amqps|mongodb|postgres|postgresql|mysql)://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	reGoTodoImpl    = regexp.MustCompile(`(?i)\btodo:?\s*(implement|add|complete|finish|write)\b`)
)

func (gf *goFile) checkSecurity() []model.Finding {
	var out []model.Finding
	// AOG-SEC-008 runs on both main and test (MAJOR in test).
	out = append(out, gf.sec008HardcodedSecrets()...)
	if gf.isTest {
		return out
	}

	sqlMethods := map[string]int{
		"Query": 0, "QueryRow": 0, "Exec": 0, "Prepare": 0, "Raw": 0,
		"QueryContext": 1, "QueryRowContext": 1, "ExecContext": 1, "PrepareContext": 1,
		"Select": 1, "Get": 1, "SelectContext": 2, "GetContext": 2,
	}
	weakCryptoPkgs := map[string]string{
		"crypto/md5":  "MD5",
		"crypto/sha1": "SHA-1",
		"crypto/des":  "DES",
		"crypto/rc4":  "RC4",
	}
	for _, imp := range gf.file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if alg, weak := weakCryptoPkgs[p]; weak {
			out = append(out, gf.makeFinding("AOG-SEC-005", "Weak cryptography",
				model.CategorySecurity, model.SeverityCritical, imp,
				fmt.Sprintf("Import of weak cryptographic package %q (%s).", p, alg),
				"Use crypto/sha256, crypto/sha512, crypto/aes (GCM), or golang.org/x/crypto/argon2/bcrypt."))
		}
	}

	usesMathRand := gf.hasImport("math/rand") || gf.hasImport("math/rand/v2")
	logFuncs := map[string]bool{
		"Print": true, "Printf": true, "Println": true, "Fatal": true, "Fatalf": true,
		"Info": true, "Debug": true, "Warn": true, "Error": true, "Infof": true, "Errorf": true, "Debugf": true,
	}

	// Track per-function local dynamic string assignments (e.g., query := "SELECT..." + x)
	ast.Inspect(gf.file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			if node.Body == nil {
				return true // declared in Go, implemented in assembly or via go:linkname
			}
			dynVars := collectGoDynamicStrings(node.Body)
			ast.Inspect(node.Body, func(sub ast.Node) bool {
				call, ok := sub.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				recName := exprIdentName(sel.X)
				fnName := sel.Sel.Name

				// AOG-SEC-001: SQL built by concatenation / fmt.Sprintf
				if argIdx, isSQL := sqlMethods[fnName]; isSQL && len(call.Args) > argIdx {
					lowRec := strings.ToLower(recName)
					isDBRec := strings.Contains(lowRec, "db") || strings.Contains(lowRec, "tx") ||
						strings.Contains(lowRec, "conn") || strings.Contains(lowRec, "sql") ||
						strings.Contains(lowRec, "stmt") || strings.Contains(lowRec, "pool") ||
						strings.Contains(lowRec, "gorm") || fnName == "QueryContext" || fnName == "ExecContext" || fnName == "QueryRowContext"
					if isDBRec && isGoDynamicString(call.Args[argIdx], dynVars) {
						out = append(out, gf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
							model.CategorySecurity, model.SeverityBlocker, call,
							fmt.Sprintf("SQL passed to %s.%s() is built dynamically by concatenation or fmt.Sprintf.", recName, fnName),
							"Use parameterized placeholders ($1 / ?) and pass values as query arguments."))
					}
				}

				// AOG-SEC-002: exec.Command("sh", "-c", dynamic)
				if gf.imports[recName] == "os/exec" && (fnName == "Command" || fnName == "CommandContext") {
					offset := 0
					if fnName == "CommandContext" {
						offset = 1
					}
					if len(call.Args) >= offset+3 {
						sh, _ := constGoString(call.Args[offset])
						flag, _ := constGoString(call.Args[offset+1])
						shLow := strings.ToLower(sh)
						flagLow := strings.ToLower(flag)
						isShell := ((shLow == "sh" || shLow == "/bin/sh" || shLow == "bash" || shLow == "/bin/bash") && flagLow == "-c") ||
							((shLow == "cmd" || shLow == "cmd.exe") && flagLow == "/c") ||
							((shLow == "powershell" || shLow == "pwsh") && (flagLow == "-command" || flagLow == "-c"))
						if isShell {
							if _, isConst := constGoString(call.Args[offset+2]); !isConst {
								out = append(out, gf.makeFinding("AOG-SEC-002", "Command built from variable input",
									model.CategorySecurity, model.SeverityCritical, call,
									fmt.Sprintf("exec.%s() invokes shell %q with a dynamic command string.", fnName, sh),
									"Invoke the target binary directly with explicit argument strings instead of a shell."))
							}
						}
					}
				}

				// AOG-SEC-010: Sensitive identifier logged
				if logFuncs[fnName] && (recName == "log" || recName == "slog" || recName == "logger" || recName == "fmt") {
					for _, arg := range call.Args {
						if secretID := findSecretIdentInExpr(arg); secretID != "" {
							out = append(out, gf.makeFinding("AOG-SEC-010", "Sensitive data logged",
								model.CategorySecurity, model.SeverityMajor, call,
								fmt.Sprintf("Sensitive identifier '%s' passed to %s.%s().", secretID, recName, fnName),
								"Omit sensitive values from log output or log a redacted placeholder."))
							break
						}
					}
				}
				return true
			})

			// AOG-SEC-006: math/rand used in secret-shaped function or assignment
			if usesMathRand {
				fnIsSecret := reGoSecretName.MatchString(node.Name.Name)
				ast.Inspect(node.Body, func(sub ast.Node) bool {
					switch s := sub.(type) {
					case *ast.AssignStmt:
						for i, lhs := range s.Lhs {
							if i < len(s.Rhs) && reGoSecretName.MatchString(gf.nodeText(lhs)) && containsMathRandCall(s.Rhs[i], gf.imports) {
								out = append(out, gf.makeFinding("AOG-SEC-006", "Predictable randomness for secrets",
									model.CategorySecurity, model.SeverityMajor, s,
									fmt.Sprintf("Secret-shaped variable '%s' uses math/rand instead of crypto/rand.", gf.nodeText(lhs)),
									"Use crypto/rand (rand.Read / rand.Int) for tokens, keys, nonces, and passwords."))
							}
						}
					case *ast.ReturnStmt:
						if fnIsSecret {
							for _, r := range s.Results {
								if containsMathRandCall(r, gf.imports) {
									out = append(out, gf.makeFinding("AOG-SEC-006", "Predictable randomness for secrets",
										model.CategorySecurity, model.SeverityMajor, s,
										fmt.Sprintf("Function '%s' returns a secret-shaped value generated with math/rand.", node.Name.Name),
										"Use crypto/rand instead of math/rand."))
								}
							}
						}
					}
					return true
				})
			}
			return true

		case *ast.KeyValueExpr:
			// AOG-SEC-007: InsecureSkipVerify: true
			if k, ok := node.Key.(*ast.Ident); ok && k.Name == "InsecureSkipVerify" {
				if v, ok := node.Value.(*ast.Ident); ok && v.Name == "true" {
					out = append(out, gf.makeFinding("AOG-SEC-007", "TLS verification disabled",
						model.CategorySecurity, model.SeverityBlocker, node,
						"tls.Config sets InsecureSkipVerify: true, disabling TLS certificate verification.",
						"Remove InsecureSkipVerify: true and configure RootCAs if using a private CA."))
				}
			}
		case *ast.AssignStmt:
			// AOG-SEC-007: cfg.InsecureSkipVerify = true
			for i, lhs := range node.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "InsecureSkipVerify" && i < len(node.Rhs) {
					if v, ok := node.Rhs[i].(*ast.Ident); ok && v.Name == "true" {
						out = append(out, gf.makeFinding("AOG-SEC-007", "TLS verification disabled",
							model.CategorySecurity, model.SeverityBlocker, node,
							"InsecureSkipVerify = true disables TLS certificate verification.",
							"Remove InsecureSkipVerify = true and trust the CA explicitly via RootCAs."))
					}
				}
			}
		}
		return true
	})

	return out
}

func (gf *goFile) sec008HardcodedSecrets() []model.Finding {
	sev := model.SeverityBlocker
	if gf.isTest {
		sev = model.SeverityMajor
	}
	var out []model.Finding
	reportedLines := make(map[int]bool)

	checkLit := func(varName string, lit *ast.BasicLit, reportNode ast.Node) {
		if lit == nil || lit.Kind != token.STRING {
			return
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			return
		}
		line, _ := gf.pos(reportNode)
		if reportedLines[line] {
			return
		}
		if formats := secrets.FindKnownFormats(val); len(formats) > 0 {
			reportedLines[line] = true
			out = append(out, gf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, reportNode,
				fmt.Sprintf("String literal contains a %s.", formats[0].Kind),
				"Load the secret from an environment variable or secret manager and rotate it if committed."))
			return
		}
		if varName != "" && secrets.IsHardcodedSecret(varName, val) {
			reportedLines[line] = true
			out = append(out, gf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, reportNode,
				fmt.Sprintf("Hard-coded secret literal assigned to '%s'.", varName),
				"Read credentials from environment/configuration or a secret manager."))
		}
	}

	ast.Inspect(gf.file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if i < len(node.Values) {
					if lit, ok := node.Values[i].(*ast.BasicLit); ok {
						checkLit(name.Name, lit, node)
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				if i < len(node.Rhs) {
					if lit, ok := node.Rhs[i].(*ast.BasicLit); ok {
						checkLit(exprIdentName(lhs), lit, node)
					}
				}
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				checkLit("", node, node)
			}
		}
		return true
	})
	return out
}

// --- Go-specific Reliability, Concurrency & Resilience (AOG-GO-001..006) ---

func (gf *goFile) checkGoReliabilityAndConcurrency() []model.Finding {
	if gf.isTest {
		return nil
	}
	var out []model.Finding

	criticalErrFuncs := map[string]bool{
		"Close": true, "Write": true, "WriteString": true, "Flush": true, "Sync": true,
		"Commit": true, "Rollback": true, "Exec": true, "ExecContext": true,
		"Query": true, "QueryContext": true, "Run": true,
		"Encode": true, "Decode": true, "Marshal": true, "Unmarshal": true,
		"WriteFile": true, "Remove": true, "RemoveAll": true, "Rename": true, "MkdirAll": true,
		"Copy": true, "SetDeadline": true, "ListenAndServe": true, "Serve": true,
	}

	for _, decl := range gf.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnTxt := gf.nodeText(fn.Body)
		isHTTPHandler := isGoHTTPHandler(fn)

		// Track whether we are inside a loop using explicit recursion.
		var walk func(node ast.Node, inLoop bool)
		walk = func(node ast.Node, inLoop bool) {
			if node == nil {
				return
			}
			switch s := node.(type) {
			case *ast.ForStmt:
				walk(s.Body, true)
				return
			case *ast.RangeStmt:
				walk(s.Body, true)
				return
			case *ast.FuncLit:
				// Reset loop depth inside nested closure.
				walk(s.Body, false)
				return
			case *ast.DeferStmt:
				// AOG-GO-002: defer inside a loop
				if inLoop {
					out = append(out, gf.makeFinding("AOG-GO-002", "defer inside a loop",
						model.CategoryReliability, model.SeverityMajor, s,
						"defer inside a loop does not run until the enclosing function returns, leaking resources.",
						"Extract the loop body into a helper function or close the resource explicitly at the end of each iteration."))
				}
			case *ast.AssignStmt:
				// AOG-GO-001: `_ = f.Write(...)` / `_, _ = io.Copy(...)` discarding error on critical I/O/DB call
				if len(s.Rhs) == 1 {
					if call, ok := s.Rhs[0].(*ast.CallExpr); ok {
						lastLHS := s.Lhs[len(s.Lhs)-1]
						if id, ok := lastLHS.(*ast.Ident); ok && id.Name == "_" {
							if sel, ok := call.Fun.(*ast.SelectorExpr); ok && criticalErrFuncs[sel.Sel.Name] {
								// Allow `defer func() { _ = resp.Body.Close() }()` on read-only closers? Still flag direct `_ = ...` outside defer unless explicitly suppressed.
								out = append(out, gf.makeFinding("AOG-GO-001", "Critical error explicitly discarded",
									model.CategoryReliability, model.SeverityMajor, s,
									fmt.Sprintf("Error returned by %s() is discarded with '_'.", sel.Sel.Name),
									"Handle, log, or propagate the returned error instead of assigning it to '_'."))
							}
						}
					}
				}
				// AOG-GO-006: `resp, err := http.Get(...)` / `client.Do(...)` without closing resp.Body
				if len(s.Lhs) >= 1 && len(s.Rhs) == 1 {
					if call, ok := s.Rhs[0].(*ast.CallExpr); ok && isHTTPDoCall(call, gf.imports) {
						if respID, ok := s.Lhs[0].(*ast.Ident); ok && respID.Name != "_" {
							if !strings.Contains(fnTxt, respID.Name+".Body.Close()") && !returnsIdent(fn.Body, respID.Name) {
								out = append(out, gf.makeFinding("AOG-GO-006", "HTTP response body not closed",
									model.CategoryReliability, model.SeverityCritical, s,
									fmt.Sprintf("HTTP response '%s.Body' is never closed in this function (leaks connections).", respID.Name),
									fmt.Sprintf("Add 'defer %s.Body.Close()' immediately after checking err.", respID.Name)))
							}
						}
					}
				}
			case *ast.CompositeLit:
				// AOG-GO-003: http.Client{} without Timeout, or http.Server{} without ReadHeaderTimeout/ReadTimeout
				if sel, ok := s.Type.(*ast.SelectorExpr); ok {
					pkg := exprIdentName(sel.X)
					if gf.imports[pkg] == "net/http" {
						if sel.Sel.Name == "Client" && !compositeHasField(s, "Timeout") {
							out = append(out, gf.makeFinding("AOG-GO-003", "HTTP client or server without timeout",
								model.CategoryResilience, model.SeverityCritical, s,
								"http.Client created without a Timeout will wait indefinitely on a stalled peer.",
								"Set Timeout (e.g. Timeout: 10 * time.Second) on http.Client."))
						} else if sel.Sel.Name == "Server" && !compositeHasField(s, "ReadHeaderTimeout") && !compositeHasField(s, "ReadTimeout") {
							out = append(out, gf.makeFinding("AOG-GO-003", "HTTP client or server without timeout",
								model.CategoryResilience, model.SeverityCritical, s,
								"http.Server created without ReadHeaderTimeout/ReadTimeout is vulnerable to Slowloris hangs.",
								"Configure ReadHeaderTimeout (and ReadTimeout/WriteTimeout/IdleTimeout) on http.Server."))
						}
					}
				}
			case *ast.CallExpr:
				if sel, ok := s.Fun.(*ast.SelectorExpr); ok {
					rec := exprIdentName(sel.X)
					name := sel.Sel.Name
					// AOG-GO-003: package-level http.Get / http.Post / http.PostForm / http.Head (uses DefaultClient with no timeout)
					if gf.imports[rec] == "net/http" && (name == "Get" || name == "Post" || name == "PostForm" || name == "Head") {
						out = append(out, gf.makeFinding("AOG-GO-003", "HTTP client or server without timeout",
							model.CategoryResilience, model.SeverityCritical, s,
							fmt.Sprintf("http.%s() uses http.DefaultClient which has no timeout.", name),
							"Use a dedicated *http.Client with Timeout configured and http.NewRequestWithContext."))
					}
					// AOG-GO-004: mu.Lock() / mu.RLock() without matching Unlock()/RUnlock()
					if (name == "Lock" || name == "RLock") && len(s.Args) == 0 && len(fn.Body.List) > 1 {
						unlockName := "Unlock"
						if name == "RLock" {
							unlockName = "RUnlock"
						}
						target := gf.nodeText(sel.X)
						if !strings.Contains(fnTxt, target+"."+unlockName+"()") {
							out = append(out, gf.makeFinding("AOG-GO-004", "Mutex lock without unlock",
								model.CategoryConcurrency, model.SeverityCritical, s,
								fmt.Sprintf("%s.%s() has no matching %s.%s() in this function.", target, name, target, unlockName),
								fmt.Sprintf("Call 'defer %s.%s()' immediately after %s.%s().", target, unlockName, target, name)))
						}
					}
					// AOG-GO-005: context.Background() / context.TODO() inside HTTP handler
					if isHTTPHandler && gf.imports[rec] == "context" && (name == "Background" || name == "TODO") {
						out = append(out, gf.makeFinding("AOG-GO-005", "context.Background() in HTTP handler",
							model.CategoryResilience, model.SeverityMajor, s,
							fmt.Sprintf("context.%s() inside an HTTP handler ignores request cancellation and deadlines.", name),
							"Propagate r.Context() (or c.Request.Context()) instead of creating an unrelated root context."))
					}
				}
			}
			ast.Inspect(node, func(child ast.Node) bool {
				if child == nil || child == node {
					return true
				}
				walk(child, inLoop)
				return false
			})
		}
		walk(fn.Body, false)
	}
	return out
}

// --- Performance (AOG-PERF-001, AOG-PERF-002) ---

func (gf *goFile) checkPerformance() []model.Finding {
	if gf.isTest {
		return nil
	}
	var out []model.Finding
	for _, decl := range gf.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		// Collect string-typed local variables declared in the function with their declaration pos.
		strVars := make(map[string]token.Pos)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.AssignStmt:
				if s.Tok == token.DEFINE {
					for i, lhs := range s.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && i < len(s.Rhs) {
							if lit, ok := s.Rhs[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								strVars[id.Name] = id.Pos()
							}
						}
					}
				}
			case *ast.ValueSpec:
				if id, ok := s.Type.(*ast.Ident); ok && id.Name == "string" {
					for _, nm := range s.Names {
						strVars[nm.Name] = nm.Pos()
					}
				}
			}
			return true
		})

		var walk func(node ast.Node, loopPos token.Pos)
		walk = func(node ast.Node, loopPos token.Pos) {
			if node == nil {
				return
			}
			switch s := node.(type) {
			case *ast.ForStmt:
				walk(s.Body, s.Pos())
				return
			case *ast.RangeStmt:
				walk(s.Body, s.Pos())
				return
			case *ast.FuncLit:
				walk(s.Body, token.NoPos)
				return
			case *ast.AssignStmt:
				if loopPos.IsValid() && s.Tok == token.ADD_ASSIGN && len(s.Lhs) == 1 {
					if id, ok := s.Lhs[0].(*ast.Ident); ok {
						if declPos, isStr := strVars[id.Name]; isStr && declPos < loopPos {
							out = append(out, gf.makeFinding("AOG-PERF-001", "String concatenation in loop",
								model.CategoryPerformance, model.SeverityMajor, s,
								fmt.Sprintf("String '%s' is concatenated with '+=' inside a loop.", id.Name),
								"Use strings.Builder before the loop and WriteString inside."))
						}
					}
				}
			case *ast.CallExpr:
				if loopPos.IsValid() {
					if sel, ok := s.Fun.(*ast.SelectorExpr); ok {
						rec := exprIdentName(sel.X)
						if gf.imports[rec] == "regexp" && (sel.Sel.Name == "Compile" || sel.Sel.Name == "MustCompile" || sel.Sel.Name == "MatchString" || sel.Sel.Name == "Match") {
							out = append(out, gf.makeFinding("AOG-PERF-002", "Regex compiled in loop",
								model.CategoryPerformance, model.SeverityMajor, s,
								fmt.Sprintf("regexp.%s() recompiles the regular expression on every loop iteration.", sel.Sel.Name),
								"Compile the regexp once at package level (var re = regexp.MustCompile(...)) and reuse it."))
						}
					}
				}
			}
			ast.Inspect(node, func(child ast.Node) bool {
				if child == nil || child == node {
					return true
				}
				walk(child, loopPos)
				return false
			})
		}
		walk(fn.Body, token.NoPos)
	}
	return out
}

// --- AI Debris & Config (AOG-AI-001, 003, 005, AOG-CFG-003) ---

func (gf *goFile) checkAIDebrisAndConfig() []model.Finding {
	if gf.isTest {
		return nil
	}
	var out []model.Finding
	isCLI := strings.HasPrefix(gf.relPath, "cmd/") || strings.Contains("/"+strings.ToLower(gf.relPath)+"/", "/cli/") || gf.file.Name.Name == "main"

	for _, decl := range gf.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		inMain := fn.Name.Name == "main"
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.CallExpr:
				// AOG-AI-001: fmt.Print* / builtin println outside main/cli
				if !inMain && !isCLI {
					if sel, ok := s.Fun.(*ast.SelectorExpr); ok {
						rec := exprIdentName(sel.X)
						if gf.imports[rec] == "fmt" && (sel.Sel.Name == "Print" || sel.Sel.Name == "Println" || sel.Sel.Name == "Printf") {
							out = append(out, gf.makeFinding("AOG-AI-001", "Console output in production code",
								model.CategoryAIDebris, model.SeverityMajor, s,
								fmt.Sprintf("fmt.%s() writes directly to stdout in production library code.", sel.Sel.Name),
								"Use structured logging (log/slog) instead of fmt.Print*."))
						}
					} else if id, ok := s.Fun.(*ast.Ident); ok && (id.Name == "println" || id.Name == "print") {
						out = append(out, gf.makeFinding("AOG-AI-001", "Console output in production code",
							model.CategoryAIDebris, model.SeverityMajor, s,
							fmt.Sprintf("Builtin %s() writes to stderr in production code.", id.Name),
							"Remove debug output or log through log/slog."))
					}
				}
				// AOG-AI-003: panic("not implemented") / panic("TODO...")
				if id, ok := s.Fun.(*ast.Ident); ok && id.Name == "panic" && len(s.Args) == 1 {
					if val, ok := constGoString(s.Args[0]); ok {
						low := strings.ToLower(val)
						if strings.Contains(low, "not implemented") || strings.Contains(low, "todo") || strings.Contains(low, "stub") || strings.Contains(low, "unimplemented") {
							out = append(out, gf.makeFinding("AOG-AI-003", "Unimplemented stub",
								model.CategoryAIDebris, model.SeverityCritical, s,
								fmt.Sprintf("Function panics with unimplemented stub message %q.", val),
								"Implement the function completely before finishing the turn."))
						}
					}
				}
			case *ast.BasicLit:
				if s.Kind == token.STRING {
					if val, err := strconv.Unquote(s.Value); err == nil {
						t := strings.TrimSpace(val)
						if reGoPlaceholder.MatchString(t) || strings.Contains(strings.ToLower(t), "example.com") {
							out = append(out, gf.makeFinding("AOG-AI-005", "Placeholder literal",
								model.CategoryAIDebris, model.SeverityMajor, s,
								fmt.Sprintf("Placeholder literal %q left in production code.", t),
								"Replace with a real value from configuration."))
						} else if reGoHardHost.MatchString(t) && !strings.Contains(t, "%s") {
							out = append(out, gf.makeFinding("AOG-CFG-003", "Hard-coded host",
								model.CategoryConfig, model.SeverityMajor, s,
								fmt.Sprintf("Hard-coded host URL %q in production code.", t),
								"Read the endpoint URL from configuration or environment variables."))
						}
					}
				}
			}
			return true
		})
	}

	// AOG-AI-003: // TODO implement comments
	for _, cg := range gf.file.Comments {
		for _, c := range cg.List {
			if reGoTodoImpl.MatchString(c.Text) {
				out = append(out, gf.makeFinding("AOG-AI-003", "Unimplemented stub",
					model.CategoryAIDebris, model.SeverityMajor, c,
					"TODO implement comment left in production code.",
					"Finish the implementation before ending the turn."))
			}
		}
	}
	return out
}

// --- Architecture (AOG-ARCH-001) ---

func (gf *goFile) checkArchitecture() []model.Finding {
	if gf.cfg == nil || len(gf.cfg.Arch.Rules) == 0 {
		return nil
	}
	dir := filepath.ToSlash(filepath.Dir(gf.relPath))
	var out []model.Finding
	for _, ar := range gf.cfg.Arch.Rules {
		if !change.MatchGlob(ar.From, dir) && !change.MatchGlob(ar.From, gf.relPath) {
			continue
		}
		for _, imp := range gf.file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			for _, forbidden := range ar.MustNotDependOn {
				if change.MatchGlob(forbidden, p) || strings.HasSuffix(p, "/"+strings.TrimSuffix(forbidden, "/**")) {
					out = append(out, gf.makeFinding("AOG-ARCH-001", "Forbidden package dependency",
						model.CategoryArchitecture, model.SeverityMajor, imp,
						fmt.Sprintf("Package '%s' must not import '%s' (forbidden by arch.rules).", dir, p),
						"Invert the dependency via an interface or move shared types into an allowed package."))
					break
				}
			}
		}
	}
	return out
}

// --- AST helpers ---

func exprIdentName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

func constGoString(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, err := strconv.Unquote(x.Value)
			return s, err == nil
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			l, lok := constGoString(x.X)
			r, rok := constGoString(x.Y)
			if lok && rok {
				return l + r, true
			}
		}
	}
	return "", false
}

func collectGoDynamicStrings(body *ast.BlockStmt) map[string]bool {
	dyn := make(map[string]bool)
	if body == nil {
		return dyn
	}
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range assign.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || i >= len(assign.Rhs) {
				continue
			}
			if assign.Tok == token.ADD_ASSIGN {
				if _, isConst := constGoString(assign.Rhs[i]); !isConst {
					dyn[id.Name] = true
				}
			} else if isGoDynamicString(assign.Rhs[i], dyn) {
				dyn[id.Name] = true
			}
		}
		return true
	})
	return dyn
}

func isGoDynamicString(e ast.Expr, dynVars map[string]bool) bool {
	if e == nil {
		return false
	}
	if _, isConst := constGoString(e); isConst {
		return false
	}
	switch x := e.(type) {
	case *ast.BinaryExpr:
		return x.Op == token.ADD
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			if exprIdentName(sel.X) == "fmt" && sel.Sel.Name == "Sprintf" && len(x.Args) >= 2 {
				return true
			}
		}
	case *ast.Ident:
		return dynVars[x.Name]
	}
	return false
}

func findSecretIdentInExpr(e ast.Expr) string {
	found := ""
	ast.Inspect(e, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && secrets.LooksLikeSecretName(id.Name) {
			found = id.Name
			return false
		}
		return true
	})
	return found
}

func containsMathRandCall(e ast.Expr, imports map[string]string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				rec := exprIdentName(sel.X)
				if imports[rec] == "math/rand" || imports[rec] == "math/rand/v2" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func isGoHTTPHandler(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	hasReq := false
	for _, p := range fn.Type.Params.List {
		t := fmt.Sprint(p.Type)
		if strings.Contains(t, "Request") || strings.Contains(t, "ResponseWriter") || strings.Contains(t, "gin") || strings.Contains(t, "echo") || strings.Contains(t, "fiber") {
			hasReq = true
		}
		if sel, ok := p.Type.(*ast.SelectorExpr); ok && (sel.Sel.Name == "ResponseWriter" || sel.Sel.Name == "Request") {
			hasReq = true
		}
		if star, ok := p.Type.(*ast.StarExpr); ok {
			if sel, ok := star.X.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Request" || sel.Sel.Name == "Context") {
				hasReq = true
			}
		}
	}
	return hasReq
}

func isHTTPDoCall(call *ast.CallExpr, imports map[string]string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	rec := exprIdentName(sel.X)
	name := sel.Sel.Name
	isHTTPVerb := name == "Get" || name == "Post" || name == "PostForm" || name == "Head"
	if imports[rec] == "net/http" && isHTTPVerb {
		return true
	}
	lowRec := strings.ToLower(rec)
	if (name == "Do" || isHTTPVerb) && (strings.Contains(lowRec, "client") || strings.Contains(lowRec, "http")) {
		return true
	}
	return false
}

func returnsIdent(body *ast.BlockStmt, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if ret, ok := n.(*ast.ReturnStmt); ok {
			for _, r := range ret.Results {
				if id, ok := r.(*ast.Ident); ok && id.Name == name {
					found = true
					return false
				}
			}
		}
		return !found
	})
	return found
}

func compositeHasField(lit *ast.CompositeLit, field string) bool {
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == field {
				return true
			}
		}
	}
	return false
}
