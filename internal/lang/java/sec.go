package java

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
	"github.com/odvcencio/gotreesitter"
)

var (
	reChecksumName  = regexp.MustCompile(`(?i)(checksum|etag|cache|hash|fingerprint|digest)`)
	reSecretVarName = regexp.MustCompile(`(?i)(token|password|passwd|pwd|secret|salt|nonce|otp|session|api[_-]?key|access[_-]?key|private[_-]?key|credential)`)
	reWeakCipher    = regexp.MustCompile(`(?i)^(DES|DESede|RC2|RC4|Blowfish|AES$|.*/ECB/.*)`)
)

func (jf *javaFile) checkSecurity() []model.Finding {
	var out []model.Finding
	// AOG-SEC-008 runs on both main and test (MAJOR in test).
	out = append(out, jf.sec008HardcodedSecrets()...)
	if jf.isTest {
		return out
	}
	out = append(out, jf.sec001SQLConcat()...)
	out = append(out, jf.sec002CommandInjection()...)
	out = append(out, jf.sec003UnsafeDeserialization()...)
	out = append(out, jf.sec004XXE()...)
	out = append(out, jf.sec005WeakCrypto()...)
	out = append(out, jf.sec006PredictableRandom()...)
	out = append(out, jf.sec007TLSDisabled()...)
	out = append(out, jf.sec009PathTraversal()...)
	out = append(out, jf.sec010SensitiveLogging()...)
	out = append(out, jf.sec011WebSecurityWeakened()...)
	out = append(out, jf.sec012PermissiveCORS()...)
	out = append(out, jf.sec013LDAPXPathSpEL()...)
	out = append(out, jf.sec014OpenRedirect()...)
	out = append(out, jf.sec015InconsistentAuth()...)
	return out
}

// AOG-SEC-001: SQL built by concatenation.
func (jf *javaFile) sec001SQLConcat() []model.Finding {
	sqlMethods := map[string]bool{
		"execute": true, "executeQuery": true, "executeUpdate": true, "executeLargeUpdate": true,
		"addBatch": true, "prepareStatement": true, "prepareCall": true,
		"createQuery": true, "createNativeQuery": true, "createSQLQuery": true,
		"query": true, "queryForObject": true, "queryForList": true, "queryForMap": true,
		"queryForRowSet": true, "update": true, "batchUpdate": true,
	}
	sqlReceivers := map[string]bool{
		"Statement": true, "PreparedStatement": true, "CallableStatement": true, "Connection": true,
		"EntityManager": true, "Session": true, "JdbcTemplate": true, "NamedParameterJdbcTemplate": true,
	}

	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || !sqlMethods[ci.name] || len(ci.args) == 0 {
				continue
			}
			// Match either known SQL receiver type or SQL-like receiver name or unmistakable SQL method name.
			recType := ""
			if ci.recNode != nil && jf.nodeType(ci.recNode) == "identifier" {
				if vb, ok := vars[jf.text(ci.recNode)]; ok {
					recType = vb.typeName
				}
			}
			isSQLTarget := sqlReceivers[recType] ||
				ci.name == "prepareStatement" || ci.name == "prepareCall" ||
				ci.name == "executeQuery" || ci.name == "executeUpdate" ||
				ci.name == "createNativeQuery" || ci.name == "createSQLQuery" ||
				strings.Contains(strings.ToLower(ci.receiver), "stmt") ||
				strings.Contains(strings.ToLower(ci.receiver), "statement") ||
				strings.Contains(strings.ToLower(ci.receiver), "jdbc") ||
				strings.Contains(strings.ToLower(ci.receiver), "conn") ||
				strings.Contains(strings.ToLower(ci.receiver), "entitymanager") ||
				strings.Contains(strings.ToLower(ci.receiver), "session")
			if !isSQLTarget {
				continue
			}
			if jf.isDynamicStringBuild(ci.args[0], m, vars, 0) {
				out = append(out, jf.makeFinding("AOG-SEC-001", "SQL built by concatenation",
					model.CategorySecurity, model.SeverityBlocker, call,
					fmt.Sprintf("SQL passed to %s() is built dynamically by string concatenation.", ci.name),
					"Use a parameterized query with '?' or named placeholders and bind values separately."))
			}
		}
	}
	return out
}

// AOG-SEC-002: Command built from variable input.
func (jf *javaFile) sec002CommandInjection() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok {
				continue
			}
			if ci.name == "exec" && len(ci.args) >= 1 && (strings.Contains(ci.receiver, "Runtime") || strings.Contains(strings.ToLower(ci.receiver), "runtime")) {
				// Runtime.exec(String) with non-constant OR Runtime.exec(new String[]{"sh","-c", var})
				arg0 := ci.args[0]
				if jf.nodeType(arg0) == "array_creation_expression" {
					if jf.hasShellArgInjection(arg0, vars) {
						out = append(out, jf.makeFinding("AOG-SEC-002", "Command built from variable input",
							model.CategorySecurity, model.SeverityCritical, call,
							"Shell command passed to Runtime.exec() includes a non-constant argument.",
							"Pass the executable and each argument directly without invoking sh -c / cmd /c, or allow-list the input."))
					}
				} else if !jf.isEffectivelyConstant(arg0, vars, 0) {
					out = append(out, jf.makeFinding("AOG-SEC-002", "Command built from variable input",
						model.CategorySecurity, model.SeverityCritical, call,
						"Runtime.exec() receives a non-constant command string.",
						"Use ProcessBuilder with an explicit argument list instead of a single command string."))
				}
			}
			if ci.name == "command" && len(ci.args) >= 3 && jf.hasShellSliceInjection(ci.args, vars) {
				out = append(out, jf.makeFinding("AOG-SEC-002", "Command built from variable input",
					model.CategorySecurity, model.SeverityCritical, call,
					"ProcessBuilder.command() invokes a shell with a non-constant command string.",
					"Pass the program and arguments separately without a shell, or validate input against an allow-list."))
			}
		}
		for _, create := range jf.descendantsOfType(m, "object_creation_expression") {
			tn := jf.childByField(create, "type")
			if tn == nil || simpleType(jf.text(tn)) != "ProcessBuilder" {
				continue
			}
			args := jf.argNodes(jf.childByField(create, "arguments"))
			if len(args) >= 3 && jf.hasShellSliceInjection(args, vars) {
				out = append(out, jf.makeFinding("AOG-SEC-002", "Command built from variable input",
					model.CategorySecurity, model.SeverityCritical, create,
					"ProcessBuilder invokes a shell (sh -c / cmd /c) with a non-constant argument.",
					"Avoid invoking a shell; pass the executable and arguments as separate elements."))
			}
		}
	}
	return out
}

func (jf *javaFile) hasShellSliceInjection(args []*gotreesitter.Node, vars map[string]varBinding) bool {
	if len(args) < 3 {
		return false
	}
	a0 := strings.ToLower(unquoteJavaString(jf.text(args[0])))
	a1 := strings.ToLower(unquoteJavaString(jf.text(args[1])))
	isShell := ((a0 == "sh" || a0 == "/bin/sh" || a0 == "bash" || a0 == "/bin/bash") && a1 == "-c") ||
		((a0 == "cmd" || a0 == "cmd.exe") && a1 == "/c")
	return isShell && !jf.isEffectivelyConstant(args[2], vars, 0)
}

func (jf *javaFile) hasShellArgInjection(arr *gotreesitter.Node, vars map[string]varBinding) bool {
	init := jf.descendantsOfType(arr, "array_initializer")
	if len(init) == 0 {
		return false
	}
	return jf.hasShellSliceInjection(jf.argNodes(init[0]), vars)
}

// AOG-SEC-003: Unsafe deserialization.
func (jf *javaFile) sec003UnsafeDeserialization() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		bodyText := jf.text(m)
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok {
				continue
			}
			recType := ""
			if ci.recNode != nil && jf.nodeType(ci.recNode) == "identifier" {
				if vb, ok := vars[jf.text(ci.recNode)]; ok {
					recType = vb.typeName
				}
			}
			if (ci.name == "readObject" || ci.name == "readUnshared") && (recType == "ObjectInputStream" || strings.Contains(ci.receiver, "ObjectInputStream")) {
				if !strings.Contains(bodyText, "setObjectInputFilter") {
					out = append(out, jf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
						model.CategorySecurity, model.SeverityCritical, call,
						"ObjectInputStream."+ci.name+"() called without setObjectInputFilter() in the same method.",
						"Configure an ObjectInputFilter allow-list before deserializing, or use JSON/Protobuf with an explicit schema."))
				}
			}
			if ci.name == "readObject" && (recType == "XMLDecoder" || strings.Contains(ci.receiver, "XMLDecoder")) {
				out = append(out, jf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
					model.CategorySecurity, model.SeverityCritical, call,
					"XMLDecoder.readObject() executes arbitrary classes from untrusted XML.",
					"Use a safe schema-bound parser (JAXB/Jackson) instead of XMLDecoder."))
			}
			if ci.name == "enableDefaultTyping" || (ci.name == "activateDefaultTyping" && strings.Contains(jf.text(call), "LaissezFaire")) {
				out = append(out, jf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
					model.CategorySecurity, model.SeverityCritical, call,
					"Jackson polymorphic default typing enabled without an explicit type validator.",
					"Use a PolymorphicTypeValidator with an explicit allow-list or JsonTypeInfo.Id.NAME with registered subtypes."))
			}
		}
		for _, create := range jf.descendantsOfType(m, "object_creation_expression") {
			tn := jf.childByField(create, "type")
			if tn != nil && simpleType(jf.text(tn)) == "Yaml" {
				args := jf.argNodes(jf.childByField(create, "arguments"))
				if len(args) == 0 {
					out = append(out, jf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
						model.CategorySecurity, model.SeverityCritical, create,
						"SnakeYAML constructed with new Yaml() without SafeConstructor.",
						"Construct SnakeYAML with new Yaml(new SafeConstructor(new LoaderOptions()))."))
				}
			}
		}
	}
	// @JsonTypeInfo(use = Id.CLASS / JsonTypeInfo.Id.CLASS)
	for _, ann := range jf.descendantsOfType(jf.tree.Root(), "annotation") {
		txt := jf.text(ann)
		if strings.Contains(txt, "JsonTypeInfo") && strings.Contains(txt, "Id.CLASS") {
			out = append(out, jf.makeFinding("AOG-SEC-003", "Unsafe deserialization",
				model.CategorySecurity, model.SeverityCritical, ann,
				"@JsonTypeInfo(use = Id.CLASS) allows instantiating arbitrary classes during deserialization.",
				"Use JsonTypeInfo.Id.NAME with explicit @JsonSubTypes instead of Id.CLASS."))
		}
	}
	return out
}

// AOG-SEC-004: XML parser open to XXE.
func (jf *javaFile) sec004XXE() []model.Finding {
	factories := map[string]bool{
		"DocumentBuilderFactory": true, "SAXParserFactory": true, "XMLInputFactory": true,
		"TransformerFactory": true, "SchemaFactory": true,
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		bodyText := jf.text(m)
		hardened := strings.Contains(bodyText, "disallow-doctype-decl") ||
			strings.Contains(bodyText, "FEATURE_SECURE_PROCESSING") ||
			strings.Contains(bodyText, "ACCESS_EXTERNAL_DTD") ||
			strings.Contains(bodyText, "SUPPORT_DTD")
		if hardened {
			continue
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok {
				continue
			}
			if (ci.name == "newInstance" || ci.name == "newDefaultInstance") && factories[simpleType(ci.receiver)] {
				out = append(out, jf.makeFinding("AOG-SEC-004", "XML parser open to XXE",
					model.CategorySecurity, model.SeverityCritical, call,
					fmt.Sprintf("%s created without disabling DTDs or external entities.", simpleType(ci.receiver)),
					`Disable DTDs before parsing (disallow-doctype-decl=true, SUPPORT_DTD=false, ACCESS_EXTERNAL_DTD="").`))
			}
		}
	}
	return out
}

// AOG-SEC-005: Weak cryptography.
func (jf *javaFile) sec005WeakCrypto() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		methodName := ""
		if mn := jf.childByField(m, "name"); mn != nil {
			methodName = jf.text(mn)
		}
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || len(ci.args) == 0 {
				continue
			}
			if ci.name == "getInstance" && simpleType(ci.receiver) == "MessageDigest" {
				alg := strings.ToUpper(unquoteJavaString(jf.text(ci.args[0])))
				if alg == "MD5" || alg == "SHA-1" || alg == "SHA1" {
					sev := model.SeverityCritical
					if reChecksumName.MatchString(methodName) || reChecksumName.MatchString(jf.lineText(func() int { l, _ := jf.linesOf(call); return l }())) {
						sev = model.SeverityInfo
					}
					out = append(out, jf.makeFinding("AOG-SEC-005", "Weak cryptography",
						model.CategorySecurity, sev, call,
						fmt.Sprintf("MessageDigest.getInstance(%q) uses a broken hash algorithm.", alg),
						"Use SHA-256 or stronger (or bcrypt/Argon2 for password hashing)."))
				}
			}
			if ci.name == "getInstance" && simpleType(ci.receiver) == "Cipher" {
				tr := unquoteJavaString(jf.text(ci.args[0]))
				if reWeakCipher.MatchString(tr) {
					out = append(out, jf.makeFinding("AOG-SEC-005", "Weak cryptography",
						model.CategorySecurity, model.SeverityCritical, call,
						fmt.Sprintf("Cipher.getInstance(%q) uses a weak or ECB/default transformation.", tr),
						`Use an authenticated cipher such as "AES/GCM/NoPadding" with a fresh random IV.`))
				}
			}
			if ci.name == "initialize" && len(ci.args) >= 1 {
				recType := ""
				if ci.recNode != nil && jf.nodeType(ci.recNode) == "identifier" {
					if vb, ok := vars[jf.text(ci.recNode)]; ok {
						recType = vb.typeName
					}
				}
				if recType == "KeyPairGenerator" || strings.Contains(strings.ToLower(ci.receiver), "keypair") {
					if bits, err := strconv.Atoi(strings.TrimSpace(jf.text(ci.args[0]))); err == nil && bits > 0 && bits < 2048 {
						out = append(out, jf.makeFinding("AOG-SEC-005", "Weak cryptography",
							model.CategorySecurity, model.SeverityCritical, call,
							fmt.Sprintf("RSA key size %d bits is below the 2048-bit minimum.", bits),
							"Initialize KeyPairGenerator with at least 2048 bits (or use EC/Ed25519)."))
					}
				}
			}
		}
		for _, create := range jf.descendantsOfType(m, "object_creation_expression") {
			tn := jf.childByField(create, "type")
			if tn == nil || simpleType(jf.text(tn)) != "IvParameterSpec" {
				continue
			}
			args := jf.argNodes(jf.childByField(create, "arguments"))
			if len(args) > 0 {
				aTxt := jf.text(args[0])
				if strings.Contains(aTxt, "getBytes(") || strings.Contains(aTxt, "new byte[]{") || strings.Contains(aTxt, "new byte[") {
					out = append(out, jf.makeFinding("AOG-SEC-005", "Weak cryptography",
						model.CategorySecurity, model.SeverityCritical, create,
						"Static or constant IV passed to IvParameterSpec.",
						"Generate a fresh random IV with SecureRandom for every encryption operation."))
				}
			}
		}
	}
	return out
}

// AOG-SEC-006: Predictable randomness for secrets.
func (jf *javaFile) sec006PredictableRandom() []model.Finding {
	var out []model.Finding
	isWeakRand := func(txt string) bool {
		return strings.Contains(txt, "new Random(") || strings.Contains(txt, "Math.random(") ||
			strings.Contains(txt, "ThreadLocalRandom") || regexp.MustCompile(`\brandom\.next`).MatchString(txt)
	}
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		methodName := ""
		if mn := jf.childByField(m, "name"); mn != nil {
			methodName = jf.text(mn)
		}
		for _, vd := range jf.descendantsOfType(m, "variable_declarator") {
			nameNode := jf.childByField(vd, "name")
			valNode := jf.childByField(vd, "value")
			if nameNode != nil && valNode != nil && reSecretVarName.MatchString(jf.text(nameNode)) && isWeakRand(jf.text(valNode)) {
				out = append(out, jf.makeFinding("AOG-SEC-006", "Predictable randomness for secrets",
					model.CategorySecurity, model.SeverityMajor, vd,
					fmt.Sprintf("Secret-shaped variable '%s' uses a non-cryptographic random generator.", jf.text(nameNode)),
					"Use java.security.SecureRandom for tokens, passwords, salts, nonces, and keys."))
			}
		}
		for _, assign := range jf.descendantsOfType(m, "assignment_expression") {
			left := jf.childByField(assign, "left")
			right := jf.childByField(assign, "right")
			if left != nil && right != nil {
				target := strings.TrimPrefix(strings.TrimSpace(jf.text(left)), "this.")
				if reSecretVarName.MatchString(target) && isWeakRand(jf.text(right)) {
					out = append(out, jf.makeFinding("AOG-SEC-006", "Predictable randomness for secrets",
						model.CategorySecurity, model.SeverityMajor, assign,
						fmt.Sprintf("Secret-shaped variable '%s' assigned a non-cryptographic random value.", target),
						"Use java.security.SecureRandom for tokens, passwords, salts, nonces, and keys."))
				}
			}
		}
		if reSecretVarName.MatchString(methodName) {
			for _, ret := range jf.descendantsOfType(m, "return_statement") {
				if isWeakRand(jf.text(ret)) {
					out = append(out, jf.makeFinding("AOG-SEC-006", "Predictable randomness for secrets",
						model.CategorySecurity, model.SeverityMajor, ret,
						fmt.Sprintf("Method '%s' returns a secret-shaped value built with predictable randomness.", methodName),
						"Use java.security.SecureRandom instead of Random/Math.random/ThreadLocalRandom."))
				}
			}
		}
	}
	return out
}

// AOG-SEC-007: TLS verification disabled.
func (jf *javaFile) sec007TLSDisabled() []model.Finding {
	var out []model.Finding
	// Known unsafe verifiers / trust strategies (both identifiers and type_identifiers for `new NoopHostnameVerifier()`)
	badTokens := []string{"NoopHostnameVerifier", "TrustAllStrategy", "TrustSelfSignedStrategy", "ALLOW_ALL_HOSTNAME_VERIFIER", "InsecureTrustManagerFactory"}
	reportedLines := make(map[int]bool)
	for _, id := range jf.descendantsOfType(jf.tree.Root(), "identifier", "type_identifier") {
		txt := jf.text(id)
		for _, bt := range badTokens {
			if txt == bt {
				if jf.ancestorOfType(id, "import_declaration") != nil {
					continue
				}
				// Don't flag method return type alone if constructor is on another line? Flagging the usage line once per line is ideal.
				if jf.nodeType(id) == "type_identifier" && jf.ancestorOfType(id, "object_creation_expression") == nil && jf.ancestorOfType(id, "field_access") == nil {
					continue
				}
				sl, _ := jf.linesOf(id)
				if reportedLines[sl] {
					continue
				}
				reportedLines[sl] = true
				out = append(out, jf.makeFinding("AOG-SEC-007", "TLS verification disabled",
					model.CategorySecurity, model.SeverityBlocker, id,
					fmt.Sprintf("Use of %s disables TLS certificate or hostname verification.", bt),
					"Remove the insecure verifier/trust strategy and rely on the platform truststore."))
			}
		}
	}
	// Empty checkServerTrusted
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		mn := jf.childByField(m, "name")
		if mn == nil || jf.text(mn) != "checkServerTrusted" {
			continue
		}
		body := jf.childByField(m, "body")
		if body != nil && isEmptyOrOnlyReturnBlock(jf, body) {
			out = append(out, jf.makeFinding("AOG-SEC-007", "TLS verification disabled",
				model.CategorySecurity, model.SeverityBlocker, m,
				"X509TrustManager.checkServerTrusted() has an empty body and accepts every certificate.",
				"Remove the custom TrustManager or add the private CA certificate to a truststore."))
		}
	}
	// HostnameVerifier verify() or lambda returning constant true
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		mn := jf.childByField(m, "name")
		if mn == nil || jf.text(mn) != "verify" {
			continue
		}
		if strings.Contains(jf.text(m), "SSLSession") {
			body := jf.childByField(m, "body")
			if body != nil && strings.TrimSpace(stripBraces(jf.text(body))) == "return true;" {
				out = append(out, jf.makeFinding("AOG-SEC-007", "TLS verification disabled",
					model.CategorySecurity, model.SeverityBlocker, m,
					"HostnameVerifier.verify() unconditionally returns true.",
					"Use the default HTTPS hostname verifier instead of accepting all hostnames."))
			}
		}
	}
	reAlwaysTrueLambda := regexp.MustCompile(`->\s*(\{\s*return\s+true\s*;\s*\}|true)\s*$`)
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok || (ci.name != "setHostnameVerifier" && ci.name != "setDefaultHostnameVerifier" && ci.name != "hostnameVerifier") {
			continue
		}
		if len(ci.args) > 0 && reAlwaysTrueLambda.MatchString(strings.TrimSpace(jf.text(ci.args[0]))) {
			out = append(out, jf.makeFinding("AOG-SEC-007", "TLS verification disabled",
				model.CategorySecurity, model.SeverityBlocker, call,
				"HostnameVerifier lambda unconditionally returns true.",
				"Remove the bypass lambda and keep default hostname verification."))
		}
	}
	// Methods returning HostnameVerifier or variables typed HostnameVerifier with always-true lambda
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		if rt := jf.childByField(m, "type"); rt != nil && simpleType(jf.text(rt)) == "HostnameVerifier" {
			for _, lam := range jf.descendantsOfType(m, "lambda_expression") {
				if reAlwaysTrueLambda.MatchString(strings.TrimSpace(jf.text(lam))) {
					out = append(out, jf.makeFinding("AOG-SEC-007", "TLS verification disabled",
						model.CategorySecurity, model.SeverityBlocker, lam,
						"HostnameVerifier lambda unconditionally returns true.",
						"Use the default HTTPS hostname verifier instead of accepting all hostnames."))
				}
			}
		}
	}
	for _, decl := range jf.descendantsOfType(jf.tree.Root(), "local_variable_declaration", "field_declaration") {
		if tn := jf.childByField(decl, "type"); tn != nil && simpleType(jf.text(tn)) == "HostnameVerifier" {
			for _, lam := range jf.descendantsOfType(decl, "lambda_expression") {
				if reAlwaysTrueLambda.MatchString(strings.TrimSpace(jf.text(lam))) {
					out = append(out, jf.makeFinding("AOG-SEC-007", "TLS verification disabled",
						model.CategorySecurity, model.SeverityBlocker, lam,
						"HostnameVerifier lambda unconditionally returns true.",
						"Use the default HTTPS hostname verifier instead of accepting all hostnames."))
				}
			}
		}
	}
	return out
}

func isEmptyOrOnlyReturnBlock(jf *javaFile, block *gotreesitter.Node) bool {
	for i := 0; i < block.NamedChildCount(); i++ {
		c := block.NamedChild(i)
		t := jf.nodeType(c)
		if t == "line_comment" || t == "block_comment" || t == "return_statement" {
			continue
		}
		return false
	}
	return true
}

func stripBraces(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	return strings.TrimSpace(s)
}

// AOG-SEC-008: Hard-coded secrets in literals and assignments.
func (jf *javaFile) sec008HardcodedSecrets() []model.Finding {
	sev := model.SeverityBlocker
	if jf.isTest {
		sev = model.SeverityMajor
	}
	var out []model.Finding
	reportedLines := make(map[int]bool)

	for _, lit := range jf.descendantsOfType(jf.tree.Root(), "string_literal", "text_block") {
		val := unquoteJavaString(jf.text(lit))
		sl, _ := jf.linesOf(lit)
		if formats := secrets.FindKnownFormats(val); len(formats) > 0 {
			reportedLines[sl] = true
			out = append(out, jf.makeFinding("AOG-SEC-008", "Hard-coded secret",
				model.CategorySecret, sev, lit,
				fmt.Sprintf("String literal contains a %s.", formats[0].Kind),
				"Load the secret from an environment variable or secret manager and rotate it if committed."))
			continue
		}
		if parent := lit.Parent(); parent != nil {
			pt := jf.nodeType(parent)
			var varName string
			if pt == "variable_declarator" {
				if nn := jf.childByField(parent, "name"); nn != nil {
					varName = jf.text(nn)
				}
			} else if pt == "assignment_expression" {
				if ln := jf.childByField(parent, "left"); ln != nil {
					varName = simpleType(jf.text(ln))
				}
			}
			if varName != "" && !reportedLines[sl] && secrets.IsHardcodedSecret(varName, val) {
				reportedLines[sl] = true
				out = append(out, jf.makeFinding("AOG-SEC-008", "Hard-coded secret",
					model.CategorySecret, sev, parent,
					fmt.Sprintf("Hard-coded secret literal assigned to '%s'.", varName),
					"Load the credential from configuration/environment or a secret manager instead of hard-coding it."))
			}
		}
	}
	return out
}

// AOG-SEC-009: Path from request input.
func (jf *javaFile) sec009PathTraversal() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		tainted := make(map[string]bool)
		for name, vb := range vars {
			if vb.hasReqAnn {
				tainted[name] = true
			}
			if vb.initNode != nil && strings.Contains(jf.text(vb.initNode), "getOriginalFilename(") {
				tainted[name] = true
			}
		}
		if len(tainted) == 0 && !strings.Contains(jf.text(m), "getOriginalFilename(") {
			continue
		}
		bodyText := jf.text(m)
		if strings.Contains(bodyText, ".normalize()") && strings.Contains(bodyText, ".startsWith(") {
			continue // validated against fixed base
		}
		checkArg := func(node *gotreesitter.Node, arg *gotreesitter.Node, api string) {
			if arg == nil {
				return
			}
			txt := jf.text(arg)
			hit := strings.Contains(txt, "getOriginalFilename(")
			if !hit {
				for _, id := range jf.descendantsOfType(arg, "identifier") {
					if tainted[jf.text(id)] {
						hit = true
						break
					}
				}
			}
			if hit {
				out = append(out, jf.makeFinding("AOG-SEC-009", "Path from request input",
					model.CategorySecurity, model.SeverityMajor, node,
					fmt.Sprintf("Request input flows directly into %s without path traversal validation.", api),
					"Resolve against a fixed base directory, call .normalize(), and verify the result startsWith(base)."))
			}
		}
		for _, create := range jf.descendantsOfType(m, "object_creation_expression") {
			tn := jf.childByField(create, "type")
			if tn == nil {
				continue
			}
			st := simpleType(jf.text(tn))
			if st == "File" || st == "FileInputStream" || st == "FileOutputStream" {
				for _, a := range jf.argNodes(jf.childByField(create, "arguments")) {
					checkArg(create, a, "new "+st)
				}
			}
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok {
				continue
			}
			if (ci.receiver == "Paths" && ci.name == "get") || (ci.receiver == "Path" && ci.name == "of") ||
				ci.name == "resolve" || ci.receiver == "Files" {
				for _, a := range ci.args {
					checkArg(call, a, ci.receiver+"."+ci.name)
				}
			}
		}
	}
	return out
}

// AOG-SEC-010: Sensitive data logged.
func (jf *javaFile) sec010SensitiveLogging() []model.Finding {
	logMethods := map[string]bool{
		"trace": true, "debug": true, "info": true, "warn": true, "error": true,
		"severe": true, "warning": true, "fine": true, "println": true, "print": true, "printf": true,
	}
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok || !logMethods[ci.name] {
			continue
		}
		isLogger := ci.receiver == "System.out" || ci.receiver == "System.err" ||
			regexp.MustCompile(`(?i)^(log|logger)$`).MatchString(simpleType(ci.receiver))
		if !isLogger {
			continue
		}
		for _, arg := range ci.args {
			for _, id := range jf.descendantsOfType(arg, "identifier") {
				name := jf.text(id)
				if secrets.LooksLikeSecretName(name) {
					out = append(out, jf.makeFinding("AOG-SEC-010", "Sensitive data logged",
						model.CategorySecurity, model.SeverityMajor, call,
						fmt.Sprintf("Sensitive identifier '%s' is passed to %s.%s().", name, ci.receiver, ci.name),
						"Omit sensitive values from logs or log a redacted placeholder."))
					break
				}
			}
		}
	}
	return out
}

// AOG-SEC-011: Web security weakened (Spring Security).
func (jf *javaFile) sec011WebSecurityWeakened() []model.Finding {
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok {
			continue
		}
		txt := jf.text(call)
		if ci.name == "csrf" && (strings.Contains(txt, "::disable") || strings.Contains(txt, ".disable()")) {
			out = append(out, jf.makeFinding("AOG-SEC-011", "Web security weakened",
				model.CategorySecurity, model.SeverityMajor, call,
				"CSRF protection is disabled globally.",
				"Keep CSRF protection enabled or exempt only stateless API paths with ignoringRequestMatchers()."))
		} else if ci.name == "disable" && strings.HasSuffix(ci.receiver, "csrf()") {
			out = append(out, jf.makeFinding("AOG-SEC-011", "Web security weakened",
				model.CategorySecurity, model.SeverityMajor, call,
				"csrf().disable() disables CSRF protection globally.",
				"Keep CSRF protection enabled or narrow exemptions with ignoringRequestMatchers()."))
		}
		if ci.name == "permitAll" && (strings.HasSuffix(ci.receiver, "anyRequest()") || strings.Contains(ci.receiver, `"/**"`)) {
			out = append(out, jf.makeFinding("AOG-SEC-011", "Web security weakened",
				model.CategorySecurity, model.SeverityMajor, call,
				"Authorization chain permits all requests indiscriminately.",
				"Require authentication by default and permit only specific public endpoints."))
		}
	}
	return out
}

// AOG-SEC-012: Permissive CORS with credentials.
func (jf *javaFile) sec012PermissiveCORS() []model.Finding {
	var out []model.Finding
	for _, ann := range jf.descendantsOfType(jf.tree.Root(), "annotation") {
		txt := jf.text(ann)
		if strings.Contains(txt, "CrossOrigin") && strings.Contains(txt, `"*"`) && strings.Contains(txt, "allowCredentials") && strings.Contains(txt, `"true"`) {
			out = append(out, jf.makeFinding("AOG-SEC-012", "Permissive CORS with credentials",
				model.CategorySecurity, model.SeverityCritical, ann,
				`@CrossOrigin allows wildcard origin "*" together with allowCredentials="true".`,
				"List explicit trusted origins instead of '*' when credentials are allowed."))
		}
	}
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		body := jf.text(m)
		hasWildcard := strings.Contains(body, `allowedOrigins("*")`) || strings.Contains(body, `addAllowedOrigin("*")`)
		hasCreds := strings.Contains(body, "allowCredentials(true)") || strings.Contains(body, "setAllowCredentials(true)")
		if hasWildcard && hasCreds {
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if ok && (ci.name == "allowedOrigins" || ci.name == "addAllowedOrigin") && strings.Contains(jf.text(call), `"*"`) {
					out = append(out, jf.makeFinding("AOG-SEC-012", "Permissive CORS with credentials",
						model.CategorySecurity, model.SeverityCritical, call,
						`CORS configuration combines wildcard origin "*" with allowCredentials(true).`,
						"Replace '*' with explicit allowed origins."))
					break
				}
			}
		}
	}
	return out
}

// AOG-SEC-013: LDAP / XPath / SpEL / ScriptEngine built by concatenation.
func (jf *javaFile) sec013LDAPXPathSpEL() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || len(ci.args) == 0 {
				continue
			}
			var targetArg *gotreesitter.Node
			switch {
			case ci.name == "search" && len(ci.args) >= 2 && (strings.Contains(strings.ToLower(ci.receiver), "dircontext") || strings.Contains(strings.ToLower(ci.receiver), "ctx") || strings.Contains(strings.ToLower(ci.receiver), "ldap")):
				targetArg = ci.args[1]
			case (ci.name == "compile" || ci.name == "evaluate") && strings.Contains(strings.ToLower(ci.receiver), "xpath"):
				targetArg = ci.args[0]
			case ci.name == "parseExpression":
				targetArg = ci.args[0]
			case ci.name == "eval" && strings.Contains(strings.ToLower(ci.receiver), "engine"):
				targetArg = ci.args[0]
			}
			if targetArg != nil && jf.isDynamicStringBuild(targetArg, m, vars, 0) {
				out = append(out, jf.makeFinding("AOG-SEC-013", "LDAP/XPath/EL built by concatenation",
					model.CategorySecurity, model.SeverityMajor, call,
					fmt.Sprintf("Dynamic expression concatenated into %s().", ci.name),
					"Keep the filter/expression constant and pass user input as bound parameters or variables."))
			}
		}
	}
	return out
}

// AOG-SEC-014: Open redirect.
func (jf *javaFile) sec014OpenRedirect() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		for _, ret := range jf.descendantsOfType(m, "return_statement") {
			txt := jf.text(ret)
			if strings.Contains(txt, `"redirect:"`) && strings.Contains(txt, "+") {
				if ret.NamedChildCount() > 0 && jf.isDynamicStringBuild(ret.NamedChild(0), m, vars, 0) {
					out = append(out, jf.makeFinding("AOG-SEC-014", "Open redirect",
						model.CategorySecurity, model.SeverityMajor, ret,
						`Redirect view name concatenates dynamic input after "redirect:".`,
						"Validate the redirect target against an allow-list of relative paths."))
				}
			}
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if ok && ci.name == "sendRedirect" && len(ci.args) == 1 && !jf.isEffectivelyConstant(ci.args[0], vars, 0) {
				out = append(out, jf.makeFinding("AOG-SEC-014", "Open redirect",
					model.CategorySecurity, model.SeverityMajor, call,
					"response.sendRedirect() uses a dynamic target URL.",
					"Validate the redirect URL against an allow-list of known destinations."))
			}
		}
	}
	return out
}

// AOG-SEC-015: Endpoint without authorization where siblings have it (Spring controllers).
func (jf *javaFile) sec015InconsistentAuth() []model.Finding {
	if !jf.hasSpring() {
		return nil
	}
	authAnns := []string{"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll"}
	mappingAnns := []string{"RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping"}

	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		if !jf.hasAnnotation(cls, "RestController", "Controller") || jf.hasAnnotation(cls, authAnns...) {
			continue
		}
		var handlers []*gotreesitter.Node
		var unprotected []*gotreesitter.Node
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			if !jf.hasAnnotation(m, mappingAnns...) {
				continue
			}
			handlers = append(handlers, m)
			if !jf.hasAnnotation(m, authAnns...) {
				unprotected = append(unprotected, m)
			}
		}
		if len(handlers) >= 3 && len(unprotected) == 1 {
			m := unprotected[0]
			mName := ""
			if mn := jf.childByField(m, "name"); mn != nil {
				mName = jf.text(mn)
			}
			out = append(out, jf.makeFinding("AOG-SEC-015", "Endpoint without authorization where siblings have it",
				model.CategorySecurity, model.SeverityMajor, m,
				fmt.Sprintf("Handler '%s' is the only endpoint in its controller without authorization.", mName),
				"Add the appropriate authorization annotation (@PreAuthorize/@Secured/@RolesAllowed) or @PermitAll if intentionally public."))
		}
	}
	return out
}
