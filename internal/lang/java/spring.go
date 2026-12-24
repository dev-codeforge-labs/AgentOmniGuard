package java

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/odvcencio/gotreesitter"
)

func (jf *javaFile) checkSpringAndConfig(projectRoot string) []model.Finding {
	if jf.isTest {
		return nil
	}
	var out []model.Finding
	// AOG-CFG-003 (hard-coded host in Java code) runs even outside Spring projects.
	out = append(out, jf.cfg003HardcodedHost()...)

	// Spring / JPA rules activate when Spring or JPA/Jakarta Persistence is present in the stack or file.
	if !jf.hasSpringOrJPA() {
		return out
	}

	mm := buildModuleModel(jf, projectRoot)

	out = append(out, jf.spr001ProxyAnnotationNoEffect()...)
	out = append(out, jf.spr002SelfInvocation()...)
	out = append(out, jf.spr003QueryInLoop(mm)...)
	out = append(out, jf.spr004EagerToMany()...)
	out = append(out, jf.spr005FindAllThenFilter()...)
	out = append(out, jf.spr006ExceptionSwallowedInTx()...)
	out = append(out, jf.spr007AsyncNonFutureReturn()...)
	out = append(out, jf.spr008EntityEqualityPitfalls()...)
	out = append(out, jf.spr009BlockingInReactive()...)
	out = append(out, jf.spr010EntityExposedDirectly(mm)...)
	out = append(out, jf.spr011CheckedExceptionWithoutRollback()...)
	out = append(out, jf.spr012WriteInReadOnlyTx()...)
	out = append(out, jf.spr013JavaxInJakarta()...)
	out = append(out, jf.spr014RequestBodyNotValidated(mm)...)
	out = append(out, jf.spr015DerivedQueryUnknownProperty(mm)...)
	out = append(out, jf.spr016JPQLUnknownEntityOrAttr(mm)...)
	out = append(out, jf.spr017UnpagedFindAll()...)
	return out
}

func (jf *javaFile) hasSpringOrJPA() bool {
	if jf.hasSpring() {
		return true
	}
	if jf.stack != nil && (jf.stack.HasFramework("jpa") || jf.stack.HasFramework("hibernate") || jf.stack.HasFramework("jakarta")) {
		return true
	}
	for _, imp := range jf.imports {
		if strings.HasPrefix(imp.path, "jakarta.persistence.") || strings.HasPrefix(imp.path, "javax.persistence.") ||
			strings.HasPrefix(imp.path, "jakarta.transaction.") || strings.HasPrefix(imp.path, "jakarta.validation.") ||
			strings.HasPrefix(imp.path, "jakarta.servlet.") || strings.HasPrefix(imp.path, "org.hibernate.") ||
			strings.HasPrefix(imp.path, "reactor.core.") {
			return true
		}
	}
	// Also detect annotations used via wildcard or FQN in file text.
	return strings.Contains(jf.src, "@Entity") || strings.Contains(jf.src, "@Transactional") ||
		strings.Contains(jf.src, "@RestController") || strings.Contains(jf.src, "@Controller") ||
		strings.Contains(jf.src, "JpaRepository") || strings.Contains(jf.src, "CrudRepository") ||
		strings.Contains(jf.src, "javax.persistence.") || strings.Contains(jf.src, "javax.validation.") ||
		strings.Contains(jf.src, "javax.servlet.") || strings.Contains(jf.src, "javax.transaction.")
}

func (jf *javaFile) isJakartaProject() bool {
	if jf.stack != nil {
		if jf.stack.HasFramework("jakarta") || jf.stack.HasFramework("spring-boot-3") || jf.stack.JavaRelease >= 17 {
			// Check stack frameworks for jakarta / spring-boot
		}
		if jf.stack.HasFramework("jakarta") {
			return true
		}
	}
	for _, imp := range jf.imports {
		if strings.HasPrefix(imp.path, "jakarta.") {
			return true
		}
	}
	// If stack explicitly marks spring-boot without javax-only legacy marker, treat Spring Boot 3+ / default Spring stack as Jakarta.
	if jf.stack != nil && jf.stack.HasFramework("spring-boot") {
		return true
	}
	return false
}

// AOG-SPR-001: Proxy annotation (@Transactional/@Async/@Cacheable/@CacheEvict/@Retryable) on private, final, or static method.
func (jf *javaFile) spr001ProxyAnnotationNoEffect() []model.Finding {
	proxyAnns := []string{"Transactional", "Async", "Cacheable", "CacheEvict", "CachePut", "Retryable"}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		if !jf.hasAnnotation(m, proxyAnns...) {
			continue
		}
		badMod := ""
		switch {
		case jf.hasModifier(m, "private"):
			badMod = "private"
		case jf.hasModifier(m, "final"):
			badMod = "final"
		case jf.hasModifier(m, "static"):
			badMod = "static"
		}
		if badMod != "" {
			out = append(out, jf.makeFinding("AOG-SPR-001", "Proxy annotation has no effect",
				model.CategoryFramework, model.SeverityCritical, m,
				fmt.Sprintf("Spring proxy annotation on a %s method is silently ignored at runtime.", badMod),
				"Make the method public, non-final, and non-static (or extract it to a separate bean)."))
		}
	}
	return out
}

// AOG-SPR-002: Self-invocation bypasses Spring proxy.
func (jf *javaFile) spr002SelfInvocation() []model.Finding {
	proxyAnns := []string{"Transactional", "Async", "Cacheable", "CacheEvict", "Retryable"}
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		classHasProxy := jf.hasAnnotation(cls, proxyAnns...)
		proxiedMethods := make(map[string][]string) // methodName -> list of proxy annotations
		var methods []*gotreesitter.Node
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			methods = append(methods, m)
			mn := jf.childByField(m, "name")
			if mn == nil {
				continue
			}
			var anns []string
			for _, a := range jf.annotationsOf(m) {
				for _, pa := range proxyAnns {
					if a.name == pa {
						anns = append(anns, pa)
					}
				}
			}
			if len(anns) > 0 {
				proxiedMethods[jf.text(mn)] = anns
			}
		}
		if len(proxiedMethods) == 0 {
			continue
		}
		for _, m := range methods {
			callerName := ""
			if mn := jf.childByField(m, "name"); mn != nil {
				callerName = jf.text(mn)
			}
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if !ok || (ci.receiver != "" && ci.receiver != "this") {
					continue
				}
				if ci.name == callerName {
					continue // direct recursion
				}
				calleeAnns, isProxied := proxiedMethods[ci.name]
				if !isProxied {
					continue
				}
				// Check if caller already carries at least one matching proxy annotation (or class-level @Transactional for @Transactional).
				missing := ""
				for _, pa := range calleeAnns {
					if !jf.hasAnnotation(m, pa) && !(pa == "Transactional" && classHasProxy) {
						missing = pa
						break
					}
				}
				if missing != "" {
					out = append(out, jf.makeFinding("AOG-SPR-002", "Self-invocation bypasses proxy",
						model.CategoryFramework, model.SeverityMajor, call,
						fmt.Sprintf("Direct self-call to @%s method '%s()' bypasses the Spring proxy.", missing, ci.name),
						"Move the annotated method into a separate @Service bean and call it through an injected reference."))
				}
			}
		}
	}
	return out
}

// AOG-SPR-003: Query inside a loop (N+1) + lazy to-many getter in loop (INFO).
func (jf *javaFile) spr003QueryInLoop(mm *moduleModel) []model.Finding {
	toManyGetters := make(map[string]bool)
	for _, jt := range mm.byClassName {
		for _, f := range jt.fields {
			if f.isToMany && len(f.name) > 0 {
				toManyGetters["get"+strings.ToUpper(f.name[:1])+f.name[1:]] = true
			}
		}
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		reportedLines := make(map[int]bool)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			if !jf.isInsideLoop(call) {
				continue
			}
			ci, ok := jf.parseCall(call)
			if !ok || ci.recNode == nil {
				continue
			}
			recIdent := strings.TrimPrefix(rootReceiverIdent(jf, ci.recNode), "this.")
			recType := ""
			if vb, ok := vars[recIdent]; ok {
				recType = vb.typeName
			}
			isDataAccess := reQueryRec.MatchString(recType) || reQueryRec.MatchString(recIdent)
			sl, _ := jf.linesOf(call)
			if isDataAccess && !reportedLines[sl] {
				reportedLines[sl] = true
				out = append(out, jf.makeFinding("AOG-SPR-003", "Query inside a loop (N+1)",
					model.CategoryFramework, model.SeverityMajor, call,
					fmt.Sprintf("Database call %s.%s() inside a loop causes N+1 queries.", recIdent, ci.name),
					"Fetch all required rows in a single batch query (findAllById, JOIN FETCH, or @EntityGraph) before the loop."))
				continue
			}
			if len(ci.args) == 0 && toManyGetters[ci.name] && !reportedLines[sl] {
				reportedLines[sl] = true
				out = append(out, jf.makeFinding("AOG-SPR-003", "Query inside a loop (N+1)",
					model.CategoryFramework, model.SeverityInfo, call,
					fmt.Sprintf("Accessing lazy to-many association %s() inside a loop may trigger N+1 queries.", ci.name),
					"Load the association eagerly for this use case with JOIN FETCH or @EntityGraph."))
			}
		}
	}
	return out
}

// AOG-SPR-004: Eager @OneToMany or @ManyToMany association.
func (jf *javaFile) spr004EagerToMany() []model.Finding {
	var out []model.Finding
	for _, ann := range jf.descendantsOfType(jf.tree.Root(), "annotation") {
		nameNode := jf.childByField(ann, "name")
		if nameNode == nil {
			continue
		}
		n := simpleType(jf.text(nameNode))
		if (n == "OneToMany" || n == "ManyToMany") && strings.Contains(jf.text(ann), "FetchType.EAGER") {
			out = append(out, jf.makeFinding("AOG-SPR-004", "Eager to-many association",
				model.CategoryFramework, model.SeverityMajor, ann,
				fmt.Sprintf("@%s(fetch = FetchType.EAGER) loads the entire collection on every entity fetch.", n),
				"Use FetchType.LAZY (the default) and fetch explicitly with JOIN FETCH or @EntityGraph when needed."))
		}
	}
	return out
}

// AOG-SPR-005: Load all with findAll() then filter in memory.
func (jf *javaFile) spr005FindAllThenFilter() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		mTxt := jf.text(m)
		hasInMemFilter := strings.Contains(mTxt, ".filter(") ||
			(len(jf.descendantsOfType(m, "enhanced_for_statement", "for_statement")) > 0 && len(jf.descendantsOfType(m, "if_statement")) > 0)
		if !hasInMemFilter {
			continue
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || ci.name != "findAll" || len(ci.args) != 0 {
				continue
			}
			out = append(out, jf.makeFinding("AOG-SPR-005", "Load all then filter in memory",
				model.CategoryFramework, model.SeverityMajor, call,
				"Unbounded findAll() is filtered in memory instead of in the database.",
				"Push the filter condition into a derived query, @Query, Specification, or Pageable."))
		}
	}
	return out
}

// AOG-SPR-006: Exception swallowed inside a @Transactional method or class.
func (jf *javaFile) spr006ExceptionSwallowedInTx() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		classTx := jf.hasAnnotation(cls, "Transactional") && !jf.isTransactionSuspended(cls)
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			if jf.isTransactionSuspended(m) {
				continue
			}
			if !classTx && !jf.hasAnnotation(m, "Transactional") {
				continue
			}
			for _, cc := range jf.descendantsOfType(m, "catch_clause") {
				body := jf.childByField(cc, "body")
				if body == nil {
					continue
				}
				if len(jf.descendantsOfType(body, "throw_statement")) > 0 {
					continue
				}
				if strings.Contains(jf.text(body), "setRollbackOnly(") {
					continue
				}
				out = append(out, jf.makeFinding("AOG-SPR-006", "Exception swallowed in a transaction",
					model.CategoryFramework, model.SeverityMajor, cc,
					"Catch block inside @Transactional swallows the exception without rethrowing or calling setRollbackOnly().",
					"Rethrow the exception or call TransactionAspectSupport.currentTransactionStatus().setRollbackOnly()."))
			}
		}
	}
	return out
}

// AOG-SPR-007: @Async method with a non-void/non-Future return type.
func (jf *javaFile) spr007AsyncNonFutureReturn() []model.Finding {
	allowed := map[string]bool{
		"void": true, "Future": true, "CompletableFuture": true, "ListenableFuture": true, "CompletionStage": true,
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		if !jf.hasAnnotation(m, "Async") {
			continue
		}
		rt := jf.childByField(m, "type")
		if rt == nil {
			continue
		}
		st := simpleType(jf.text(rt))
		if !allowed[st] {
			out = append(out, jf.makeFinding("AOG-SPR-007", "@Async with a non-future return",
				model.CategoryFramework, model.SeverityMajor, m,
				fmt.Sprintf("@Async method returns %s; Spring proxies return null to callers for non-Future return types.", st),
				"Change the return type to void or CompletableFuture<T>."))
		}
	}
	return out
}

// AOG-SPR-008: JPA @Entity equality pitfalls.
func (jf *javaFile) spr008EntityEqualityPitfalls() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		if !jf.hasAnnotation(cls, "Entity") {
			continue
		}
		for _, a := range jf.annotationsOf(cls) {
			if a.name == "Data" {
				out = append(out, jf.makeFinding("AOG-SPR-008", "Entity equality pitfalls",
					model.CategoryFramework, model.SeverityMajor, a.node,
					"Lombok @Data on a JPA @Entity generates equals/hashCode/toString that break proxies and lazy collections.",
					"Replace @Data with @Getter/@Setter and write an explicit null-safe or business-key equals/hashCode."))
			} else if a.name == "EqualsAndHashCode" && !strings.Contains(a.text, "onlyExplicitlyIncluded") {
				out = append(out, jf.makeFinding("AOG-SPR-008", "Entity equality pitfalls",
					model.CategoryFramework, model.SeverityMajor, a.node,
					"@EqualsAndHashCode on a JPA @Entity without onlyExplicitlyIncluded = true includes lazy associations and mutable fields.",
					"Use @EqualsAndHashCode(onlyExplicitlyIncluded = true) with a business key, or implement equals/hashCode explicitly."))
			}
		}
		// Check @GeneratedValue id field used in Objects.equals(id, other.id) without null guard.
		genIDs := make(map[string]bool)
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration") != cls {
				continue
			}
			if jf.hasAnnotation(f, "GeneratedValue") {
				for _, d := range jf.childrenOfType(f, "variable_declarator") {
					if nn := jf.childByField(d, "name"); nn != nil {
						genIDs[jf.text(nn)] = true
					}
				}
			}
		}
		if len(genIDs) > 0 {
			for _, m := range jf.descendantsOfType(cls, "method_declaration") {
				if jf.ancestorOfType(m, "class_declaration") != cls {
					continue
				}
				mn := jf.childByField(m, "name")
				if mn == nil || jf.text(mn) != "equals" {
					continue
				}
				mTxt := jf.text(m)
				for idName := range genIDs {
					usesID := strings.Contains(mTxt, "Objects.equals("+idName) || strings.Contains(mTxt, "Objects.equals(this."+idName) ||
						strings.Contains(mTxt, idName+".equals(")
					hasNullGuard := strings.Contains(mTxt, idName+" != null") || strings.Contains(mTxt, "this."+idName+" != null") ||
						strings.Contains(mTxt, "null != "+idName) || strings.Contains(mTxt, idName+" == null")
					if usesID && !hasNullGuard {
						out = append(out, jf.makeFinding("AOG-SPR-008", "Entity equality pitfalls",
							model.CategoryFramework, model.SeverityMajor, m,
							fmt.Sprintf("equals() compares @GeneratedValue '%s' without guarding against null (two transient entities compare equal).", idName),
							fmt.Sprintf("Require %s != null && Objects.equals(%s, other.%s), or compare by natural business key.", idName, idName, idName)))
						break
					}
				}
			}
		}
	}
	return out
}

// AOG-SPR-009: Blocking call in a reactive Mono/Flux pipeline.
func (jf *javaFile) spr009BlockingInReactive() []model.Finding {
	reactiveOps := map[string]bool{
		"map": true, "flatMap": true, "concatMap": true, "switchMap": true,
		"filter": true, "doOnNext": true, "doOnSuccess": true, "subscribe": true,
		"fromCallable": true, "defer": true, "handle": true, "flatMapMany": true,
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		retReactive := false
		if rt := jf.childByField(m, "type"); rt != nil {
			st := simpleType(jf.text(rt))
			retReactive = st == "Mono" || st == "Flux" || st == "Publisher"
		}
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok {
				continue
			}
			// Direct .block() / .blockFirst() / .blockLast() inside a reactive-returning method.
			if (ci.name == "block" || ci.name == "blockFirst" || ci.name == "blockLast") && retReactive {
				out = append(out, jf.makeFinding("AOG-SPR-009", "Blocking call in reactive pipeline",
					model.CategoryFramework, model.SeverityMajor, call,
					fmt.Sprintf(".%s() blocks the reactive event-loop thread inside a Mono/Flux method.", ci.name),
					"Compose asynchronously with flatMap/map instead of calling .block()."))
				continue
			}
			// Blocking work inside a lambda passed to Mono/Flux operator.
			if !reactiveOps[ci.name] || len(ci.args) == 0 {
				continue
			}
			isReactiveChain := retReactive || strings.Contains(ci.receiver, "Mono.") || strings.Contains(ci.receiver, "Flux.")
			if !isReactiveChain && ci.recNode != nil {
				rootRec := strings.TrimPrefix(rootReceiverIdent(jf, ci.recNode), "this.")
				if vb, ok := vars[rootRec]; ok && (vb.typeName == "Mono" || vb.typeName == "Flux") {
					isReactiveChain = true
				}
			}
			if !isReactiveChain {
				continue
			}
			// Skip if .subscribeOn(Schedulers.boundedElastic()) is chained on the same statement.
			if stmt := jf.ancestorOfType(call, "return_statement", "local_variable_declaration", "expression_statement"); stmt != nil {
				if strings.Contains(jf.text(stmt), "boundedElastic") {
					continue
				}
			}
			for _, arg := range ci.args {
				if jf.nodeType(arg) != "lambda_expression" {
					continue
				}
				lamTxt := jf.text(arg)
				if strings.Contains(lamTxt, "Thread.sleep(") || strings.Contains(lamTxt, ".block(") ||
					strings.Contains(lamTxt, ".blockFirst(") || strings.Contains(lamTxt, ".blockLast(") {
					out = append(out, jf.makeFinding("AOG-SPR-009", "Blocking call in reactive pipeline",
						model.CategoryFramework, model.SeverityMajor, arg,
						"Blocking call inside a reactive Mono/Flux operator starves Netty event-loop threads.",
						"Use reactive equivalents (e.g. Mono.delay) or offload to Schedulers.boundedElastic()."))
					break
				}
				for _, inner := range jf.descendantsOfType(arg, "method_invocation") {
					ici, ok := jf.parseCall(inner)
					if !ok || ici.recNode == nil {
						continue
					}
					rName := strings.TrimPrefix(rootReceiverIdent(jf, ici.recNode), "this.")
					rType := ""
					if vb, ok := vars[rName]; ok {
						rType = vb.typeName
					}
					if strings.HasPrefix(rType, "Reactive") || strings.Contains(strings.ToLower(rType), "reactive") || strings.Contains(strings.ToLower(rName), "reactive") {
						continue
					}
					if rType == "JdbcTemplate" || rType == "RestTemplate" || rType == "EntityManager" || reQueryRec.MatchString(rType) || reQueryRec.MatchString(rName) {
						out = append(out, jf.makeFinding("AOG-SPR-009", "Blocking call in reactive pipeline",
							model.CategoryFramework, model.SeverityMajor, inner,
							fmt.Sprintf("Blocking JDBC/repository call on '%s' inside a reactive operator.", rName),
							"Use a reactive repository/WebClient or offload to Schedulers.boundedElastic()."))
						break
					}
				}
			}
		}
	}
	return out
}

// AOG-SPR-010: JPA @Entity exposed directly as controller @RequestBody or return type.
func (jf *javaFile) spr010EntityExposedDirectly(mm *moduleModel) []model.Finding {
	mappingAnns := []string{"RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping"}
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		if !jf.hasAnnotation(cls, "RestController", "Controller") {
			continue
		}
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls || !jf.hasAnnotation(m, mappingAnns...) {
				continue
			}
			// Return type (direct or wrapped in ResponseEntity<T>, List<T>, Page<T>, Optional<T>, etc.)
			if rt := jf.childByField(m, "type"); rt != nil {
				if ent := findEntityInTypeText(jf.text(rt), mm); ent != "" {
					out = append(out, jf.makeFinding("AOG-SPR-010", "Entity exposed directly",
						model.CategoryFramework, model.SeverityInfo, m,
						fmt.Sprintf("Controller handler returns JPA @Entity '%s' directly.", ent),
						"Map the entity to a dedicated response DTO before returning it."))
				}
			}
			// @RequestBody parameters
			if params := jf.childByField(m, "parameters"); params != nil {
				for _, fp := range jf.descendantsOfType(params, "formal_parameter") {
					if !jf.hasAnnotation(fp, "RequestBody") {
						continue
					}
					if tn := jf.childByField(fp, "type"); tn != nil {
						if ent := findEntityInTypeText(jf.text(tn), mm); ent != "" {
							out = append(out, jf.makeFinding("AOG-SPR-010", "Entity exposed directly",
								model.CategoryFramework, model.SeverityInfo, fp,
								fmt.Sprintf("Controller binds @RequestBody directly to JPA @Entity '%s' (mass-assignment risk).", ent),
								"Bind @RequestBody to a dedicated request DTO and map allowed fields explicitly."))
						}
					}
				}
			}
		}
	}
	return out
}

func findEntityInTypeText(raw string, mm *moduleModel) string {
	// Check outer type and any nested generic type arguments (e.g. ResponseEntity<List<Order>>).
	reIdent := regexp.MustCompile(`\b[A-Z][A-Za-z0-9_]*\b`)
	for _, tok := range reIdent.FindAllString(raw, -1) {
		if jt, ok := mm.byClassName[tok]; ok && jt.isEntity {
			return tok
		}
	}
	return ""
}

// AOG-SPR-011: Checked exception declared in throws of @Transactional without rollbackFor.
func (jf *javaFile) spr011CheckedExceptionWithoutRollback() []model.Finding {
	knownChecked := map[string]bool{
		"Exception": true, "IOException": true, "SQLException": true, "TimeoutException": true,
		"InterruptedException": true, "ParseException": true, "GeneralSecurityException": true,
		"ReflectiveOperationException": true, "ClassNotFoundException": true, "NoSuchMethodException": true,
		"IllegalAccessException": true, "InstantiationException": true, "InvocationTargetException": true,
		"URISyntaxException": true, "MalformedURLException": true, "FileNotFoundException": true,
		"EOFException": true, "ExecutionException": true, "BrokenBarrierException": true,
		"MessagingException": true, "JAXBException": true, "SAXException": true,
		"ParserConfigurationException": true, "TransformerException": true, "CertificateException": true,
		"KeyManagementException": true, "NoSuchAlgorithmException": true,
	}
	// Detect local exception subclasses so shadowed names (e.g. `class TimeoutException extends RuntimeException`)
	// and module-defined checked exceptions (`class InsufficientFundsException extends Exception`) are classified accurately.
	localUnchecked := make(map[string]bool)
	localChecked := make(map[string]bool)
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		cn := jf.childByField(cls, "name")
		sc := jf.childByField(cls, "superclass")
		if cn != nil && sc != nil {
			sup := simpleType(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(jf.text(sc)), "extends")))
			if sup == "RuntimeException" || strings.HasSuffix(sup, "RuntimeException") || sup == "Error" {
				localUnchecked[jf.text(cn)] = true
			} else if knownChecked[sup] {
				localChecked[jf.text(cn)] = true
			}
		}
	}

	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		classTxAnn := jf.findAnnotation(cls, "Transactional")
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			if jf.hasModifier(m, "private") {
				continue
			}
			txAnn := jf.findAnnotation(m, "Transactional")
			if txAnn == nil {
				txAnn = classTxAnn
			}
			if txAnn == nil {
				continue
			}
			if strings.Contains(txAnn.text, "readOnly") && strings.Contains(txAnn.text, "true") {
				continue
			}
			if strings.Contains(txAnn.text, "NOT_SUPPORTED") || strings.Contains(txAnn.text, "NEVER") {
				continue
			}
			throwsNodes := jf.childrenOfType(m, "throws")
			if len(throwsNodes) == 0 {
				continue
			}
			for _, ti := range jf.descendantsOfType(throwsNodes[0], "type_identifier", "scoped_type_identifier") {
				exName := simpleType(jf.text(ti))
				if localUnchecked[exName] || (!knownChecked[exName] && !localChecked[exName]) {
					continue
				}
				if rollbackCovers(txAnn.text, exName) {
					continue
				}
				out = append(out, jf.makeFinding("AOG-SPR-011", "Checked exception without rollback",
					model.CategoryFramework, model.SeverityMajor, m,
					fmt.Sprintf("@Transactional method throws checked %s without rollbackFor/rollbackOn (Spring commits on checked exceptions by default).", exName),
					fmt.Sprintf("Add @Transactional(rollbackFor = %s.class) or wrap in an unchecked exception.", exName)))
				break
			}
		}
	}
	return out
}

var checkedSupertype = map[string]string{
	"FileNotFoundException":     "IOException",
	"EOFException":              "IOException",
	"MalformedURLException":     "IOException",
	"CertificateException":      "GeneralSecurityException",
	"KeyManagementException":    "GeneralSecurityException",
	"NoSuchAlgorithmException":  "GeneralSecurityException",
	"ClassNotFoundException":    "ReflectiveOperationException",
	"NoSuchMethodException":     "ReflectiveOperationException",
	"IllegalAccessException":    "ReflectiveOperationException",
	"InstantiationException":    "ReflectiveOperationException",
	"InvocationTargetException": "ReflectiveOperationException",
}

func rollbackCovers(annText, exName string) bool {
	if !strings.Contains(annText, "rollbackFor") && !strings.Contains(annText, "rollbackOn") {
		return false
	}
	reCatchAll := regexp.MustCompile(`\b(?:java\.lang\.)?(?:Exception|Throwable)\.class\b`)
	if reCatchAll.MatchString(annText) {
		return true
	}
	for cur := exName; cur != ""; cur = checkedSupertype[cur] {
		reExact := regexp.MustCompile(`\b` + regexp.QuoteMeta(cur) + `\.class\b`)
		if reExact.MatchString(annText) || strings.Contains(annText, `"`+cur+`"`) {
			return true
		}
	}
	return false
}

func (jf *javaFile) findAnnotation(decl *gotreesitter.Node, name string) *annInfo {
	for _, a := range jf.annotationsOf(decl) {
		if a.name == name {
			cp := a
			return &cp
		}
	}
	return nil
}

// AOG-SPR-012: Write operation inside @Transactional(readOnly = true).
func (jf *javaFile) spr012WriteInReadOnlyTx() []model.Finding {
	writePrefixes := []string{"save", "delete", "remove", "persist", "merge", "update", "insert", "batchUpdate", "create", "bulkUpdate"}
	isWriteMethod := func(name string) bool {
		for _, p := range writePrefixes {
			if name == p || (strings.HasPrefix(name, p) && len(name) > len(p) && name[len(p)] >= 'A' && name[len(p)] <= 'Z') {
				return true
			}
		}
		return false
	}
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		classTx := jf.findAnnotation(cls, "Transactional")
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			tx := jf.findAnnotation(m, "Transactional")
			if tx == nil {
				tx = classTx
			}
			if tx == nil || !regexp.MustCompile(`readOnly\s*=\s*true`).MatchString(tx.text) {
				continue
			}
			vars := jf.collectScopeVars(m)
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if !ok || ci.recNode == nil || !isWriteMethod(ci.name) {
					continue
				}
				recName := strings.TrimPrefix(rootReceiverIdent(jf, ci.recNode), "this.")
				recType := ""
				if vb, ok := vars[recName]; ok {
					recType = vb.typeName
				}
				if reQueryRec.MatchString(recType) || reQueryRec.MatchString(recName) {
					out = append(out, jf.makeFinding("AOG-SPR-012", "Write in a read-only transaction",
						model.CategoryFramework, model.SeverityMajor, call,
						fmt.Sprintf("Write call %s.%s() executes inside @Transactional(readOnly = true).", recName, ci.name),
						"Remove readOnly = true or move the write into a read-write @Transactional method."))
				}
			}
		}
	}
	return out
}

// AOG-SPR-013: Legacy javax.* EE API used in a Jakarta project.
func (jf *javaFile) spr013JavaxInJakarta() []model.Finding {
	if !jf.isJakartaProject() {
		return nil
	}
	forbiddenPrefixes := []string{
		"javax.persistence.", "javax.validation.", "javax.servlet.", "javax.ws.rs.", "javax.transaction.Transactional",
	}
	isForbidden := func(path string) bool {
		for _, p := range forbiddenPrefixes {
			if strings.HasPrefix(path, p) || path == strings.TrimSuffix(p, ".") {
				return true
			}
		}
		return false
	}

	var out []model.Finding
	reportedLines := make(map[int]bool)
	for _, imp := range jf.imports {
		if isForbidden(imp.path) {
			reportedLines[imp.line] = true
			out = append(out, jf.makeFindingAt("AOG-SPR-013", "javax API in a Jakarta project",
				model.CategoryFramework, model.SeverityCritical, imp.line, 1, imp.line,
				fmt.Sprintf("Legacy import '%s' in a Jakarta EE / Spring Boot 3+ project.", imp.path),
				fmt.Sprintf("Replace with '%s'.", strings.Replace(imp.path, "javax.", "jakarta.", 1))))
		}
	}
	// Also detect fully-qualified references like @javax.validation.constraints.NotNull
	reFQN := regexp.MustCompile(`\bjavax\.(persistence|validation|servlet|ws\.rs|transaction\.Transactional)\b`)
	for i, line := range jf.lines {
		ln := i + 1
		if reportedLines[ln] {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "import ") {
			continue
		}
		if m := reFQN.FindString(line); m != "" {
			reportedLines[ln] = true
			out = append(out, jf.makeFindingAt("AOG-SPR-013", "javax API in a Jakarta project",
				model.CategoryFramework, model.SeverityCritical, ln, 1, ln,
				fmt.Sprintf("Fully-qualified legacy API '%s' used in a Jakarta project.", m),
				fmt.Sprintf("Replace '%s' with '%s'.", m, strings.Replace(m, "javax.", "jakarta.", 1))))
		}
	}
	return out
}

// AOG-SPR-014: @RequestBody without @Valid/@Validated on a Bean-Validation-constrained type (non-PATCH).
func (jf *javaFile) spr014RequestBodyNotValidated(mm *moduleModel) []model.Finding {
	mappingAnns := []string{"RequestMapping", "PostMapping", "PutMapping", "GetMapping", "DeleteMapping"}
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		if !jf.hasAnnotation(cls, "RestController", "Controller") {
			continue
		}
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			// PATCH handlers are exempt (partial updates).
			if jf.hasAnnotation(m, "PatchMapping") {
				continue
			}
			if rm := jf.findAnnotation(m, "RequestMapping"); rm != nil && strings.Contains(rm.text, "RequestMethod.PATCH") {
				continue
			}
			if !jf.hasAnnotation(m, mappingAnns...) {
				continue
			}
			params := jf.childByField(m, "parameters")
			if params == nil {
				continue
			}
			for _, fp := range jf.descendantsOfType(params, "formal_parameter") {
				if !jf.hasAnnotation(fp, "RequestBody") || jf.hasAnnotation(fp, "Valid", "Validated") {
					continue
				}
				tn := jf.childByField(fp, "type")
				if tn == nil {
					continue
				}
				st := simpleType(jf.text(tn))
				if mm.constrainedTypes[st] {
					out = append(out, jf.makeFinding("AOG-SPR-014", "Request body not validated",
						model.CategoryFramework, model.SeverityMajor, fp,
						fmt.Sprintf("@RequestBody parameter of constrained type '%s' lacks @Valid/@Validated.", st),
						"Annotate the @RequestBody parameter with @Valid so Bean Validation constraints are enforced."))
				}
			}
		}
	}
	return out
}

// --- AOG-SPR-015: Spring Data derived queries ---

var (
	reDerivedPrefix = regexp.MustCompile(`^(?:find|read|get|query|search|stream|count|exists|delete|remove)(?:First\d*|Top\d*)?(?:Distinct)?By(.+)$`)
	reSpecialParam  = map[string]bool{"Pageable": true, "Sort": true, "Limit": true, "ScrollPosition": true, "Class": true}
)

type derivedOp struct {
	suffix string
	params int
}

// Ordered longest-first so suffix matching is unambiguous.
var derivedOps = []derivedOp{
	{"IsNotNull", 0}, {"NotNull", 0}, {"IsNull", 0}, {"Null", 0},
	{"IsNotEmpty", 0}, {"NotEmpty", 0}, {"IsEmpty", 0}, {"Empty", 0},
	{"IsTrue", 0}, {"True", 0}, {"IsFalse", 0}, {"False", 0},
	{"GreaterThanEqual", 1}, {"LessThanEqual", 1},
	{"GreaterThan", 1}, {"LessThan", 1},
	{"NotContaining", 1}, {"IsNotContaining", 1}, {"Containing", 1}, {"IsContaining", 1}, {"Contains", 1},
	{"StartingWith", 1}, {"IsStartingWith", 1}, {"StartsWith", 1},
	{"EndingWith", 1}, {"IsEndingWith", 1}, {"EndsWith", 1},
	{"NotLike", 1}, {"IsNotLike", 1}, {"Like", 1}, {"IsLike", 1},
	{"NotIn", 1}, {"IsNotIn", 1}, {"In", 1}, {"IsIn", 1},
	{"NotBetween", 2}, {"Between", 2},
	{"Regex", 1}, {"MatchesRegex", 1}, {"Matches", 1},
	{"Before", 1}, {"IsBefore", 1}, {"After", 1}, {"IsAfter", 1},
	{"Near", 1}, {"Within", 1},
	{"IsNot", 1}, {"Not", 1}, {"IsEquals", 1}, {"Equals", 1}, {"Is", 1},
}

func (jf *javaFile) spr015DerivedQueryUnknownProperty(mm *moduleModel) []model.Finding {
	repoBaseTypes := []string{
		"JpaRepository", "CrudRepository", "PagingAndSortingRepository", "ListCrudRepository",
		"ListPagingAndSortingRepository", "ReactiveCrudRepository", "ReactiveSortingRepository", "Repository",
	}
	var out []model.Finding
	for _, iface := range jf.descendantsOfType(jf.tree.Root(), "interface_declaration") {
		entityClass := jf.repoEntityType(iface, repoBaseTypes)
		if entityClass == "" {
			continue
		}
		jt, known := mm.byClassName[entityClass]
		if !known {
			continue // entity outside module model -> stay silent
		}

		for _, m := range jf.descendantsOfType(iface, "method_declaration") {
			if jf.ancestorOfType(m, "interface_declaration") != iface {
				continue
			}
			// Skip methods with explicit @Query, @Override (custom fragment/inherited), @Procedure, or default/static implementations.
			if jf.hasAnnotation(m, "Query", "Override", "Procedure") || jf.hasModifier(m, "default") || jf.hasModifier(m, "static") {
				continue
			}
			if jf.childByField(m, "body") != nil {
				continue
			}
			mn := jf.childByField(m, "name")
			if mn == nil {
				continue
			}
			methodName := jf.text(mn)
			match := reDerivedPrefix.FindStringSubmatch(methodName)
			if match == nil {
				continue
			}
			rest := match[1]
			// Strip trailing AllIgnoreCase / AllIgnoringCase
			rest = strings.TrimSuffix(rest, "AllIgnoreCase")
			rest = strings.TrimSuffix(rest, "AllIgnoringCase")

			// Split optional OrderBy clause.
			predPart := rest
			orderPart := ""
			if idx := strings.Index(rest, "OrderBy"); idx >= 0 {
				predPart = rest[:idx]
				orderPart = rest[idx+len("OrderBy"):]
			}

			// Parse predicate conditions separated by And / Or (at camelCase boundaries).
			neededParams := 0
			badProp := ""
			badReason := ""
			if predPart != "" {
				conds := splitDerivedConditions(predPart)
				for _, cond := range conds {
					propSeg, nParams := stripDerivedOperator(cond)
					neededParams += nParams
					if propSeg == "" {
						continue
					}
					st, bad := mm.resolveDerivedPath(jt, propSeg)
					if st == propUnknown {
						badProp = bad
						badReason = fmt.Sprintf("Derived query '%s' references unknown property '%s' on entity %s.", methodName, bad, jt.className)
						break
					} else if st == propTransient {
						badProp = bad
						badReason = fmt.Sprintf("Derived query '%s' references @Transient property '%s' on entity %s.", methodName, bad, jt.className)
						break
					}
				}
			}

			// Validate OrderBy property paths if predicates were OK.
			if badProp == "" && orderPart != "" {
				for _, op := range splitOrderByProps(orderPart) {
					st, bad := mm.resolveDerivedPath(jt, op)
					if st == propUnknown {
						badProp = bad
						badReason = fmt.Sprintf("Derived query '%s' OrderBy references unknown property '%s' on entity %s.", methodName, bad, jt.className)
						break
					} else if st == propTransient {
						badProp = bad
						badReason = fmt.Sprintf("Derived query '%s' OrderBy references @Transient property '%s' on entity %s.", methodName, bad, jt.className)
						break
					}
				}
			}

			if badProp != "" {
				out = append(out, jf.makeFinding("AOG-SPR-015", "Derived query on an unknown property",
					model.CategoryFramework, model.SeverityBlocker, m, badReason,
					fmt.Sprintf("Use exact persistent field names of %s or write an explicit @Query.", jt.className)))
				continue
			}

			// Check parameter count (excluding Pageable/Sort/Limit/Class<T>).
			actualParams := 0
			if params := jf.childByField(m, "parameters"); params != nil {
				for _, fp := range jf.descendantsOfType(params, "formal_parameter") {
					if tn := jf.childByField(fp, "type"); tn != nil && reSpecialParam[simpleType(jf.text(tn))] {
						continue
					}
					actualParams++
				}
			}
			if actualParams < neededParams {
				out = append(out, jf.makeFinding("AOG-SPR-015", "Derived query on an unknown property",
					model.CategoryFramework, model.SeverityBlocker, m,
					fmt.Sprintf("Derived query '%s' consumes %d parameter(s) but only %d declared.", methodName, neededParams, actualParams),
					"Declare one parameter per condition value in order (Between takes two; IsNull/True/False take none)."))
			}
		}
	}
	return out
}

func (jf *javaFile) repoEntityType(iface *gotreesitter.Node, repoBases []string) string {
	for i := 0; i < iface.ChildCount(); i++ {
		c := iface.Child(i)
		if jf.nodeType(c) != "extends_interfaces" {
			continue
		}
		txt := jf.text(c)
		for _, base := range repoBases {
			re := regexp.MustCompile(`\b` + base + `\s*<\s*([A-Za-z0-9_$.]+)`)
			if m := re.FindStringSubmatch(txt); m != nil {
				return simpleType(m[1])
			}
		}
	}
	return ""
}

func splitDerivedConditions(s string) []string {
	var parts []string
	start := 0
	for i := 1; i < len(s); i++ {
		if strings.HasPrefix(s[i:], "And") && i+3 < len(s) && s[i+3] >= 'A' && s[i+3] <= 'Z' {
			parts = append(parts, s[start:i])
			start = i + 3
			i = start - 1
		} else if strings.HasPrefix(s[i:], "Or") && i+2 < len(s) && s[i+2] >= 'A' && s[i+2] <= 'Z' {
			// Avoid splitting inside "Order" (already split) or words like "Origin" (next char is lowercase).
			parts = append(parts, s[start:i])
			start = i + 2
			i = start - 1
		}
	}
	if start < len(s) {
		parts = append(parts, s[start:])
	}
	return parts
}

func stripDerivedOperator(cond string) (string, int) {
	c := strings.TrimSuffix(cond, "IgnoreCase")
	c = strings.TrimSuffix(c, "IgnoringCase")
	for _, op := range derivedOps {
		if len(c) > len(op.suffix) && strings.HasSuffix(c, op.suffix) {
			return c[:len(c)-len(op.suffix)], op.params
		}
	}
	return c, 1
}

func splitOrderByProps(orderPart string) []string {
	var out []string
	cur := orderPart
	for cur != "" {
		ascIdx := strings.Index(cur, "Asc")
		descIdx := strings.Index(cur, "Desc")
		idx := -1
		step := 0
		if ascIdx > 0 && (descIdx < 0 || ascIdx < descIdx) {
			idx, step = ascIdx, 3
		} else if descIdx > 0 {
			idx, step = descIdx, 4
		}
		if idx < 0 {
			out = append(out, cur)
			break
		}
		out = append(out, cur[:idx])
		cur = cur[idx+step:]
	}
	return out
}

// --- AOG-SPR-016: JPQL on unknown entity or attribute ---

var (
	reJPQLStringLit = regexp.MustCompile(`'([^']|'')*'`)
	reJPQLFrom      = regexp.MustCompile(`(?i)\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*))?`)
	reJPQLCommaFrom = regexp.MustCompile(`(?i)\bFROM\s+[^W]+?,\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s+(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*))?`)
	reJPQLJoin      = regexp.MustCompile(`(?i)\bJOIN\s+(?:FETCH\s+)?([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)(?:\s+(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*))?`)
	reJPQLPath      = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)`)
	jpqlKeywords    = map[string]bool{
		"where": true, "join": true, "left": true, "right": true, "inner": true, "outer": true,
		"fetch": true, "order": true, "group": true, "having": true, "set": true, "on": true,
		"and": true, "or": true, "as": true, "select": true, "from": true, "union": true,
	}
)

func (jf *javaFile) spr016JPQLUnknownEntityOrAttr(mm *moduleModel) []model.Finding {
	if len(mm.byEntityName) == 0 {
		return nil
	}
	type jpqlSite struct {
		jpql string
		node *gotreesitter.Node
	}
	var sites []jpqlSite

	// 1. @Query(...) without nativeQuery = true, and @NamedQuery(query = ...)
	for _, ann := range jf.descendantsOfType(jf.tree.Root(), "annotation") {
		nn := jf.childByField(ann, "name")
		if nn == nil {
			continue
		}
		aName := simpleType(jf.text(nn))
		aTxt := jf.text(ann)
		if aName == "Query" {
			if regexp.MustCompile(`nativeQuery\s*=\s*true`).MatchString(aTxt) {
				continue
			}
			if q := jf.extractJPQLFromAnnotation(ann, "value"); q != "" {
				sites = append(sites, jpqlSite{jpql: q, node: ann})
			}
		} else if aName == "NamedQuery" {
			if q := jf.extractJPQLFromAnnotation(ann, "query"); q != "" {
				sites = append(sites, jpqlSite{jpql: q, node: ann})
			}
		}
	}

	// 2. entityManager.createQuery("...")
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok || ci.name != "createQuery" || len(ci.args) == 0 {
			continue
		}
		if q, ok := jf.constStringValue(ci.args[0]); ok && q != "" {
			sites = append(sites, jpqlSite{jpql: q, node: call})
		}
	}

	// Collect external entity types referenced in `extends *Repository<T, ...>` in this file so
	// an entity belonging to another module is never misclassified as a typo of an unrelated local entity.
	externalRepoEntities := make(map[string]bool)
	repoBaseTypes := []string{
		"JpaRepository", "CrudRepository", "PagingAndSortingRepository", "ListCrudRepository",
		"ListPagingAndSortingRepository", "ReactiveCrudRepository", "ReactiveSortingRepository", "Repository",
	}
	for _, iface := range jf.descendantsOfType(jf.tree.Root(), "interface_declaration") {
		if et := jf.repoEntityType(iface, repoBaseTypes); et != "" {
			if _, ok := mm.byClassName[et]; !ok {
				externalRepoEntities[et] = true
			}
		}
	}

	var out []model.Finding
	for _, s := range sites {
		if msg := validateJPQL(s.jpql, mm, externalRepoEntities); msg != "" {
			out = append(out, jf.makeFinding("AOG-SPR-016", "JPQL on an unknown entity or attribute",
				model.CategoryFramework, model.SeverityCritical, s.node, msg,
				"Use exact JPA @Entity names and persistent field names (case-sensitive), or set nativeQuery = true for SQL."))
		}
	}
	return out
}

func (jf *javaFile) extractJPQLFromAnnotation(ann *gotreesitter.Node, attr string) string {
	// Look for element_value_pair matching attr, or direct literal child for @Query("...").
	for _, pair := range jf.descendantsOfType(ann, "element_value_pair") {
		k := jf.childByField(pair, "key")
		v := jf.childByField(pair, "value")
		if k != nil && v != nil && jf.text(k) == attr {
			if s, ok := jf.constStringValue(v); ok {
				return s
			}
			return ""
		}
	}
	// Single-value form @Query("...")
	if attr == "value" {
		if args := jf.childByField(ann, "arguments"); args != nil && args.NamedChildCount() == 1 {
			c := args.NamedChild(0)
			if jf.nodeType(c) != "element_value_pair" {
				if s, ok := jf.constStringValue(c); ok {
					return s
				}
			}
		}
	}
	return ""
}

func (jf *javaFile) constStringValue(n *gotreesitter.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch jf.nodeType(n) {
	case "string_literal", "text_block":
		return unquoteJavaString(jf.text(n)), true
	case "binary_expression":
		op := jf.childByField(n, "operator")
		if op != nil && jf.text(op) == "+" {
			l, lok := jf.constStringValue(jf.childByField(n, "left"))
			r, rok := jf.constStringValue(jf.childByField(n, "right"))
			if lok && rok {
				return l + r, true
			}
		}
	}
	return "", false
}

func validateJPQL(raw string, mm *moduleModel, externalEntities map[string]bool) string {
	// Strip single-quoted string literals and `extract(... from ...)` clauses so they don't confuse FROM/path parsing.
	q := reJPQLStringLit.ReplaceAllString(raw, "''")
	q = regexp.MustCompile(`(?i)\bextract\s*\([^)]*\)`).ReplaceAllString(q, "0")

	aliases := make(map[string]*jpaType) // lowercase alias -> jpaType

	checkEntityName := func(en string) (*jpaType, string) {
		if jt, ok := mm.byEntityName[en]; ok {
			return jt, ""
		}
		if externalEntities[en] {
			return nil, ""
		}
		// Renamed entity mistake: class exists with @Entity(name = "Other")
		if jt, ok := mm.byClassName[en]; ok && jt.isEntity && jt.entityName != en {
			return nil, fmt.Sprintf("JPQL references class name '%s', but entity is named '%s' via @Entity(name = %q).", en, jt.entityName, jt.entityName)
		}
		// Misspelled entity within edit distance <= 2 of a known entity in this module (require len >= 5 for distance 2).
		maxDist := 2
		if len(en) < 5 {
			maxDist = 1
		}
		if closest, ok := mm.closestEntityName(en, maxDist); ok {
			return nil, fmt.Sprintf("JPQL references unknown entity '%s' (did you mean '%s'?).", en, closest)
		}
		// Otherwise entity may belong to another module -> stay silent.
		return nil, ""
	}

	// Collect FROM entities and aliases (including comma-joined `from Customer c, Purchase p`).
	for _, m := range reJPQLFrom.FindAllStringSubmatch(q, -1) {
		entName := m[1]
		alias := m[2]
		jt, errMsg := checkEntityName(entName)
		if errMsg != "" {
			return errMsg
		}
		if jt != nil && alias != "" && !jpqlKeywords[strings.ToLower(alias)] {
			aliases[strings.ToLower(alias)] = jt
		}
	}
	for _, m := range reJPQLCommaFrom.FindAllStringSubmatch(q, -1) {
		entName := m[1]
		alias := m[2]
		jt, errMsg := checkEntityName(entName)
		if errMsg != "" {
			return errMsg
		}
		if jt != nil && alias != "" && !jpqlKeywords[strings.ToLower(alias)] {
			aliases[strings.ToLower(alias)] = jt
		}
	}

	// Collect JOIN paths (e.g. `join p.customer c` -> alias `c` resolves to Customer).
	for _, m := range reJPQLJoin.FindAllStringSubmatch(q, -1) {
		pathParts := strings.Split(m[1], ".")
		rootAlias := strings.ToLower(pathParts[0])
		joinAlias := m[2]
		rootType, known := aliases[rootAlias]
		if !known {
			continue
		}
		st, bad, targetType := mm.resolveDottedPath(rootType, pathParts[1:])
		if st == propUnknown {
			return fmt.Sprintf("JPQL JOIN references unknown attribute '%s' on entity %s.", bad, rootType.entityName)
		}
		if st == propTransient {
			return fmt.Sprintf("JPQL JOIN references @Transient attribute '%s' on entity %s.", bad, rootType.entityName)
		}
		if targetType != nil && joinAlias != "" && !jpqlKeywords[strings.ToLower(joinAlias)] {
			aliases[strings.ToLower(joinAlias)] = targetType
		}
	}

	if len(aliases) == 0 {
		return ""
	}

	// Validate all alias.attribute paths across the query.
	for _, m := range reJPQLPath.FindAllStringSubmatch(q, -1) {
		alias := strings.ToLower(m[1])
		jt, known := aliases[alias]
		if !known {
			continue
		}
		parts := strings.Split(m[2], ".")
		st, bad, _ := mm.resolveDottedPath(jt, parts)
		if st == propUnknown {
			return fmt.Sprintf("JPQL references unknown attribute '%s' on entity %s (alias '%s').", bad, jt.entityName, m[1])
		}
		if st == propTransient {
			return fmt.Sprintf("JPQL references @Transient attribute '%s' on entity %s (alias '%s').", bad, jt.entityName, m[1])
		}
	}
	return ""
}

// AOG-SPR-017: Unpaged findAll() returned to the client from a controller handler.
func (jf *javaFile) spr017UnpagedFindAll() []model.Finding {
	mappingAnns := []string{"RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping"}
	reRefTable := regexp.MustCompile(`(?i)(role|authority|authorities|country|countries|currency|currencies|status|statuses|category|categories|permission|locale|language|timezone|lookup|reference)`)

	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		isRest := jf.hasAnnotation(cls, "RestController")
		isCtrl := isRest || jf.hasAnnotation(cls, "Controller")
		if !isCtrl {
			continue
		}
		// Helper methods in the same controller that return zero-arg findAll() on a repository/DAO
		findAllHelpers := make(map[string]bool)
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls || jf.hasAnnotation(m, mappingAnns...) {
				continue
			}
			mn := jf.childByField(m, "name")
			if mn == nil {
				continue
			}
			vars := jf.collectScopeVars(m)
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				if ci, ok := jf.parseCall(call); ok && ci.name == "findAll" && len(ci.args) == 0 && !reRefTable.MatchString(ci.receiver) && jf.isRepoReceiver(ci, vars) {
					findAllHelpers[jf.text(mn)] = true
					break
				}
			}
		}

		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls || !jf.hasAnnotation(m, mappingAnns...) {
				continue
			}
			// MVC @Controller without @ResponseBody returning a String view name is not returning JSON rows.
			if !isRest && !jf.hasAnnotation(m, "ResponseBody") {
				if rt := jf.childByField(m, "type"); rt != nil && simpleType(jf.text(rt)) == "String" {
					continue
				}
			}
			// Skip if handler reduces/counts/limits results instead of returning all rows.
			mTxt := jf.text(m)
			if strings.Contains(mTxt, ".limit(") || strings.Contains(mTxt, ".count()") || strings.Contains(mTxt, ".size()") {
				continue
			}
			vars := jf.collectScopeVars(m)
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if !ok {
					continue
				}
				if ci.name == "findAll" && len(ci.args) == 0 {
					if reRefTable.MatchString(ci.receiver) || !jf.isRepoReceiver(ci, vars) {
						continue
					}
					out = append(out, jf.makeFinding("AOG-SPR-017", "Unpaged findAll() returned to client",
						model.CategoryFramework, model.SeverityMajor, call,
						"Controller handler returns unbounded findAll() without pagination.",
						"Accept a Pageable parameter and call findAll(pageable), or bound the result set."))
					break
				}
				if (ci.receiver == "" || ci.receiver == "this") && findAllHelpers[ci.name] {
					out = append(out, jf.makeFinding("AOG-SPR-017", "Unpaged findAll() returned to client",
						model.CategoryFramework, model.SeverityMajor, call,
						fmt.Sprintf("Controller handler returns unbounded findAll() via helper '%s()'.", ci.name),
						"Accept a Pageable parameter and paginate the query."))
					break
				}
			}
		}
	}
	return out
}

func (jf *javaFile) isRepoReceiver(ci callInfo, vars map[string]varBinding) bool {
	if ci.recNode == nil {
		return false
	}
	recIdent := strings.TrimPrefix(rootReceiverIdent(jf, ci.recNode), "this.")
	recType := ""
	if vb, ok := vars[recIdent]; ok {
		recType = vb.typeName
	}
	return reQueryRec.MatchString(recType) || reQueryRec.MatchString(recIdent)
}

// --- AOG-CFG-003: Hard-coded host in Java string literals ---

var (
	reHardcodedHostURL = regexp.MustCompile(`(?i)\b(?:https?|ws|wss|redis|rediss|amqp|amqps|mongodb|ftp|tcp)://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	reHardcodedJDBC    = regexp.MustCompile(`(?i)^jdbc:(mysql|postgresql|postgres|mariadb|oracle|sqlserver|db2):`)
	reEmbeddedJDBC     = regexp.MustCompile(`(?i)^jdbc:(h2|hsqldb|derby|sqlite):`)
)

func (jf *javaFile) cfg003HardcodedHost() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration", "interface_declaration", "record_declaration") {
		if jf.hasAnnotation(cls, "Configuration", "ConfigurationProperties") {
			continue
		}
		for _, lit := range jf.descendantsOfType(cls, "string_literal") {
			// Only visit literals owned directly by this class (avoid double reporting for nested classes).
			if jf.ancestorOfType(lit, "class_declaration", "interface_declaration", "record_declaration") != cls {
				continue
			}
			// Exempt annotation arguments (e.g. @Value("${url:http://localhost:8080}"), @CrossOrigin).
			if jf.ancestorOfType(lit, "annotation") != nil {
				continue
			}
			val := strings.TrimSpace(unquoteJavaString(jf.text(lit)))
			if val == "" || reEmbeddedJDBC.MatchString(val) || strings.Contains(val, "%s") || strings.Contains(val, "${") || strings.Contains(val, "{0}") {
				continue
			}
			if reHardcodedHostURL.MatchString(val) || reHardcodedJDBC.MatchString(val) {
				out = append(out, jf.makeFinding("AOG-CFG-003", "Hard-coded host",
					model.CategoryConfig, model.SeverityMajor, lit,
					fmt.Sprintf("Hard-coded host or JDBC URL %q in production code.", val),
					"Read the host/URL from configuration (@Value or @ConfigurationProperties) instead of hard-coding it."))
			}
		}
	}
	return out
}
