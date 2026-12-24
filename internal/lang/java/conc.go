package java

import (
	"fmt"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/odvcencio/gotreesitter"
)

func (jf *javaFile) checkConcurrency() []model.Finding {
	if jf.isTest {
		return nil
	}
	var out []model.Finding
	out = append(out, jf.conc001UnsafeFormatter()...)
	out = append(out, jf.conc002MutableSingletonState()...)
	out = append(out, jf.conc003DoubleCheckedLocking()...)
	out = append(out, jf.conc004BadLockObject()...)
	out = append(out, jf.conc005ConcurrentMapCheckThenAct()...)
	out = append(out, jf.conc006UnmanagedThreadsOrExecutors()...)
	out = append(out, jf.conc007WaitNotifyMisuse()...)
	out = append(out, jf.conc008ParallelStreamSideEffects()...)
	out = append(out, jf.conc009NonAtomicSharedField()...)
	out = append(out, jf.conc010LockNotReleased()...)
	out = append(out, jf.conc011ThreadLocalNotRemoved()...)
	return out
}

// AOG-CONC-001: Thread-unsafe shared formatter (static field or singleton bean instance field).
func (jf *javaFile) conc001UnsafeFormatter() []model.Finding {
	unsafe := map[string]bool{"SimpleDateFormat": true, "DateFormat": true, "DecimalFormat": true, "MessageFormat": true}
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		isBean := jf.isSingletonBean(cls)
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration") != cls {
				continue
			}
			tn := jf.childByField(f, "type")
			if tn == nil {
				continue
			}
			st := simpleType(jf.text(tn))
			if !unsafe[st] {
				continue
			}
			if jf.hasModifier(f, "static") || isBean {
				out = append(out, jf.makeFinding("AOG-CONC-001", "Thread-unsafe shared formatter",
					model.CategoryConcurrency, model.SeverityCritical, f,
					fmt.Sprintf("Shared %s field is not thread-safe.", st),
					"Use the immutable DateTimeFormatter, a ThreadLocal, or create a fresh instance per call."))
			}
		}
	}
	return out
}

// AOG-CONC-002: Mutable state in a singleton bean.
func (jf *javaFile) conc002MutableSingletonState() []model.Finding {
	mutableColls := map[string]bool{
		"HashMap": true, "ArrayList": true, "HashSet": true, "LinkedList": true, "TreeMap": true, "TreeSet": true,
	}
	mutatingMethods := map[string]bool{
		"put": true, "putAll": true, "remove": true, "clear": true, "add": true, "addAll": true, "set": true,
	}
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		if !jf.isSingletonBean(cls) {
			continue
		}
		nonFinalFields := make(map[string]*gotreesitter.Node)
		mutableCollFields := make(map[string]*gotreesitter.Node)
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration") != cls {
				continue
			}
			if jf.hasModifier(f, "static") || jf.hasAnnotation(f, "Autowired", "Inject", "Value", "Resource") {
				continue
			}
			tn := jf.childByField(f, "type")
			if tn == nil {
				continue
			}
			st := simpleType(jf.text(tn))
			isFinal := jf.hasModifier(f, "final")
			for _, d := range jf.childrenOfType(f, "variable_declarator") {
				nn := jf.childByField(d, "name")
				vn := jf.childByField(d, "value")
				if nn == nil {
					continue
				}
				name := jf.text(nn)
				if !isFinal {
					nonFinalFields[name] = f
				} else if mutableColls[st] || ((st == "Map" || st == "List" || st == "Set") && vn != nil &&
					(strings.Contains(jf.text(vn), "HashMap") || strings.Contains(jf.text(vn), "ArrayList") ||
						strings.Contains(jf.text(vn), "HashSet") || strings.Contains(jf.text(vn), "TreeMap") ||
						strings.Contains(jf.text(vn), "LinkedList"))) {
					mutableCollFields[name] = f
				}
			}
		}
		reported := make(map[string]bool)
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			if jf.hasAnnotation(m, "PostConstruct", "PreDestroy") || jf.hasModifier(m, "synchronized") {
				continue
			}
			// Assignments to non-final instance fields inside regular methods.
			for _, assign := range jf.descendantsOfType(m, "assignment_expression") {
				if jf.isInsideSynchronized(assign) {
					continue
				}
				left := jf.childByField(assign, "left")
				if left == nil {
					continue
				}
				lTxt := strings.TrimPrefix(strings.TrimSpace(jf.text(left)), "this.")
				if _, ok := nonFinalFields[lTxt]; ok && !reported[lTxt] {
					reported[lTxt] = true
					out = append(out, jf.makeFinding("AOG-CONC-002", "Mutable state in singleton bean",
						model.CategoryConcurrency, model.SeverityMajor, assign,
						fmt.Sprintf("Singleton bean mutates non-final instance field '%s' in a regular method.", lTxt),
						"Keep request state in local variables, or use an AtomicReference / thread-safe structure."))
				}
			}
			// Mutations of final non-concurrent collection fields.
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				if jf.isInsideSynchronized(call) {
					continue
				}
				ci, ok := jf.parseCall(call)
				if !ok || !mutatingMethods[ci.name] {
					continue
				}
				rec := strings.TrimPrefix(ci.receiver, "this.")
				if _, ok := mutableCollFields[rec]; ok && !reported[rec] {
					reported[rec] = true
					out = append(out, jf.makeFinding("AOG-CONC-002", "Mutable state in singleton bean",
						model.CategoryConcurrency, model.SeverityMajor, call,
						fmt.Sprintf("Singleton bean mutates non-thread-safe collection field '%s' via %s().", rec, ci.name),
						"Use ConcurrentHashMap / CopyOnWriteArrayList or synchronize access."))
				}
			}
		}
	}
	return out
}

// AOG-CONC-003: Double-checked locking without volatile.
func (jf *javaFile) conc003DoubleCheckedLocking() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		nonVolatileFields := make(map[string]bool)
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration") != cls {
				continue
			}
			if jf.hasModifier(f, "volatile") {
				continue
			}
			for _, d := range jf.childrenOfType(f, "variable_declarator") {
				if nn := jf.childByField(d, "name"); nn != nil {
					nonVolatileFields[jf.text(nn)] = true
				}
			}
		}
		if len(nonVolatileFields) == 0 {
			continue
		}
		for _, outerIf := range jf.descendantsOfType(cls, "if_statement") {
			cond := jf.childByField(outerIf, "condition")
			if cond == nil {
				continue
			}
			fieldName := extractNullCheckedField(jf.text(cond))
			if fieldName == "" || !nonVolatileFields[fieldName] {
				continue
			}
			for _, sync := range jf.descendantsOfType(outerIf, "synchronized_statement") {
				for _, innerIf := range jf.descendantsOfType(sync, "if_statement") {
					ic := jf.childByField(innerIf, "condition")
					if ic != nil && extractNullCheckedField(jf.text(ic)) == fieldName {
						out = append(out, jf.makeFinding("AOG-CONC-003", "Double-checked locking without volatile",
							model.CategoryConcurrency, model.SeverityCritical, outerIf,
							fmt.Sprintf("Double-checked locking on non-volatile field '%s' can publish a partially constructed object.", fieldName),
							fmt.Sprintf("Declare '%s' as volatile, or use the initialization-on-demand holder idiom.", fieldName)))
						goto nextOuter
					}
				}
			}
		nextOuter:
		}
	}
	return out
}

func extractNullCheckedField(cond string) string {
	s := strings.TrimSpace(cond)
	s = strings.TrimPrefix(s, "(")
	s = strings.TrimSuffix(s, ")")
	s = strings.TrimSpace(s)
	if left, right, ok := strings.Cut(s, "=="); ok {
		l := strings.TrimPrefix(strings.TrimSpace(left), "this.")
		r := strings.TrimPrefix(strings.TrimSpace(right), "this.")
		if r == "null" && isSimpleIdent(l) {
			return l
		}
		if l == "null" && isSimpleIdent(r) {
			return r
		}
	}
	return ""
}

func isSimpleIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// AOG-CONC-004: Bad lock object (String literal, boxed primitive, getClass(), or non-final field).
func (jf *javaFile) conc004BadLockObject() []model.Finding {
	boxed := map[string]bool{"Integer": true, "Long": true, "Boolean": true, "Short": true, "Byte": true, "Character": true, "Double": true, "Float": true, "String": true}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration") {
		vars := jf.collectScopeVars(m)
		for _, sync := range jf.descendantsOfType(m, "synchronized_statement") {
			expr := jf.childByField(sync, "value")
			if expr == nil {
				if parens := jf.childrenOfType(sync, "parenthesized_expression"); len(parens) > 0 {
					expr = parens[0]
				}
			}
			if expr == nil {
				continue
			}
			if jf.nodeType(expr) == "parenthesized_expression" && expr.NamedChildCount() >= 1 {
				expr = expr.NamedChild(0)
			}
			txt := strings.TrimSpace(jf.text(expr))
			badReason := ""
			switch {
			case jf.nodeType(expr) == "string_literal":
				badReason = "a String literal (interned globally across the JVM)"
			case txt == "getClass()" || txt == "this.getClass()":
				badReason = "getClass() (changes in subclasses)"
			case jf.nodeType(expr) == "identifier" || strings.HasPrefix(txt, "this."):
				name := strings.TrimPrefix(txt, "this.")
				if vb, ok := vars[name]; ok {
					if boxed[vb.typeName] {
						badReason = fmt.Sprintf("a %s instance (cached/interned)", vb.typeName)
					} else if vb.isField && !vb.isFinal {
						badReason = fmt.Sprintf("non-final field '%s' (lock target can be reassigned)", name)
					}
				}
			}
			if badReason != "" {
				out = append(out, jf.makeFinding("AOG-CONC-004", "Bad lock object",
					model.CategoryConcurrency, model.SeverityMajor, sync,
					fmt.Sprintf("Synchronizing on %s is unsafe.", badReason),
					"Synchronize on a dedicated private final Object lock = new Object() or use ReentrantLock."))
			}
		}
	}
	return out
}

// AOG-CONC-005: Check-then-act on a ConcurrentMap (containsKey or get == null followed by put).
func (jf *javaFile) conc005ConcurrentMapCheckThenAct() []model.Finding {
	concMaps := map[string]bool{"ConcurrentHashMap": true, "ConcurrentMap": true, "ConcurrentSkipListMap": true}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		for _, ifStmt := range jf.descendantsOfType(m, "if_statement") {
			cond := jf.childByField(ifStmt, "condition")
			cons := jf.childByField(ifStmt, "consequence")
			if cond == nil || cons == nil {
				continue
			}
			condTxt := jf.text(cond)
			consTxt := jf.text(cons)
			for name, vb := range vars {
				if !concMaps[vb.typeName] {
					continue
				}
				isCheck := strings.Contains(condTxt, name+".containsKey(") || strings.Contains(condTxt, name+".get(")
				if !isCheck {
					continue
				}
				if strings.Contains(consTxt, name+".put(") {
					out = append(out, jf.makeFinding("AOG-CONC-005", "Check-then-act on concurrent map",
						model.CategoryConcurrency, model.SeverityMajor, ifStmt,
						fmt.Sprintf("Non-atomic check-then-put on concurrent map '%s'.", name),
						fmt.Sprintf("Use %s.computeIfAbsent(k, ...) or %s.putIfAbsent(k, v) atomically.", name, name)))
					break
				}
			}
		}
	}
	return out
}

// AOG-CONC-006: Unmanaged threads or executors (new Thread().start() in singleton bean, or Executors.new* not shut down).
func (jf *javaFile) conc006UnmanagedThreadsOrExecutors() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		isBean := jf.isSingletonBean(cls)
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls || jf.isMainMethod(m) {
				continue
			}
			if jf.hasAnnotation(m, "Bean", "PostConstruct") {
				continue
			}
			vars := jf.collectScopeVars(m)
			mTxt := jf.text(m)
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if !ok {
					continue
				}
				if isBean && ci.name == "start" && len(ci.args) == 0 {
					isRawThread := strings.Contains(ci.receiver, "new Thread")
					if !isRawThread && ci.recNode != nil && jf.nodeType(ci.recNode) == "identifier" {
						if vb, ok := vars[jf.text(ci.recNode)]; ok && vb.typeName == "Thread" {
							isRawThread = true
						}
					}
					if isRawThread {
						out = append(out, jf.makeFinding("AOG-CONC-006", "Unmanaged threads or executors",
							model.CategoryConcurrency, model.SeverityMajor, call,
							"Spawning an unmanaged Thread inside a singleton bean.",
							"Submit work to a shared, managed ExecutorService or TaskExecutor bean."))
					}
				}
				if simpleType(ci.receiver) == "Executors" && strings.HasPrefix(ci.name, "new") {
					hasShutdown := strings.Contains(mTxt, ".shutdown(") || strings.Contains(mTxt, ".shutdownNow(") || strings.Contains(mTxt, ".close(")
					if !hasShutdown {
						if jf.ancestorOfType(call, "return_statement") != nil {
							continue
						}
						if assign := jf.ancestorOfType(call, "assignment_expression"); assign != nil {
							if left := jf.childByField(assign, "left"); left != nil && strings.Contains(jf.text(left), "this.") {
								continue
							}
						}
						out = append(out, jf.makeFinding("AOG-CONC-006", "Unmanaged threads or executors",
							model.CategoryConcurrency, model.SeverityMajor, call,
							fmt.Sprintf("Executors.%s() creates an executor that is never shut down.", ci.name),
							"Inject a shared managed ExecutorService/TaskExecutor or shut it down in finally/try-with-resources."))
					}
				}
			}
		}
	}
	return out
}

// AOG-CONC-007: wait() outside a while loop, or notify() instead of notifyAll().
func (jf *javaFile) conc007WaitNotifyMisuse() []model.Finding {
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		ci, ok := jf.parseCall(call)
		if !ok {
			continue
		}
		if ci.name == "wait" && len(ci.args) <= 2 {
			if jf.ancestorOfType(call, "while_statement") == nil {
				out = append(out, jf.makeFinding("AOG-CONC-007", "wait/notify misuse",
					model.CategoryConcurrency, model.SeverityMajor, call,
					"Object.wait() called outside a while loop (vulnerable to spurious wakeups).",
					"Guard wait() inside a while (!condition) loop, or use java.util.concurrent primitives."))
			}
		}
		if ci.name == "notify" && len(ci.args) == 0 {
			out = append(out, jf.makeFinding("AOG-CONC-007", "wait/notify misuse",
				model.CategoryConcurrency, model.SeverityMajor, call,
				"Object.notify() wakes only one arbitrary thread and can cause missed signals.",
				"Use notifyAll() or a java.util.concurrent primitive (Condition, CountDownLatch, BlockingQueue)."))
		}
	}
	return out
}

// AOG-CONC-008: Side effects mutating a non-concurrent collection in a parallel stream.
func (jf *javaFile) conc008ParallelStreamSideEffects() []model.Finding {
	nonConc := map[string]bool{"List": true, "ArrayList": true, "LinkedList": true, "Set": true, "HashSet": true, "Map": true, "HashMap": true, "StringBuilder": true}
	mutators := map[string]bool{"add": true, "addAll": true, "put": true, "remove": true, "append": true}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || (ci.name != "forEach" && ci.name != "map" && ci.name != "peek") {
				continue
			}
			if !strings.Contains(ci.receiver, "parallelStream()") && !strings.Contains(ci.receiver, ".parallel()") {
				continue
			}
			for _, arg := range ci.args {
				for _, inner := range jf.descendantsOfType(arg, "method_invocation") {
					ici, ok := jf.parseCall(inner)
					if !ok || !mutators[ici.name] || ici.recNode == nil || jf.nodeType(ici.recNode) != "identifier" {
						continue
					}
					recName := jf.text(ici.recNode)
					if vb, ok := vars[recName]; ok && nonConc[vb.typeName] {
						// Skip collections declared locally inside the lambda body itself.
						if vb.declNode != nil && !vb.isField && !vb.isParam && vb.declNode.StartByte() >= arg.StartByte() && vb.declNode.EndByte() <= arg.EndByte() {
							continue
						}
						out = append(out, jf.makeFinding("AOG-CONC-008", "Side effects in parallel stream",
							model.CategoryConcurrency, model.SeverityCritical, inner,
							fmt.Sprintf("Parallel stream mutates non-thread-safe %s '%s' via %s().", vb.typeName, recName, ici.name),
							"Collect results with .collect(...) or use a concurrent collection."))
					}
				}
				// Method reference like .forEach(results::add)
				for _, mref := range jf.descendantsOfType(arg, "method_reference") {
					if parts := strings.SplitN(jf.text(mref), "::", 2); len(parts) == 2 {
						recName := strings.TrimSpace(parts[0])
						mName := strings.TrimSpace(parts[1])
						if mutators[mName] {
							if vb, ok := vars[recName]; ok && nonConc[vb.typeName] {
								out = append(out, jf.makeFinding("AOG-CONC-008", "Side effects in parallel stream",
									model.CategoryConcurrency, model.SeverityCritical, mref,
									fmt.Sprintf("Parallel stream mutates non-thread-safe %s '%s' via %s::%s.", vb.typeName, recName, recName, mName),
									"Use .collect(Collectors.toList()) / .toList() instead of mutating shared state."))
							}
						}
					}
				}
			}
		}
	}
	return out
}

// AOG-CONC-009: Non-atomic ++ / -- / += on a shared field (static field or singleton bean instance field) outside synchronized.
func (jf *javaFile) conc009NonAtomicSharedField() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		isBean := jf.isSingletonBean(cls)
		sharedFields := make(map[string]bool)
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration") != cls {
				continue
			}
			isStatic := jf.hasModifier(f, "static")
			if !isStatic && !isBean {
				continue
			}
			if jf.hasModifier(f, "final") {
				continue
			}
			for _, d := range jf.childrenOfType(f, "variable_declarator") {
				if nn := jf.childByField(d, "name"); nn != nil {
					sharedFields[jf.text(nn)] = true
				}
			}
		}
		if len(sharedFields) == 0 {
			continue
		}
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls || jf.hasModifier(m, "synchronized") {
				continue
			}
			for _, upd := range jf.descendantsOfType(m, "update_expression") {
				if jf.isInsideSynchronized(upd) || upd.NamedChildCount() < 1 {
					continue
				}
				target := strings.TrimPrefix(strings.TrimSpace(jf.text(upd.NamedChild(0))), "this.")
				if sharedFields[target] {
					out = append(out, jf.makeFinding("AOG-CONC-009", "Non-atomic update of shared field",
						model.CategoryConcurrency, model.SeverityMajor, upd,
						fmt.Sprintf("Non-atomic update on shared field '%s' outside synchronized.", target),
						"Use AtomicInteger/AtomicLong or synchronize the update."))
				}
			}
			for _, assign := range jf.descendantsOfType(m, "assignment_expression") {
				if jf.isInsideSynchronized(assign) {
					continue
				}
				op := jf.childByField(assign, "operator")
				left := jf.childByField(assign, "left")
				if op == nil || left == nil {
					continue
				}
				opTxt := jf.text(op)
				if opTxt != "+=" && opTxt != "-=" {
					continue
				}
				target := strings.TrimPrefix(strings.TrimSpace(jf.text(left)), "this.")
				if sharedFields[target] {
					out = append(out, jf.makeFinding("AOG-CONC-009", "Non-atomic update of shared field",
						model.CategoryConcurrency, model.SeverityMajor, assign,
						fmt.Sprintf("Non-atomic compound assignment '%s' on shared field '%s' outside synchronized.", opTxt, target),
						"Use AtomicInteger/AtomicLong or synchronize the update."))
				}
			}
		}
	}
	return out
}

// AOG-CONC-010: Lock.lock() / lockInterruptibly() not released in try/finally in the same method.
func (jf *javaFile) conc010LockNotReleased() []model.Finding {
	lockTypes := map[string]bool{
		"Lock": true, "ReentrantLock": true, "ReadLock": true, "WriteLock": true, "StampedLock": true,
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		mTxt := jf.text(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || (ci.name != "lock" && ci.name != "lockInterruptibly") || len(ci.args) != 0 {
				continue
			}
			if ci.recNode == nil {
				continue
			}
			recName := strings.TrimPrefix(ci.receiver, "this.")
			isLock := strings.Contains(strings.ToLower(recName), "lock")
			if vb, ok := vars[recName]; ok && lockTypes[vb.typeName] {
				isLock = true
			}
			if !isLock {
				continue
			}
			// Not reported when unlock() is not in this method at all? Wait: check spec:
			// "Not reported when acquire and release are in different methods" — i.e., if unlock() IS in the method but NOT in finally, OR no unlock in finally when method does body work.
			// Actually if a helper method is specifically `void acquire() { lock.lock(); }` (1 stmt), skip it.
			body := jf.childByField(m, "body")
			if body != nil && len(bodyStatements(jf, body)) == 1 && !strings.Contains(mTxt, "unlock(") {
				continue
			}
			// Check whether there is a try_statement with a finally_clause calling unlock() on the same lock.
			releasedInFinally := false
			for _, fin := range jf.descendantsOfType(m, "finally_clause") {
				if fin.StartByte() > call.StartByte() && strings.Contains(jf.text(fin), "unlock(") {
					releasedInFinally = true
					break
				}
			}
			if !releasedInFinally {
				out = append(out, jf.makeFinding("AOG-CONC-010", "Lock not released on every path",
					model.CategoryConcurrency, model.SeverityCritical, call,
					fmt.Sprintf("%s.%s() is not paired with unlock() inside a finally block.", ci.receiver, ci.name),
					fmt.Sprintf("Release the lock in finally: %s.%s(); try { ... } finally { %s.unlock(); }", ci.receiver, ci.name, ci.receiver)))
			}
		}
	}
	return out
}

// AOG-CONC-011: Private ThreadLocal on which set() is called but remove() is never called in the class.
func (jf *javaFile) conc011ThreadLocalNotRemoved() []model.Finding {
	var out []model.Finding
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		clsTxt := jf.text(cls)
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration") != cls {
				continue
			}
			if !jf.hasModifier(f, "private") {
				continue
			}
			tn := jf.childByField(f, "type")
			if tn == nil || simpleType(jf.text(tn)) != "ThreadLocal" {
				continue
			}
			for _, d := range jf.childrenOfType(f, "variable_declarator") {
				nn := jf.childByField(d, "name")
				if nn == nil {
					continue
				}
				name := jf.text(nn)
				cleared := strings.Contains(clsTxt, name+".remove(") ||
					strings.Contains(clsTxt, name+".set(null)") ||
					strings.Contains(clsTxt, name+".set(Optional.empty())")
				if strings.Contains(clsTxt, name+".set(") && !cleared {
					out = append(out, jf.makeFinding("AOG-CONC-011", "ThreadLocal not removed",
						model.CategoryConcurrency, model.SeverityMajor, f,
						fmt.Sprintf("Private ThreadLocal '%s' calls set() without ever calling remove() in this class.", name),
						fmt.Sprintf("Call %s.remove() in a finally block once the work finishes to avoid thread-pool leaks.", name)))
				}
			}
		}
	}
	return out
}
