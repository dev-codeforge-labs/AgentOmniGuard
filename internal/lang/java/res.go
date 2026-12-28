package java

import (
	"fmt"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/odvcencio/gotreesitter"
)

func (jf *javaFile) checkResilience() []model.Finding {
	if jf.isTest {
		return nil
	}
	var out []model.Finding
	out = append(out, jf.res001HTTPClientWithoutTimeouts()...)
	out = append(out, jf.res002UnboundedWait()...)
	out = append(out, jf.res003RemoteCallInTransaction()...)
	out = append(out, jf.res004RemoteCallInLoop()...)
	out = append(out, jf.res005UnboundedThreadPool()...)
	out = append(out, jf.res006BlockingOnCommonPool()...)
	return out
}

// AOG-RES-001: HTTP client without connect/read timeouts.
func (jf *javaFile) res001HTTPClientWithoutTimeouts() []model.Finding {
	var out []model.Finding
	// Check both method/constructor bodies AND field initializers.
	scopes := jf.descendantsOfType(jf.tree.Root(), "method_declaration", "constructor_declaration", "field_declaration")
	for _, sc := range scopes {
		mTxt := jf.text(sc)
		for _, create := range jf.descendantsOfType(sc, "object_creation_expression") {
			tn := jf.childByField(create, "type")
			if tn == nil || simpleType(jf.text(tn)) != "RestTemplate" {
				continue
			}
			args := jf.argNodes(jf.childByField(create, "arguments"))
			if len(args) == 0 && !strings.Contains(mTxt, "setRequestFactory(") && !strings.Contains(mTxt, "setConnectTimeout(") {
				out = append(out, jf.makeFinding("AOG-RES-001", "HTTP client without timeouts",
					model.CategoryResilience, model.SeverityCritical, create,
					"new RestTemplate() constructed with no ClientHttpRequestFactory timeouts.",
					"Build RestTemplate with RestTemplateBuilder.setConnectTimeout(...).setReadTimeout(...) or a configured request factory."))
			}
		}
		for _, call := range jf.descendantsOfType(sc, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok {
				continue
			}
			rec := simpleType(ci.receiver)
			switch {
			case rec == "HttpClient" && ci.name == "newHttpClient":
				out = append(out, jf.makeFinding("AOG-RES-001", "HTTP client without timeouts",
					model.CategoryResilience, model.SeverityCritical, call,
					"HttpClient.newHttpClient() creates an HTTP client with no connect timeout.",
					"Use HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(...)).build() and set request timeouts."))
			case rec == "HttpClient" && ci.name == "newBuilder":
				if !strings.Contains(mTxt, "connectTimeout(") {
					out = append(out, jf.makeFinding("AOG-RES-001", "HTTP client without timeouts",
						model.CategoryResilience, model.SeverityCritical, call,
						"HttpClient.newBuilder() does not configure connectTimeout().",
						"Chain .connectTimeout(Duration.ofSeconds(...)) before .build()."))
				}
			case rec == "HttpRequest" && ci.name == "newBuilder":
				if !strings.Contains(mTxt, ".timeout(") {
					out = append(out, jf.makeFinding("AOG-RES-001", "HTTP client without timeouts",
						model.CategoryResilience, model.SeverityCritical, call,
						"HttpRequest.newBuilder() does not configure a request timeout().",
						"Chain .timeout(Duration.ofSeconds(...)) on the HttpRequest builder."))
				}
			case rec == "WebClient" && (ci.name == "create" || ci.name == "builder"):
				if !strings.Contains(mTxt, "clientConnector(") && !strings.Contains(mTxt, "responseTimeout(") && !strings.Contains(mTxt, "timeout(") {
					out = append(out, jf.makeFinding("AOG-RES-001", "HTTP client without timeouts",
						model.CategoryResilience, model.SeverityCritical, call,
						fmt.Sprintf("WebClient.%s() configured without a connector or response timeout.", ci.name),
						"Configure a ReactorClientHttpConnector with HttpClient.create().responseTimeout(Duration)."))
				}
			case ci.name == "openConnection" && len(ci.args) == 0:
				// Exempt factory/helper methods that directly return url.openConnection() (not chained .getInputStream()).
				if call.Parent() != nil && jf.nodeType(call.Parent()) == "return_statement" {
					continue
				}
				if !strings.Contains(mTxt, "setConnectTimeout(") || !strings.Contains(mTxt, "setReadTimeout(") {
					out = append(out, jf.makeFinding("AOG-RES-001", "HTTP client without timeouts",
						model.CategoryResilience, model.SeverityCritical, call,
						"URL.openConnection() does not set both setConnectTimeout() and setReadTimeout().",
						"Set both conn.setConnectTimeout(...) and conn.setReadTimeout(...) before reading."))
				}
			case rec == "HttpClients" && (ci.name == "createDefault" || ci.name == "custom"):
				if !strings.Contains(mTxt, "RequestConfig") && !strings.Contains(mTxt, "setDefaultRequestConfig(") {
					out = append(out, jf.makeFinding("AOG-RES-001", "HTTP client without timeouts",
						model.CategoryResilience, model.SeverityCritical, call,
						fmt.Sprintf("Apache HttpClients.%s() created without RequestConfig timeouts.", ci.name),
						"Configure a RequestConfig with connect and response/socket timeouts."))
				}
			}
		}
	}
	return out
}

// AOG-RES-002: Unbounded wait (future.get(), thread.join(), latch.await(), semaphore.acquire(), queue.take()).
func (jf *javaFile) res002UnboundedWait() []model.Finding {
	waitTypes := map[string]map[string]bool{
		"Future":              {"get": true},
		"CompletableFuture":   {"get": true, "join": true},
		"Thread":              {"join": true},
		"CountDownLatch":      {"await": true},
		"CyclicBarrier":       {"await": true},
		"Condition":           {"await": true},
		"Semaphore":           {"acquire": true},
		"BlockingQueue":       {"take": true},
		"LinkedBlockingQueue": {"take": true},
		"ArrayBlockingQueue":  {"take": true},
	}
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		if jf.isMainMethod(m) {
			continue
		}
		vars := jf.collectScopeVars(m)
		mTxt := jf.text(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || len(ci.args) != 0 || ci.recNode == nil {
				continue
			}
			recName := ""
			switch jf.nodeType(ci.recNode) {
			case "identifier":
				recName = jf.text(ci.recNode)
			case "field_access":
				recName = strings.TrimPrefix(strings.TrimSpace(jf.text(ci.recNode)), "this.")
			default:
				continue
			}
			vb, ok := vars[recName]
			if !ok {
				continue
			}
			methods, known := waitTypes[vb.typeName]
			if !known || !methods[ci.name] {
				continue
			}
			// Exempt Future.get() guarded by isDone().
			if (ci.name == "get" || ci.name == "join") && strings.Contains(mTxt, recName+".isDone()") {
				continue
			}
			// Exempt a Future/CompletableFuture that the method created itself (e.g. executor.submit(...) or completedFuture(...)).
			if (vb.typeName == "Future" || vb.typeName == "CompletableFuture") && !vb.isField && !vb.isParam && vb.initNode != nil {
				continue
			}
			out = append(out, jf.makeFinding("AOG-RES-002", "Unbounded wait",
				model.CategoryResilience, model.SeverityMajor, call,
				fmt.Sprintf("%s.%s() blocks indefinitely with no timeout.", recName, ci.name),
				"Use the overload with a timeout (e.g. get(timeout, unit), await(timeout, unit), poll(timeout, unit))."))
		}
	}
	return out
}

func isRemoteReceiverType(typeName, recName string) bool {
	known := map[string]bool{
		"RestTemplate": true, "WebClient": true, "HttpClient": true, "RestClient": true,
		"KafkaTemplate": true, "RabbitTemplate": true, "JmsTemplate": true,
		"SqsTemplate": true, "SnsTemplate": true, "FeignClient": true,
	}
	if known[typeName] {
		return true
	}
	// Require a prefix before Client/Gateway so a domain entity named `Client` is not flagged.
	if (len(typeName) > len("Client") && strings.HasSuffix(typeName, "Client")) ||
		(len(typeName) > len("Gateway") && strings.HasSuffix(typeName, "Gateway")) {
		return true
	}
	low := strings.ToLower(recName)
	return (len(low) > len("client") && strings.HasSuffix(low, "client")) ||
		low == "resttemplate" || low == "webclient" || low == "httpclient"
}

func (jf *javaFile) isTransactionSuspended(decl *gotreesitter.Node) bool {
	for _, a := range jf.annotationsOf(decl) {
		if a.name == "Transactional" && (strings.Contains(a.text, "NOT_SUPPORTED") || strings.Contains(a.text, "NEVER")) {
			return true
		}
	}
	return false
}

// AOG-RES-003: Remote call inside a @Transactional method or class (Spring only).
func (jf *javaFile) res003RemoteCallInTransaction() []model.Finding {
	if !jf.hasSpring() {
		return nil
	}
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
			vars := jf.collectScopeVars(m)
			for _, call := range jf.descendantsOfType(m, "method_invocation") {
				ci, ok := jf.parseCall(call)
				if !ok || ci.recNode == nil {
					continue
				}
				recName := strings.TrimPrefix(rootReceiverIdent(jf, ci.recNode), "this.")
				recType := ""
				if vb, ok := vars[recName]; ok {
					recType = vb.typeName
				}
				if isRemoteReceiverType(recType, recName) {
					out = append(out, jf.makeFinding("AOG-RES-003", "Remote call inside a transaction",
						model.CategoryResilience, model.SeverityMajor, call,
						fmt.Sprintf("Remote call on '%s' executes inside a @Transactional boundary, holding DB connections open.", recName),
						"Move the remote call outside @Transactional or publish a domain event / outbox record after commit."))
					break
				}
			}
		}
	}
	return out
}

// AOG-RES-004: Remote call in a loop.
func (jf *javaFile) res004RemoteCallInLoop() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		if jf.isMainMethod(m) {
			continue
		}
		vars := jf.collectScopeVars(m)
		reported := make(map[int]bool)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			if !jf.isInsideLoop(call) {
				continue
			}
			ci, ok := jf.parseCall(call)
			if !ok || ci.recNode == nil {
				continue
			}
			// Only check the outermost call of a fluent chain (e.g. webClient.get().uri(...).retrieve())
			if call.Parent() != nil && jf.nodeType(call.Parent()) == "method_invocation" && jf.childByField(call.Parent(), "object") == call {
				continue
			}
			recName := strings.TrimPrefix(rootReceiverIdent(jf, ci.recNode), "this.")
			recType := ""
			if vb, ok := vars[recName]; ok {
				recType = vb.typeName
			}
			// Async KafkaTemplate.send is exempt.
			if recType == "KafkaTemplate" && ci.name == "send" {
				continue
			}
			if isRemoteReceiverType(recType, recName) {
				sl, _ := jf.linesOf(call)
				if !reported[sl] {
					reported[sl] = true
					out = append(out, jf.makeFinding("AOG-RES-004", "Remote call in a loop",
						model.CategoryResilience, model.SeverityMajor, call,
						fmt.Sprintf("Remote call on '%s' inside a loop causes one network round-trip per element.", recName),
						"Use a batch endpoint, fetch once outside the loop, or run bounded concurrent requests."))
				}
			}
		}
	}
	return out
}

func rootReceiverIdent(jf *javaFile, n *gotreesitter.Node) string {
	cur := n
	for cur != nil {
		switch jf.nodeType(cur) {
		case "identifier":
			return jf.text(cur)
		case "field_access":
			return jf.text(cur)
		case "method_invocation":
			cur = jf.childByField(cur, "object")
		default:
			return ""
		}
	}
	return ""
}

// AOG-RES-005: Unbounded thread pool or queue.
func (jf *javaFile) res005UnboundedThreadPool() []model.Finding {
	unboundedQueues := map[string]bool{
		"LinkedBlockingQueue": true, "LinkedBlockingDeque": true, "PriorityBlockingQueue": true,
	}
	var out []model.Finding
	for _, call := range jf.descendantsOfType(jf.tree.Root(), "method_invocation") {
		if m := jf.ancestorOfType(call, "method_declaration"); jf.isMainMethod(m) {
			continue
		}
		ci, ok := jf.parseCall(call)
		if !ok || simpleType(ci.receiver) != "Executors" {
			continue
		}
		switch ci.name {
		case "newCachedThreadPool":
			out = append(out, jf.makeFinding("AOG-RES-005", "Unbounded thread pool or queue",
				model.CategoryResilience, model.SeverityMajor, call,
				"Executors.newCachedThreadPool() creates an unbounded number of threads under load.",
				"Create a ThreadPoolExecutor with explicit maxPoolSize, bounded queue, and rejection policy."))
		case "newFixedThreadPool", "newSingleThreadExecutor":
			out = append(out, jf.makeFinding("AOG-RES-005", "Unbounded thread pool or queue",
				model.CategoryResilience, model.SeverityInfo, call,
				fmt.Sprintf("Executors.%s() uses an unbounded LinkedBlockingQueue.", ci.name),
				"Use a ThreadPoolExecutor with a bounded work queue and explicit RejectedExecutionHandler."))
		}
	}
	for _, create := range jf.descendantsOfType(jf.tree.Root(), "object_creation_expression") {
		tn := jf.childByField(create, "type")
		if tn == nil || simpleType(jf.text(tn)) != "ThreadPoolExecutor" {
			continue
		}
		for _, qCreate := range jf.descendantsOfType(create, "object_creation_expression") {
			if qCreate == create {
				continue
			}
			qtn := jf.childByField(qCreate, "type")
			if qtn == nil || !unboundedQueues[simpleType(jf.text(qtn))] {
				continue
			}
			qArgs := jf.argNodes(jf.childByField(qCreate, "arguments"))
			if len(qArgs) == 0 {
				out = append(out, jf.makeFinding("AOG-RES-005", "Unbounded thread pool or queue",
					model.CategoryResilience, model.SeverityMajor, create,
					fmt.Sprintf("ThreadPoolExecutor uses an unbounded %s().", simpleType(jf.text(qtn))),
					"Pass an explicit queue capacity (e.g. new ArrayBlockingQueue<>(100)) and rejection policy."))
			}
		}
	}
	return out
}

// AOG-RES-006: Blocking work on the common ForkJoinPool.
func (jf *javaFile) res006BlockingOnCommonPool() []model.Finding {
	var out []model.Finding
	for _, m := range jf.descendantsOfType(jf.tree.Root(), "method_declaration") {
		vars := jf.collectScopeVars(m)
		for _, call := range jf.descendantsOfType(m, "method_invocation") {
			ci, ok := jf.parseCall(call)
			if !ok || simpleType(ci.receiver) != "CompletableFuture" {
				continue
			}
			if (ci.name != "supplyAsync" && ci.name != "runAsync") || len(ci.args) != 1 {
				continue
			}
			lambdaTxt := jf.text(ci.args[0])
			hasBlocking := strings.Contains(lambdaTxt, "Thread.sleep(") ||
				strings.Contains(lambdaTxt, "Files.read") ||
				strings.Contains(lambdaTxt, "Files.write") ||
				strings.Contains(lambdaTxt, ".openConnection(")
			if !hasBlocking {
				for _, inner := range jf.descendantsOfType(ci.args[0], "method_invocation") {
					ici, ok := jf.parseCall(inner)
					if !ok || ici.recNode == nil {
						continue
					}
					recName := strings.TrimPrefix(rootReceiverIdent(jf, ici.recNode), "this.")
					recType := ""
					if vb, ok := vars[recName]; ok {
						recType = vb.typeName
					}
					if isRemoteReceiverType(recType, recName) || reQueryRec.MatchString(recName) || reQueryRec.MatchString(recType) {
						hasBlocking = true
						break
					}
				}
			}
			if hasBlocking {
				out = append(out, jf.makeFinding("AOG-RES-006", "Blocking work on the common pool",
					model.CategoryResilience, model.SeverityMajor, call,
					fmt.Sprintf("CompletableFuture.%s() runs blocking I/O or sleep on the shared ForkJoinPool.commonPool().", ci.name),
					"Pass a dedicated bounded Executor as the second argument to supplyAsync/runAsync."))
			}
		}
	}
	return out
}
