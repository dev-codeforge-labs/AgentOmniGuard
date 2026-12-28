# AgentOmniGuard Rule Reference

Run `agentomniguard rules` (or `agentomniguard rules --lang <stack>`) to view the live rule registry with your project's effective severities and overrides.

## Cross-Language Rules (All Stacks)

| Family | IDs | What They Catch |
|---|---|---|
| **Security** | `AOG-SEC-001` – `AOG-SEC-015` | SQL built by concatenation/interpolation (`BLOCKER`), shell/command injection, unsafe deserialization (`ObjectInputStream`, `BinaryFormatter`, `pickle`, `yaml.load`, `eval`, `new Function`), XXE, weak crypto (`MD5`/`SHA-1`/`DES`/`ECB`), weak RNG for tokens, disabled TLS verification (`BLOCKER`), hard-coded secrets (`BLOCKER`), path traversal, sensitive data logged, SSRF, permissive CORS with credentials, missing auth on sibling controller endpoints. |
| **Performance** | `AOG-PERF-001` – `AOG-PERF-009` | String concatenation in loops, regex compiled in loops, linear lookup in loops, unbuffered I/O, busy waits, redundant allocations. |
| **Reliability** | `AOG-REL-001` – `AOG-REL-019` | Swallowed exceptions, unclosed resources, lost exception cause, unchecked `Optional.get`, floating-point money (`double`/`float`), duplicate `toMap` keys, unchecked first element of query, missing exception in error logs, SLF4J placeholder mismatches. |
| **Concurrency** | `AOG-CONC-001` – `AOG-CONC-011` | Shared non-thread-safe formatters, double-checked locking without `volatile`, mutable state in singleton beans, unreleased locks, uncleared `ThreadLocal`, parallel stream mutation. |
| **Resilience** | `AOG-RES-001` – `AOG-RES-006` | HTTP clients without timeouts, blocking waits without timeout, remote calls inside transactions or loops, unbounded thread pools. |
| **Test Integrity** | `AOG-TST-001` – `AOG-TST-014` | Removed test methods, disabled/skipped/focused tests (`@Disabled`, `t.Skip`, `[Ignore]`, `@pytest.mark.skip`, `#[ignore]`, `it.skip`/`it.only`/`xit`/`fit`), removed assertions, weakened assertions, trivial assertions (`assert True`, `assert!(true)`, `expect(x).toBe(x)`), emptied test bodies, swallowed assertion errors, deleted test files, build config skipping tests (`skipTests`, `<IsTestProject>false`, `--ignore=tests`, `test = false`, no-op `"test"` script), mocking class under test. |
| **DB Migrations** | `AOG-DB-001` – `AOG-DB-003` | Applied migration modified (`BLOCKER`), applied migration deleted or renamed (`BLOCKER`), duplicate migration version (`CRITICAL`). Covers **Flyway**, **Liquibase**, **Goose**, **golang-migrate**, **EF Core Migrations**, **Alembic**, and **Django Migrations**. |
| **Configuration** | `AOG-CFG-001` – `AOG-CFG-003` | Secrets in config files (`application*.yml`, `.env`, `appsettings*.json`), missing required config keys, hard-coded localhost/internal hosts and DSNs. |
| **Dependencies** | `AOG-DEP-001` – `AOG-DEP-005` | New dependency added (`INFO`), known OSV vulnerability (`CRITICAL`/`MAJOR` by CVSS v3.1), unresolved/hallucinated artifact (`BLOCKER`), unpinned version (snapshot, wildcard, or a range such as `^1.2.3` without a lockfile), dependency downgrade. |
| **API Compatibility** | `AOG-API-001` – `AOG-API-004` | Public/exported API signature changed, HTTP endpoint removed, new required request parameter, JSON response field renamed or removed. |
| **AI Debris** | `AOG-AI-001` – `AOG-AI-006` | Debug console output (`System.out`, `fmt.Print`, `Console.WriteLine`, `print`, `println!`/`dbg!`, `console.log`), `printStackTrace`, unimplemented stubs (`NotImplementedError`, `NotImplementedException`, `todo!()`, `TODO implement`), commented-out code, placeholder literals (`your-api-key`, `example.com`). |
| **Architecture / Suppressions / Syntax** | `AOG-ARCH-001`, `AOG-SUP-001` – `AOG-SUP-003`, `AOG-SYN-001` | Forbidden package/layer dependencies, suppressions without a reason (they have no effect), disallowed agent-added suppressions (`BLOCKER`), changes to AgentOmniGuard's own configuration or hooks (`BLOCKER`), syntax errors (`BLOCKER`). |
| **Build & Test Failures** | `AOG-COMP-001`, `AOG-TEST-001` | Real compiler/type-checker errors and failing unit tests at `END_OF_TURN` (`BLOCKER`). |

## Stack-Specific Rules

### Java — Spring / JPA (`AOG-SPR-001` – `AOG-SPR-017`)
Queries inside loops (N+1), `@Transactional` self-invocation/checked-exception/visibility pitfalls, derived query & JPQL validation against the module's JPA entity model, `javax` imports in Jakarta projects, unpaged `findAll()`, entity exposed directly in controller, field injection, and more (full JavaGuardCLI v1.0.0 parity).

### Go (`AOG-GO-001` – `AOG-GO-006`)
- `AOG-GO-001`: Ignored error return (`_ = ...` or unchecked `Close`/`Write`/`Exec`/`Query`/`Run`).
- `AOG-GO-002`: `defer` inside a loop (defers pile up until function return).
- `AOG-GO-003`: `http.Get`/`http.DefaultClient`/`http.Server` without timeouts.
- `AOG-GO-004`: Mutex `Lock()` / `RLock()` without the matching unlock in the same function.
- `AOG-GO-005`: `context.Background()` / `context.TODO()` inside an HTTP handler that already has a request context.
- `AOG-GO-006`: `http.Response.Body` or `sql.Rows` not closed (`defer resp.Body.Close()`).

### C# / .NET (`AOG-CS-001` – `AOG-CS-007`)
- `AOG-CS-001`: `async void` method (exempting `EventArgs` handlers).
- `AOG-CS-002`: Sync-over-async blocking (`.Result`, `.Wait()`, `.GetAwaiter().GetResult()`).
- `AOG-CS-003`: `new HttpClient()` instantiated per call/in a loop or without `Timeout`.
- `AOG-CS-004`: `IDisposable` local created without `using`.
- `AOG-CS-005`: `throw ex;` resetting the original stack trace.
- `AOG-CS-006`: EF Core / repository query inside a loop (N+1).
- `AOG-CS-007`: `.ToList().Where(...)` / `.AsEnumerable().Where(...)` filtering in memory.

### Python (`AOG-PY-001` – `AOG-PY-006`)
- `AOG-PY-001`: `requests.*` / `httpx.*` / `urlopen()` without `timeout=`.
- `AOG-PY-002`: Bare `except:` or broad `except Exception: pass/...`.
- `AOG-PY-003`: Mutable default argument (`def f(items=[], cfg={}):`).
- `AOG-PY-004`: `open(...)` outside a `with` context manager.
- `AOG-PY-005`: Blocking call (`time.sleep`, `requests.*`, `urlopen`) inside `async def`.
- `AOG-PY-006`: SQLAlchemy / Django ORM query inside a loop (N+1).

### Rust (`AOG-RS-001` – `AOG-RS-005`)
- `AOG-RS-001`: `.unwrap()` / `.expect()` in production code (exempting `#[cfg(test)]`, `#[test]`, and `fn main()`).
- `AOG-RS-002`: `unsafe` block without a `// SAFETY:` justification comment.
- `AOG-RS-003`: `std::sync::Mutex` / `RwLock` lock guard held across `.await`.
- `AOG-RS-004`: Blocking call (`std::thread::sleep`, `std::fs::*`, `reqwest::blocking::*`) inside `async fn`.
- `AOG-RS-005`: `reqwest::Client::new()` / `reqwest::get()` / `Client::builder()` without `.timeout()`.

### TypeScript / JavaScript (`AOG-TS-001` – `AOG-TS-006`)
- `AOG-TS-001`: `fetch()` or `axios.*` without `signal` / `timeout`.
- `AOG-TS-002`: Empty `catch {}` or swallowed Promise rejection (`.catch(() => {})`).
- `AOG-TS-003`: `@ts-ignore` / `@ts-nocheck` without an explanation.
- `AOG-TS-004`: DOM XSS sink (`.innerHTML =`, `.outerHTML =`, `document.write()`).
- `AOG-TS-005`: Type safety bypassed with `as any`.
- `AOG-TS-006`: Floating unawaited HTTP Promise (`fetch` / `axios`).

### React (`AOG-REACT-001` – `AOG-REACT-007`)
- `AOG-REACT-001`: Unsanitized `dangerouslySetInnerHTML` (`BLOCKER`).
- `AOG-REACT-002`: `javascript:` URI in JSX `href`/`src`/`action`.
- `AOG-REACT-003`: Rules of Hooks violation (hook called inside conditional or loop).
- `AOG-REACT-004`: `useEffect` missing cleanup return for `setInterval`/`addEventListener`/`subscribe`/`WebSocket`.
- `AOG-REACT-005`: Direct in-place mutation of `useState` state variable.
- `AOG-REACT-006`: Array index from `.map()` used as JSX `key={idx}`.
- `AOG-REACT-007`: `fetch()` inside `useEffect` without `AbortController` cleanup.

### Angular (`AOG-NG-001` – `AOG-NG-006`)
- `AOG-NG-001`: RxJS `.subscribe()` in `@Component`/`@Directive` without `takeUntilDestroyed` / `takeUntil` / `ngOnDestroy().unsubscribe()`.
- `AOG-NG-002`: Nested `.subscribe()` inside another `.subscribe()`.
- `AOG-NG-003`: `DomSanitizer.bypassSecurityTrust*` (`BLOCKER`).
- `AOG-NG-004`: Dynamic `[innerHTML]` / `[outerHTML]` or `javascript:` URI in Angular templates.
- `AOG-NG-005`: Angular `HttpClient` call without `timeout()` or `catchError()` / error handler.
- `AOG-NG-006`: `*ngFor` directive missing `trackBy`.
