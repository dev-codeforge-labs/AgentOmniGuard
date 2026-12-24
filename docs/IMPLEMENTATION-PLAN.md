# AgentOmniGuard — Phased Implementation Plan

Every phase ends with green `go test ./...` (and `CGO_ENABLED=0 go build ./cmd/agentomniguard`) and TDD fixtures where contracts or rules are defined.

## Core Platform Phases (Language-Agnostic)

| Phase | Deliverable | Key Tests |
|---|---|---|
| **0** | Go module bootstrap, CLI skeleton (`hook`, `check`, `install`, `uninstall`, `doctor`, `warmup`, `capture`, `handoff`, `rules`, `state`, `baseline`), fail-open executor, `.agentomniguard/` state layout & rotating logger | CLI smoke, fail-open exit 0, state layout & self-ignore, recursion guard |
| **1** | Domain model (`internal/model`), YAML config + env precedence (`internal/config`), 3 agent adapters (`claude`, `gemini`, `codex` + `apply_patch`), auto-detector, deterministic JSON output renderer, `capture` command | Golden payload parse tests, golden render tests (4 gates × 4 verdicts × 3 agents), patch parser table tests, config merge/validation |
| **2** | Windows/Unix-safe `ProcessRunner` (`internal/proc` with tree-kill & UTF-8) + Polyglot project/stack detector (`internal/project`) | Real subprocess tree-kill test, monorepo multi-stack detection fixtures |
| **3** | Report engine (`internal/report`): ranking, deduplication, cascade collapsing, budgeted agent text (ASCII folding), human Markdown (`last-report.md`), JSON, SARIF 2.1.0 | Golden renders, budget edge cases, SARIF schema validation |
| **4** | Change tracking (`internal/change`): baselines, fragment reversal, git diff/line ranges, message normalizer & fingerprints, new-vs-baseline multiset filter, multi-syntax suppressions (`//`, `#`, `<!-- -->`), two-layer file locks, session ledger | 36-case idempotent normalizer table, scoping table, concurrent ledger stress test, suppression audit (`AOG-SUP-001/002`) |
| **5** | Cross-language foundation: `internal/syntax` (pure-Go `gotreesitter` wrapper), `internal/rule` registry, `internal/secrets`, `internal/cfgcheck` (secrets & hard-coded hosts), `internal/db` (Flyway/Liquibase migrations), `internal/deps` (OSV + CVSS v3) | Real `gotreesitter` parsing smoke for all 8 languages, secret/migration/OSV unit tests |
| **6** | Gates & tamper protection (`internal/gate`): `ConfigGuard` (`AOG-SUP-003`), `TurnBaseline` (`turn-start`), `PostEditGate` (parallel + budget), `EndOfTurnGate` (multi-stack build/test routing + shell-edit catch-up) | End-to-end gate pipelines, `ConfigGuard` tamper blocking, budget exhaustion fail-open |
| **7** | Loop detection, handoff, consultation, notifications, repo index (`warmup`), & setup (`internal/loop`, `internal/handoff`, `internal/consult`, `internal/notify`, `internal/install`, `internal/project/index.go`): `install`/`uninstall`/`doctor`/`check`/`handoff`/`warmup` | §13.3 transition table tests, handoff redaction & solution pickup, fake consult CLI, idempotent hook config merging for Claude/Gemini/Codex, incremental index cache |

## Backend Language Phases

> **Rule ID convention:** Universal concepts share cross-language IDs (`AOG-SEC-001`, `AOG-TST-002`, `AOG-AI-003`, `AOG-DB-001`, etc.); language/framework-specific rules use dedicated prefixes (`AOG-SPR-*`, `AOG-GO-*`, `AOG-CS-*`, `AOG-PY-*`, `AOG-RS-*`, `AOG-TS-*`, `AOG-REACT-*`, `AOG-NG-*`).

| Phase | Stack | Scope |
|---|---|---|
| **8** | **Java — Core Rules & Build** | Full JavaGuardCLI v1.0.0 parity Part 1: `AOG-SYN`, `AOG-SEC-001..015`, `AOG-PERF-001..009`, `AOG-REL-001..019`, `AOG-CONC-001..011`, `AOG-RES-001..006`, `AOG-AI-001..006`, `AOG-ARCH-001`, Maven & Gradle build runners, affected JUnit selection & JUnit XML parsing, Maven/Gradle dependency parsers |
| **9** | **Java — Spring/JPA, Test Integrity, API/HTTP & Config Keys** | Full JavaGuardCLI v1.0.0 parity Part 2: `AOG-SPR-001..017` (including entity model for derived queries & JPQL), `AOG-TST-001..014`, `AOG-API-001..004` (public API + HTTP/JSON contracts), `AOG-CFG-002` (Spring `@Value`/`@ConfigurationProperties`), ported `bad/`/`good/` TDD sample suite |
| **10** | **Go** | `go/parser` AST rules (SQL/cmd injection, goroutine/channel/mutex leaks, context/defer/error swallowing, HTTP timeouts, Goose/golang-migrate DB migrations, test integrity, AI debris), `go vet` / `go test` affected runner, `go.mod` OSV (`Go`), optional `golangci-lint` |
| **11** | **C# / .NET** | `gotreesitter` C# rules (SQL/cmd/XXE/TLS, `async void`/`.Result`/`.Wait()` deadlocks, undisposed `IDisposable`, EF Core N+1 / tracking / EF Core Migrations, ASP.NET Core auth/CORS/validation, xUnit/NUnit/MSTest integrity), `dotnet build`/`dotnet test`, `*.csproj` OSV (`NuGet`) |
| **12** | **Python** | `gotreesitter` Python rules (SQL/subprocess/pickle/eval/YAML, mutable defaults, bare except, missing timeouts, FastAPI/Django/SQLAlchemy pitfalls, Alembic/Django migrations, pytest/unittest integrity), `pytest` runner, optional `ruff`, `pyproject.toml`/`requirements.txt` OSV (`PyPI`) |
| **13** | **Rust** | `gotreesitter` Rust rules (`unwrap`/`expect` in prod, `unsafe` hygiene, blocking calls in async/Tokio, `MutexGuard` across `.await`, test integrity), `cargo check`/`cargo test`/`cargo clippy`, `Cargo.toml` OSV (`crates.io`) |

## Frontend Language Phases

| Phase | Stack | Scope |
|---|---|---|
| **14** | **TypeScript / JavaScript** | `gotreesitter` TS/JS rules (XSS, `eval`/`Function`, command/SQL injection, prototype pollution, unhandled promises, loose equality/NaN, secrets, Vitest/Jest integrity), `tsc --noEmit`, `vitest`/`jest` runner, `package.json` OSV (`npm`), optional `eslint` |
| **15** | **React** | TSX/JSX rules (`dangerouslySetInnerHTML`, Rules of Hooks, `useEffect` missing cleanup/infinite loops, direct state mutation, array index keys, Testing Library integrity) |
| **16** | **Angular** | TS + HTML template rules (unsubscribed RxJS observables, `bypassSecurityTrust*`, nested subscriptions, memory leaks in `ngOnInit`, signal/OnPush pitfalls, `[innerHTML]`, Jasmine/Jest integrity), `ng build`/`ng test` |

## Finalization

| Phase | Deliverable |
|---|---|
| **17** | Cross-platform release packaging (Windows/Linux/macOS static binaries via `CGO_ENABLED=0`), E2E polyglot monorepo benchmarks, user manuals (`README.md`, `USAGE.md`, `rules.md`) |
