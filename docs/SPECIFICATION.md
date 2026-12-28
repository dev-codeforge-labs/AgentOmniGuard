# AgentOmniGuard — Specification

| | |
|---|---|
| Product | AgentOmniGuard |
| Executable | `agentomniguard` (`agentomniguard.exe` on Windows) |
| Go Module | `github.com/dev-codeforge-labs/agentomniguard` |
| Language / runtime | Go 1.27+ (`CGO_ENABLED=0`, single static binary) |
| AST engine | Pure-Go `gotreesitter` (`github.com/odvcencio/gotreesitter`) + stdlib `go/parser` for Go |
| License | Apache License, Version 2.0 |

---

## 1. Purpose & Hard Principles

**AgentOmniGuard** is a polyglot, deterministic quality gate for AI coding agents (**Claude Code**, **Gemini CLI**, **Codex**, **Google Antigravity**). Migrated from JavaGuardCLI v1.0.0 to Go, it brings instant native startup (~5–15 ms) and multi-stack / monorepo support across backend and frontend ecosystems.

### Hard principles (carried directly from JavaGuardCLI v1.0.0)
1. **Never modifies analyzed source code.** Read, analyze, build, test, and report only.
2. **Never runs state-changing git commands.** Read-only git only (`status`, `diff`, `show`, `rev-parse`, `ls-files`).
3. **Fail-open.** Any internal error in hook mode exits `0` (and emits a `systemMessage` when the agent is known).
4. **Only judge the session's change.** Findings are scoped to `current - baseline` (pre-edit snapshot, reverse-reconstructed edit fragments, the content of already uncommitted files at `turn-start`, or `git HEAD`; a moved file keeps the baseline of its old path), so pre-existing legacy debt is never blamed on the agent.
5. **Precision over recall.** Never check style, formatting, naming, or Javadoc. Only report real bugs, security flaws, reliability/concurrency/resilience defects, test-weakening, and AI debris.
6. **Token economy.** Agent-facing output is compact plain-text/Markdown (ASCII by default), ranked, deduplicated, cascade-collapsed, and budgeted.
7. **Config tamper protection (`AOG-SUP-003`).** Session config and own hook entries are frozen on first touch (`ConfigGuard`); agent edits to disable AgentOmniGuard have no effect and trigger a `BLOCKER`.
8. **Deterministic core.** No embedded LLM; the only optional AI call is the opt-in read-only second-model consultation when an agent is stuck.

---

## 2. Polyglot / Monorepo Architecture

A single repository may contain multiple language stacks simultaneously (e.g. `backend/` in Java/Spring or C#/.NET or Go alongside `frontend/` in Angular or React/TypeScript).

- **Stack discovery (`internal/project`):** walks the repository to discover all active language workspaces/modules (`pom.xml`, `build.gradle*`, `go.mod`, `*.csproj`/`*.sln`, `pyproject.toml`/`requirements.txt`, `Cargo.toml`, `package.json`, `angular.json`, `tsconfig.json`).
- **`POST_EDIT` routing:** each edited file is routed by extension/path/stack to its registered `lang.Analyzer` (plus cross-language analyzers: secrets, config files, database migrations, test integrity). Runs in-process in pure Go within `fastGate.budgetMillis` (default 3000 ms).
- **`END_OF_TURN` routing:** computes the turn's changed set (`ledger ∪ git status` since `turn-start`), groups changed files by discovered stack/module, and runs native compilation, affected tests, deep analysis, dependency checks (OSV per ecosystem), and API/HTTP contract checks **only for stacks modified in the turn**.

### Language & Framework Roadmap (Backend-first, then Frontend)
1. **Java** — Full parity with JavaGuardCLI v1.0.0 (130+ rules: SEC 15, PERF 9, REL 19, CONC 11, RES 6, SPR 17 incl. derived queries & JPQL entity model, TST 14, AI 6, DB 3 Flyway/Liquibase, CFG 3, API 4 incl. HTTP/JSON contracts, DEP 5, ARCH 1, SUP 3; Maven & Gradle runners, affected JUnit tests & XML parsing).
2. **Go** — Native `go/parser` AST rules, `go vet`, `go test` (affected packages), `go.mod` OSV (`Go` ecosystem), optional `golangci-lint`.
3. **C# / .NET** — `gotreesitter` C# AST rules (ASP.NET Core, EF Core, async/await pitfalls, SQL/auth/DI/resilience, xUnit/NUnit/MSTest integrity), `dotnet build` / `dotnet test`, `*.csproj` OSV (`NuGet`).
4. **Python** — `gotreesitter` Python AST rules (Django/FastAPI/SQLAlchemy, mutable defaults, subprocess/SQL/pickle/YAML security, pytest/unittest integrity), `pytest`, optional `ruff`, `pyproject.toml`/`requirements.txt` OSV (`PyPI`).
5. **Rust** — `gotreesitter` Rust AST rules (`unwrap`/`expect` in prod, `unsafe` hygiene, blocking in async/Tokio, lock-across-await, test integrity), `cargo check` / `cargo test` / `cargo clippy`, `Cargo.toml` OSV (`crates.io`).
6. **TypeScript / JavaScript** — `gotreesitter` TS/JS AST rules (XSS, prototype pollution, eval/command injection, floating promises, `any` abuse in security paths, Vitest/Jest integrity), `tsc --noEmit`, `vitest`/`jest`, `package.json` OSV (`npm`), optional `eslint`.
7. **React** — TSX/JSX rules (hooks rules, missing/unstable effect dependencies, `dangerouslySetInnerHTML`, state mutation, key anti-patterns, Testing Library integrity).
8. **Angular** — TS + HTML template rules (RxJS subscription leaks, `bypassSecurityTrust*`, change detection / signals pitfalls, DI scope mistakes, template binding issues, Jasmine/Karma/Jest integrity).

---

## 3. Hook Contracts (4 Gates × 4 Agents)

| Gate | CLI Flag | Claude Code | Gemini CLI | Codex | Antigravity | Purpose |
|---|---|---|---|---|---|---|
| `PRE_EDIT` | `pre-edit` | `PreToolUse` (`Edit\|Write\|MultiEdit`) | `BeforeTool` (`write_file\|replace`) | `PreToolUse` (`^apply_patch$`) | `PreToolUse` (`write_file\|edit_file`) | Optional pre-edit baseline snapshot. Silent, always PASS. |
| `POST_EDIT` | `post-edit` | `PostToolUse` (`Edit\|Write\|MultiEdit`) | `AfterTool` (`write_file\|replace`) | `PostToolUse` (`^apply_patch$`) | `PostToolUse` (`write_file\|edit_file`) | Fast AST + security + reliability + test-integrity checks. |
| `END_OF_TURN` | `end-of-turn` | `Stop` | `AfterAgent` | `Stop` | `Stop` | Full build, affected tests, deep checks, shell-edit catch-up. |
| `TURN_START` | `turn-start` | `UserPromptSubmit` | `BeforeAgent` | `UserPromptSubmit` | `PreInvocation` (`invocationNum` 0) | Snapshot dirty working-tree hashes for shell-edit detection. Silent, always PASS. |

### Output Channels
- **Claude Code:** PASS = empty stdout, exit 0. ADVISE = JSON (`hookSpecificOutput` on POST_EDIT, `systemMessage` on END_OF_TURN), exit 0. BLOCK = exit 2 + report on stderr (+ optional JSON `systemMessage`/`terminalSequence` on stdout). HALT = `{"continue":false,...}`, exit 0.
- **Gemini CLI:** Always exit 0 + single-line JSON stdout (`{}` for PASS, `{"decision":"deny","reason":...}` for BLOCK).
- **Codex:** Always exit 0 (empty stdout for PASS, `{"decision":"block","reason":...}` for BLOCK).
- **Antigravity:** Always exit 0 + JSON stdout (`{}` for PASS). POST_EDIT = `{"overwriteResult":"<original result> <report>"}`. END_OF_TURN BLOCK = `{"decision":"continue","reason":...}`; HALT = `{}`, which lets it stop. User notices wait for the next TURN_START (`injectSteps`).

---

## 4. Configuration, State, Rule IDs & Suppressions

- **Config files & precedence:** Built-in defaults → `~/.agentomniguard/config.yml` → `<project>/agentomniguard.yml` → `AGENTOMNIGUARD_<SECTION>_<KEY>` env vars → CLI flags.
- **Recursion guard:** `AGENTOMNIGUARD_DISABLED=1` env var or `<project>/.agentomniguard/disabled` marker file. The marker is honored only if it exists before the session's first hook; one created mid-session is ignored and reported as `AOG-SUP-003`.
- **State layout:** `<project>/.agentomniguard/` with self-ignoring `.gitignore` (`*`), `cache/`, `state/<session>/`, `reports/`, `handoff/`, `logs/agentomniguard.log`.
- **Rule IDs:** `AOG-<FAMILY>-<NNN>` (`AOG-SYN-001`, `AOG-SEC-001`, `AOG-PERF-001`, `AOG-REL-001`, `AOG-CONC-001`, `AOG-RES-001`, `AOG-SPR-001`, `AOG-TST-001`, `AOG-AI-001`, `AOG-DEP-001`, `AOG-API-001`, `AOG-DB-001`, `AOG-CFG-001`, `AOG-ARCH-001`, `AOG-SUP-001..003`, plus language-specific families such as `AOG-GO-*`, `AOG-CS-*`, `AOG-PY-*`, `AOG-RS-*`, `AOG-TS-*`, `AOG-REACT-*`, `AOG-NG-*`).
- **Inline suppressions:**
  - C-style (`//`): `// agentomniguard:ignore AOG-XXX-nnn -- <reason>` (also accepts `// aog:ignore ...`)
  - Hash (`#`, Python/YAML/TOML): `# agentomniguard:ignore AOG-XXX-nnn -- <reason>`
  - HTML/Angular templates: `<!-- agentomniguard:ignore AOG-XXX-nnn -- <reason> -->`
  - Missing reason → `AOG-SUP-001`, and the suppression has no effect; disallowed agent-added suppression → `AOG-SUP-002`; config/hook tampering → `AOG-SUP-003`.

---

## 5. Package Layout (`internal/`)

```text
cmd/agentomniguard/          # package main (entrypoint)
internal/
  cli/                       # commands: hook, check, install, uninstall, doctor, warmup, capture, handoff, rules, state, baseline
  model/                     # Finding, Severity, Category, Verdict, HookEvent, FileChange, GateResult, AgentFeedback
  config/                    # YAML defaults, layered merge, env overrides, validation
  state/                     # .agentomniguard/ layout, file locking, retention, rotating file logger
  adapter/                   # AgentAdapter, AgentDetector, PathNormalizer, HookOutputRenderer
    claude/                  # Claude Code hook protocol
    gemini/                  # Gemini CLI hook protocol
    antigravity/             # Google Antigravity hook protocol
    codex/                   # Codex hook protocol + apply_patch parser
  proc/                      # OS-safe ProcessRunner (UTF-8, bounded buffer, timeout, process-tree kill)
  project/                   # Polyglot stack/module/framework discovery
  change/                    # Baselines, fragment reversal, line diffs, fingerprints, suppressions, ledger
  report/                    # Agent text, Markdown, JSON, SARIF 2.1.0, dedup, compile-error collapser, ASCII folder
  syntax/                    # Pure-Go gotreesitter registry & query helpers + go/parser helpers
  rule/                      # Rule registry, metadata, per-rule config overrides, parallel execution
  secrets/                   # Reusable credential patterns & redaction
  db/                        # Flyway & Liquibase (+ future EF/Alembic/Prisma) migration checks
  cfgcheck/                  # Config-file secrets, hard-coded hosts, undefined config keys
  deps/                      # OSV client, CVSS v3, version comparator, multi-ecosystem manifest parsers
  gate/                      # PostEditGate, EndOfTurnGate, ConfigGuard, TurnBaseline, verdict policies
  loop/                      # History, 4 stagnation detectors, 3-level escalation state machine, strategy hints
  handoff/                   # AI_HANDOFF_CONTEXT.md builder, transcript extractor, redactor, AI_SOLUTION.md pickup
  consult/                   # Detached read-only second-model consultation runner
  notify/                    # Terminal bell, OS sound/toast, ntfy
  install/                   # Hook config merger/uninstaller + doctor checks for Claude, Gemini, Codex, Antigravity
  lang/                      # Language Analyzer & BuildRunner interfaces + stack registry
    java/                    # Full JavaGuardCLI v1.0.0 parity (AST, Spring/JPA, HTTP/API, TST, Maven/Gradle, JUnit XML)
    golang/                  # Go analyzer & build/test runner
    csharp/                  # C# / .NET analyzer & dotnet runner
    python/                  # Python analyzer & pytest runner
    rust/                    # Rust analyzer & cargo runner
    typescript/              # TS/JS base analyzer & tsc/vitest/jest runner
    react/                   # React/TSX analyzer
    angular/                 # Angular TS + HTML template analyzer
```
