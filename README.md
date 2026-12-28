# AgentOmniGuard

A fast, single-binary, polyglot quality gate for AI coding agents (**Claude Code**, **Gemini CLI**, **Codex**, and **Google Antigravity**).

AgentOmniGuard plugs into your agent's hook system. Every time the agent edits code it inspects the change in milliseconds and returns short, ranked, ASCII feedback the agent can act on immediately. At the end of each turn it runs the real compiler and affected tests for only the stacks touched in that turn, catches shell edits invisible to edit hooks, checks dependencies against OSV, and halts stuck agents with a structured handoff.

```text
agent edits a file ──► POST_EDIT gate (milliseconds, pure-Go AST)
  syntax · security · reliability · performance · concurrency · resilience
  framework rules (Spring/JPA · EF Core · Django/SQLAlchemy · Tokio · React · Angular)
  test integrity · AI debris · DB migrations · secrets · hard-coded hosts

agent finishes its turn ──► END_OF_TURN gate (only stacks modified in this turn)
  real build/type-check (mvn/gradle · go vet · dotnet · py_compile · cargo · tsc · ng)
  affected unit tests (JUnit · go test · TRX · pytest · cargo test · Vitest/Jest · ng test)
  dependency diff & OSV advisories · API compatibility · shell-edit catch-up

agent stuck in a loop ──► strategy hint ─► optional second-model consultation ─► HALT + AI_HANDOFF_CONTEXT.md
```

## Supported Languages & Stacks

AgentOmniGuard ships as a **single static binary (`CGO_ENABLED=0`, ~18 MiB)** with zero runtime dependencies (no JVM, no Python, no Node required to run the gate) and first-class **polyglot monorepo** support:

| Stack | AST Engine | Build / Type-Check | Affected Tests | Dependencies (OSV) | DB Migrations |
|---|---|---|---|---|---|
| **Java** (full JavaGuardCLI v1.0.0 parity) | `gotreesitter/java` | Maven / Gradle (offline-first + fallback) | JUnit XML | `pom.xml`, `build.gradle(.kts)` (Maven) | Flyway, Liquibase |
| **Go** | stdlib `go/parser` + `go/ast` | `go vet` | `go test -json` | `go.mod` (Go) | Goose, golang-migrate |
| **C# / .NET** | `gotreesitter/c_sharp` | `dotnet build` (MSBuild/Roslyn) | `dotnet test --logger trx` | `*.csproj`, `Directory.Packages.props` (NuGet) | EF Core Migrations |
| **Python** | `gotreesitter/python` | `python -m py_compile` | `pytest --junitxml` | `pyproject.toml`, `requirements*.txt` (PyPI) | Alembic, Django |
| **Rust** | `gotreesitter/rust` | `cargo check --tests` (JSON) | `cargo test` | `Cargo.toml` (crates.io) | — |
| **TypeScript / JS** | `gotreesitter/typescript`, `tsx`, `javascript` | `tsc --noEmit` | Vitest / Jest (JSON) | `package.json` (npm) | — |
| **React** | `gotreesitter/tsx` | via TypeScript stack | Vitest / Jest / RTL | via `package.json` | — |
| **Angular** | `gotreesitter/typescript`, `angular` | `ng build` (`TS*`/`NG*`) | `ng test` (Karma/Jasmine) | via `package.json` | — |

## Principles

- **Checks what matters** (compilation, tests, security, reliability, resilience, concurrency, migrations, test integrity) and never style or formatting bikeshedding.
- **Session-scoped**: reports only problems introduced by the current agent session (pre-edit snapshot or `git HEAD`), never legacy debt.
- **Catches test-cheating**: detects removed tests, disabled/skipped tests, emptied bodies, dropped assertions, trivial assertions, swallowed assertion errors, and build-config test skips.
- **Read-only on your code**: never modifies user source files and never runs state-changing git commands.
- **Fail-open**: an internal AgentOmniGuard error or timeout never breaks your agent hook (always exits `0` in hook mode).

## Quick Start

Download a release archive for your platform (`windows-amd64`, `linux-amd64`, `linux-arm64`, or `darwin-arm64`) or build from source, put `agentomniguard` on your `PATH`, and initialize your project:

```bash
agentomniguard install --agent all      # or: claude | gemini | codex | antigravity
agentomniguard warmup                   # pre-warm polyglot repository index
agentomniguard doctor                   # verify stacks, toolchains, git, and hooks
```

Work with your coding agent as usual. Blocking findings come back to the agent as concise ranked hook feedback; manual checks and CI runs are also supported:

```bash
agentomniguard check                    # check uncommitted changes
agentomniguard check --format sarif     # emit SARIF 2.1.0 for GitHub Code Scanning
agentomniguard rules --lang python      # list effective rules for a language
```

## Supported Agents

| Capability | Claude Code | Gemini CLI | Codex | Antigravity (app, IDE, `agy`) |
|---|---|---|---|---|
| Hook config file | `.claude/settings.json` | `.gemini/settings.json` | `.codex/hooks.json` | `.agents/hooks.json` |
| Start of turn (silent tree snapshot) | `UserPromptSubmit` | `BeforeAgent` | `UserPromptSubmit` | first `PreInvocation` |
| Before edit (baseline snapshot) | `PreToolUse` | `BeforeTool` | `PreToolUse` | `PreToolUse` |
| After edit (`POST_EDIT`) | `PostToolUse` | `AfterTool` | `PostToolUse` | `PostToolUse` |
| End of turn (`END_OF_TURN`) | `Stop` | `AfterAgent` | `Stop` | `Stop` |
| Block contract | exit code `2` + stderr report | `{"decision":"deny"}` | `{"decision":"block"}` | report added to the tool result; `{"decision":"continue"}` at the end |

Shell edits (`sed`, `cat >`, PowerShell `Set-Content`) that bypass edit hooks are automatically caught at `END_OF_TURN` by comparing the git working tree against the start-of-turn snapshot.

## Building from Source

Requires Go 1.27.1 or later (no C compiler needed; `CGO_ENABLED=0`).

To build all release deliverables (`dist/agentomniguard-<version>-<os>-<arch>.{zip,tar.gz}` + `SHA256SUMS.txt`):

```bash
# Windows
build.cmd 1.0.0

# Linux / macOS
./build.sh 1.0.0
```

Pass `--skip-tests` to skip `go test` during local packaging. To build only for your current platform:

```bash
TAGS="grammar_subset,grammar_subset_java,grammar_subset_c_sharp,grammar_subset_python,grammar_subset_rust,grammar_subset_typescript,grammar_subset_tsx,grammar_subset_javascript,grammar_subset_angular,grammar_subset_html,grammar_subset_sql"

CGO_ENABLED=0 go test -count=1 -tags "$TAGS" ./...
CGO_ENABLED=0 go build -tags "$TAGS" -ldflags "-s -w" -o agentomniguard ./cmd/agentomniguard
```

## Documentation

- [Usage Manual](docs/USAGE.md) — CLI commands, configuration (`agentomniguard.yml`), suppressions, loop guard, and troubleshooting.
- [Rule Reference](docs/RULES.md) — all 160 rules across cross-language and stack-specific families.

## License

Copyright 2026 Alejandro Alberca Manzaneque. Licensed under the [Apache License, Version 2.0](LICENSE); see [NOTICE](NOTICE).
