# AgentOmniGuard Usage Manual

## CLI Commands

```text
agentomniguard [global flags] <command> [command flags]

Global flags:
  --project-dir <path>   Project root directory (default: auto-detected)
  --config <file>        Explicit configuration file path
  --verbose              Enable debug logging to .agentomniguard/logs/agentomniguard.log
  --version              Print version and exit
```

| Command | Purpose |
|---|---|
| `install --agent claude\|gemini\|codex\|all [--scope project\|user] [--pre-edit auto\|always\|never] [--command <path>] [--dry-run]` | Writes hook entries into `.claude/settings.json`, `.gemini/settings.json`, and/or `.codex/hooks.json` without clobbering existing user hooks. |
| `uninstall --agent claude\|gemini\|codex\|all [--scope project\|user]` | Cleanly removes AgentOmniGuard hook entries. |
| `warmup` | Scans the repository once and caches detected stacks and metadata in `.agentomniguard/cache/index.json`. |
| `doctor` | Checks git status/ownership, installed hooks, detected stacks, and available language toolchains (`mvn`, `gradle`, `go`, `dotnet`, `python`, `pytest`, `cargo`, `tsc`, `ng`, etc.). |
| `check [--full] [--format text\|md\|json\|sarif] [--output <file>] [<paths>...]` | Runs the fast checks on the named files and folders, or on every uncommitted change, compared with `git HEAD`. `--full` runs the end-of-turn checks (build, affected tests, OSV) on every uncommitted change. Flags go before the paths. |
| `rules [--lang <stack>] [--category <category>] [--enabled]` | Prints all registered rules with their effective severity, gate, and enabled status. |
| `hook --agent claude\|gemini\|codex` | Hook entry point invoked automatically by the coding agent. |
| `capture [--out <dir>]` | Captures raw hook payloads and redacted environment variables for debugging. |
| `handoff [--session <id>] [--consult claude\|gemini\|codex]` | Generates `AI_HANDOFF_CONTEXT.md` on demand, and optionally asks a second model about it. |
| `state clear [--session <id> \| --all]` | Resets `.agentomniguard/` session ledgers, baselines, and loop counters. |
| `baseline reset [--session <id>]` | Re-snapshots current file contents as the new baseline. |

Exit codes of `check`: `0` nothing blocks, `1` blocking findings, `2` wrong options or paths, `3` invalid configuration, `4` the uncommitted changes cannot be listed (for example, outside a git repository without naming files), `5` internal error. The `Notes` of the report list anything that could not be checked.

## Environment Variables

- `AGENTOMNIGUARD_DISABLED=1`: Immediately bypasses all hook execution (exit `0`, empty output). Also used internally to prevent recursion during second-model consultation.

## Configuration (`agentomniguard.yml`)

AgentOmniGuard merges defaults → `~/.agentomniguard/config.yml` → `<repo>/agentomniguard.yml` → `--config <file>`.

```yaml
exclude:                 # replaces the default list (build output, node_modules, ...)
  - "**/generated/**"
  - "**/*.pb.go"

languages:
  enabled:               # leave out the stacks you do not want checked
    - java
    - go
    - csharp
    - python
    - rust
    - typescript
    - react
    - angular

fastGate:
  enabled: true
  budgetMillis: 3000
  compileErrors: advise  # advise | block

fullGate:
  enabled: true
  budgetSeconds: 540
  maxConsecutiveBlocks: 3

tests:
  scope: affected        # affected | module | all | none
  maxClasses: 50
  includeIntegration: false
  unrelatedFailures: advise  # tests that already failed: advise | block

suppressions:
  allowAgentAdded: true  # false: a suppression added by the agent is a BLOCKER

deps:
  osv:
    enabled: true
    timeoutSeconds: 5

linters:
  external: true         # golangci-lint, ruff, clippy and eslint, when installed

rules:
  AOG-AI-001:
    severity: INFO       # override severity: BLOCKER | CRITICAL | MAJOR | INFO
  AOG-PERF-001:
    enabled: false       # disable a specific rule

arch:
  rules:
    - from: "com.acme.domain.**"
      mustNotDependOn:
        - "com.acme.infrastructure.**"

loop:
  repeatThreshold: 3     # same findings this many times in a row: hint, then HALT if it happens again
  oscillationWindow: 6   # runs searched for edits that go back and forth
  noProgressWindow: 5    # blocked runs without fewer findings
  maxBlockedRuns: 12     # HALT + notify + AI_HANDOFF_CONTEXT.md, whatever the pattern

notify:
  terminalBell: true
  sound: true
  toast: true
  ntfy:
    enabled: false
    url: ""              # for example https://ntfy.sh/<topic>
```

These are the settings most projects touch. [`defaults.yml`](../internal/config/defaults.yml) has every key with its default value. Unknown keys are ignored and noted in `.agentomniguard/logs/agentomniguard.log`. If the file is not valid, manual commands stop with exit code `3`; hooks keep working with the built-in defaults and tell you so at the end of every turn. A session keeps the configuration it started with, so changes take effect in the next one.

> **Config Tampering Guard**: If an AI agent modifies `agentomniguard.yml` during a session to weaken severities, disable rules, or disable gates, AgentOmniGuard emits a BLOCKER finding (`AOG-SUP-003`) and ignores the weakened settings.

## Verdicts & Gate Policy

- **`POST_EDIT` (fast gate)**: blocks only on high-precision findings (`BLOCKER`, syntax errors `AOG-SYN-001`, and serious test weakening). Everything else is advisory so in-progress edits are not interrupted.
- **`END_OF_TURN` (full gate)**: real compiler errors, failing affected tests, and `CRITICAL` / `BLOCKER` findings block the turn; `MAJOR` and `INFO` are summarized.

## Inline Suppressions

An agent or developer can suppress a specific false positive on the line above or inline using a mandatory reason after `--`:

```java
// agentomniguard:ignore AOG-SEC-001 -- table name comes from an allow-listed enum
```
```python
# aog:ignore AOG-PY-001 -- local unix socket with OS-level timeout
```

Both `agentomniguard:ignore` and `aog:ignore` prefixes are accepted. A new suppression without a reason has no effect and is itself reported (`AOG-SUP-001`), and every new suppression added during a session is surfaced in the summary for human review.

## Stuck-Agent Loop Guard & Handoff

AgentOmniGuard tracks repeated identical finding sets, oscillating edits (A → B → A), and zero-progress turns:

1. **Strategy Hint**: Tells the agent it is repeating the same blocked state and suggests changing approach.
2. **Second-Model Consultation** *(optional)*: Queries an alternative CLI model in the background with `AGENTOMNIGUARD_DISABLED=1` and writes `AI_SOLUTION.md`.
3. **HALT & Handoff**: Stops the loop, sends local notifications (bell/sound/toast/ntfy), and writes `AI_HANDOFF_CONTEXT.md` summarizing the failing rules, touched files, and history so you or another model can take over cleanly.
