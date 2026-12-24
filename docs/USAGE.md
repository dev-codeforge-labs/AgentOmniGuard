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
| `install --agent claude\|gemini\|codex\|all` | Writes hook entries into `.claude/settings.json`, `.gemini/settings.json`, and/or `.codex/hooks.json` without clobbering existing user hooks. |
| `uninstall --agent claude\|gemini\|codex\|all` | Cleanly removes AgentOmniGuard hook entries. |
| `warmup` | Scans the repository once and caches detected stacks and metadata in `.agentomniguard/cache/index.json`. |
| `doctor` | Checks git status/ownership, installed hooks, detected stacks, and available language toolchains (`mvn`, `gradle`, `go`, `dotnet`, `python`, `pytest`, `cargo`, `tsc`, `ng`, etc.). |
| `check [files...]` | Runs checks manually (`--gate fast\|full`, `--format text\|json\|sarif\|markdown`, `--no-scope` to scan full files instead of only session changes). |
| `rules [--lang <stack>] [--category <cat>] [--enabled]` | Prints all registered rules with their effective severity, gate, and enabled status. |
| `hook --agent claude\|gemini\|codex` | Hook entry point invoked automatically by the coding agent. |
| `capture [--out <dir>]` | Captures raw hook payloads and redacted environment variables for debugging. |
| `handoff` | Generates `AI_HANDOFF_CONTEXT.md` on demand for the current session. |
| `state clear` | Resets `.agentomniguard/` session ledgers, baselines, and loop counters. |
| `baseline reset` | Re-snapshots current file contents as the new baseline. |

## Environment Variables

- `AGENTOMNIGUARD_DISABLED=1`: Immediately bypasses all hook execution (exit `0`, empty output). Also used internally to prevent recursion during second-model consultation.

## Configuration (`agentomniguard.yml`)

AgentOmniGuard merges defaults → `~/.agentomniguard/config.yml` → `<repo>/agentomniguard.yml` → `--config <file>`.

```yaml
version: 1

exclude:
  - "**/generated/**"
  - "**/*.pb.go"

languages:
  java:
    enabled: true
  go:
    enabled: true
  csharp:
    enabled: true
  python:
    enabled: true
  rust:
    enabled: true
  typescript:
    enabled: true
  react:
    enabled: true
  angular:
    enabled: true

fastGate:
  enabled: true
  budgetMillis: 3000

fullGate:
  enabled: true
  budgetSeconds: 540

tests:
  scope: affected        # affected | all | none
  maxClasses: 50
  includeIntegration: false

deps:
  osv:
    enabled: true
    timeoutSeconds: 5

linters:
  external: false        # enable optional golangci-lint, ruff, clippy, eslint

rules:
  AOG-AI-001:
    severity: INFO       # override severity: BLOCKER | CRITICAL | MAJOR | INFO
  AOG-PERF-001:
    enabled: false       # disable a specific rule

architecture:
  forbiddenDependencies:
    - from: "com.acme.domain.**"
      to: "com.acme.infrastructure.**"
      reason: "Domain layer must not depend on infrastructure."

loopGuard:
  hintThreshold: 2       # inject strategy hint after N repeated blocks
  consultThreshold: 3    # optional second-model consultation
  haltThreshold: 5       # HALT + notify + AI_HANDOFF_CONTEXT.md

notifications:
  bell: true
  sound: true
  toast: true
  ntfyUrl: ""            # optional https://ntfy.sh/<topic>
```

> **Config Tampering Guard**: If an AI agent modifies `agentomniguard.yml` during a session to weaken severities, disable rules, or disable gates, AgentOmniGuard emits a BLOCKER finding (`AOG-CFG-TAMPER`) and ignores the weakened settings.

## Verdicts & Gate Policy

- **`POST_EDIT` (fast gate)**: blocks only on high-precision findings (`BLOCKER`, syntax errors `AOG-SYN-001`, and serious test weakening). Everything else is advisory so in-progress edits are not interrupted.
- **`END_OF_TURN` (full gate)**: real compiler errors, failing affected tests, and `CRITICAL` / `BLOCKER` findings block the turn; `MAJOR` and `INFO` are summarized.

## Inline Suppressions

An agent or developer can suppress a specific false positive on the line above or inline using a mandatory reason after `--`:

```java
// javaguard:ignore AOG-SEC-001 -- table name comes from an allow-listed enum
```
```python
# aog:ignore AOG-PY-001 -- local unix socket with OS-level timeout
```

Both `aog:ignore` and `javaguard:ignore` prefixes are accepted. Suppressions without a reason (`AOG-SUP-001`) are themselves reported as findings, and every new suppression added during a session is surfaced in the summary for human review.

## Stuck-Agent Loop Guard & Handoff

AgentOmniGuard tracks repeated identical finding sets, oscillating edits (A → B → A), and zero-progress turns:

1. **Strategy Hint**: Tells the agent it is repeating the same blocked state and suggests changing approach.
2. **Second-Model Consultation** *(optional)*: Queries an alternative CLI model in the background with `AGENTOMNIGUARD_DISABLED=1` and writes `AI_SOLUTION.md`.
3. **HALT & Handoff**: Stops the loop, sends local notifications (bell/sound/toast/ntfy), and writes `AI_HANDOFF_CONTEXT.md` summarizing the failing rules, touched files, and history so you or another model can take over cleanly.
