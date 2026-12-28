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
| `install --agent claude\|gemini\|codex\|antigravity\|all [--scope project\|user] [--pre-edit auto\|always\|never] [--command <path>] [--dry-run]` | Writes hook entries into `.claude/settings.json`, `.gemini/settings.json`, `.codex/hooks.json`, and/or `.agents/hooks.json` without clobbering existing user hooks. |
| `uninstall --agent claude\|gemini\|codex\|antigravity\|all [--scope project\|user]` | Cleanly removes AgentOmniGuard hook entries. |
| `warmup` | Scans the repository once and caches detected stacks and metadata in `.agentomniguard/cache/index.json`. |
| `doctor` | Checks git status/ownership, installed hooks, detected stacks, and available language toolchains (`mvn`, `gradle`, `go`, `dotnet`, `python`, `pytest`, `cargo`, `tsc`, `ng`, etc.). |
| `check [--full] [--format text\|md\|json\|sarif] [--output <file>] [<paths>...]` | Runs the fast checks on the named files and folders, or on every uncommitted change, compared with `git HEAD`. `--full` runs the end-of-turn checks (build, affected tests, OSV) on every uncommitted change. Flags go before the paths. |
| `rules [--lang <stack>] [--category <category>] [--enabled]` | Prints all registered rules with their effective severity, gate, and enabled status. |
| `hook --agent claude\|gemini\|codex\|antigravity` | Hook entry point invoked automatically by the coding agent. |
| `capture [--out <dir>]` | Captures raw hook payloads and redacted environment variables for debugging. |
| `handoff [--session <id>] [--consult claude\|gemini\|codex\|antigravity]` | Generates `AI_HANDOFF_CONTEXT.md` on demand, and optionally asks a second model about it. |
| `state clear [--session <id> \| --all]` | Resets `.agentomniguard/` session ledgers, baselines, and loop counters. |
| `baseline reset [--session <id>]` | Re-snapshots current file contents as the new baseline. |

Exit codes of `check`: `0` nothing blocks, `1` blocking findings, `2` wrong options or paths, `3` invalid configuration, `4` the uncommitted changes cannot be listed (for example, outside a git repository without naming files), `5` internal error. A run that could not check everything says so: the verdict reads `PASS, NOT FULLY VERIFIED` or `NOT VERIFIED - nothing was checked`, and the reasons are under `Not verified` (`unverified` in JSON). The exit code does not change.

## Google Antigravity

`install --agent antigravity` writes `.agents/hooks.json`, which the Antigravity app, its IDE and the `agy` CLI read (`~/.gemini/config/hooks.json` with `--scope user`). Its hooks offer less than those of the other agents, so some things work differently:

- After an edit, the report is added to the result of the tool. At the end of the turn, a blocking report makes the agent continue.
- Antigravity shows no message of a hook to the user. What you should know about a turn (checks that could not be done, an invalid configuration, a halted session) is told by the agent at the start of your next message. It is also in `.agentomniguard/logs/agentomniguard.log`, and a halted session sends a notification.
- Advisory findings of the end of the turn are not shown. Run `agentomniguard check --full` to see them.
- The edits of subagents are checked as they are made, and compiled and tested when the main conversation ends its turn.
- Nothing runs when a turn is canceled or ends with an error or a limit. The next turn checks those edits.
- With several workspace folders, only the one that holds the working directory is checked.
- Antigravity is not used for second opinions (`consult`), because `agy -p` does not read the question from its input.

## Environment Variables

- `AGENTOMNIGUARD_DISABLED=1`: Immediately bypasses all hook execution (exit `0`, empty output). Also used internally to prevent recursion during second-model consultation.

## Configuration (`agentomniguard.yml`)

AgentOmniGuard merges defaults → `~/.agentomniguard/config.yml` → `<repo>/agentomniguard.yml` → `--config <file>`.

```yaml
exclude:                 # replaces the default list (generated code, node_modules, ...)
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

build:
  maven:
    useDaemon: true      # use mvnd when it is on PATH and there is no wrapper
    offlineFirst: true   # try "mvn -o" first, and go online only when something is missing
    extraArgs: []        # also in gradle, dotnet, go, cargo, python and node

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

consult:
  enabled: false         # ask another agent CLI for a second opinion before the HALT
  order:                 # the first one installed that is not the stuck agent
    - gemini
    - codex
    - claude
  timeoutSeconds: 300

report:
  sarif: false           # also write .agentomniguard/reports/last-report.sarif after every check

state:
  retentionDays: 7       # sessions, reports and handoffs older than this are deleted

notify:
  terminalBell: true
  sound: true
  toast: true
  consultation: false    # also notify when a second opinion arrives
  ntfy:
    enabled: false
    url: ""              # for example https://ntfy.sh/<topic>
```

These are the settings most projects touch. [`defaults.yml`](../internal/config/defaults.yml) has every key with its default value. Unknown keys are ignored and noted in `.agentomniguard/logs/agentomniguard.log`. If the file is not valid, manual commands stop with exit code `3`; hooks keep working with the built-in defaults and tell you so at the end of every turn. A session keeps the configuration it started with, so changes take effect in the next one.

`build.<tool>.extraArgs` are added to both the compilation and the tests, so use options that both accept, for example `["-Pci"]` for Maven or `["-c", "Release"]` for .NET. The exceptions: Python options only go to pytest, Node options only to vitest, jest or `ng test`, `go vet` only gets build flags such as `-tags`, and with Cargo whatever follows `"--"` only goes to the test binaries.

Folders named `bin` and `build` are skipped only when a build tool writes them, that is, when they are next to a `.csproj`, a `build.gradle`, a `package.json` (only `build`) and similar files. Source folders with those names, such as `src/bin` in Rust, are checked. A configuration created by an earlier version may still list `**/bin/**` and `**/build/**` under `exclude`; delete those two lines to have them checked.

> **Config Tampering Guard**: If an AI agent modifies `agentomniguard.yml` during a session to weaken severities, disable rules, or disable gates, AgentOmniGuard emits a BLOCKER finding (`AOG-SUP-003`) and ignores the weakened settings.

## Verdicts & Gate Policy

- **`POST_EDIT` (fast gate)**: blocks only on high-precision findings (`BLOCKER`, syntax errors `AOG-SYN-001` in Go and JavaScript, and serious test weakening). Everything else is advisory so in-progress edits are not interrupted.
- **`END_OF_TURN` (full gate)**: real compiler errors, failing affected tests, and `CRITICAL` / `BLOCKER` findings block the turn; `MAJOR` and `INFO` are summarized.

Whatever could not be checked (a compiler or test runner that is not installed, a step that ran out of time, a file that one of the rules could not process) never counts as verified. The hooks tell you so in one line at the end of the turn, `AgentOmniGuard did not verify everything: ...`, whatever the verdict, and write the whole list to `.agentomniguard/logs`. It never blocks the agent.

Syntax errors come from embedded grammars, which can lag behind the newest syntax of a language. So after an edit, a syntax error in Java, C#, Python, Rust or TypeScript is only advice (unless `fastGate.compileErrors` is `block`), and at the end of the turn the real compiler has the last word: if it accepts the file, the finding is dropped and the file is listed as not fully verified. Angular templates are only checked by `ng build`.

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
2. **Second-Model Consultation** *(optional, `consult.enabled`)*: Sends the redacted handoff to another agent CLI in the background, in read-only mode and with `AGENTOMNIGUARD_DISABLED=1`. The answer is saved in `.agentomniguard/handoff/` and reaches the stuck agent with the result of its next check. If the consultation fails, the next blocked run is a HALT. You can also give an answer yourself by writing it to `AI_SOLUTION.md` in the project root.
3. **HALT & Handoff**: Stops the loop, sends local notifications (bell/sound/toast/ntfy), and writes `AI_HANDOFF_CONTEXT.md` summarizing the failing rules, touched files, and history so you or another model can take over cleanly.
