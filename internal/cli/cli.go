package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/angular"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/csharp"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/golang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/java"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/python"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/react"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/rust"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/typescript"
)

var registerLangsOnce sync.Once

func ensureLanguagesRegistered() {
	registerLangsOnce.Do(func() {
		java.Register()
		golang.Register()
		csharp.Register()
		python.Register()
		rust.Register()
		typescript.Register()
		react.Register()
		angular.Register()
	})
}

// Version is set at build time via -ldflags; defaults to dev snapshot.
var Version = "0.1.0-dev"

// Exit codes for manual commands (hook mode uses agent-specific exit codes).
const (
	ExitOK            = 0
	ExitBlock         = 1
	ExitUsage         = 2
	ExitConfig        = 3
	ExitEnvironment   = 4
	ExitInternalError = 5
)

// GlobalOptions holds flags accepted before the subcommand.
type GlobalOptions struct {
	ProjectDir string
	ConfigPath string
	Verbose    bool
}

// IO bundles standard streams and environment for deterministic testing.
type IO struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Env    map[string]string
	Cwd    string
}

// DefaultIO constructs IO wired to the real OS process streams and environment.
func DefaultIO() IO {
	env := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			env[k] = v
		}
	}
	cwd, _ := os.Getwd()
	return IO{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Env:    env,
		Cwd:    cwd,
	}
}

// Run dispatches CLI arguments and returns the process exit code.
func Run(args []string, ioStreams IO) int {
	ensureLanguagesRegistered()
	var global GlobalOptions
	var showVersion bool

	fs := flag.NewFlagSet("agentomniguard", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&global.ProjectDir, "project-dir", "", "Project root directory (default: auto-detected).")
	fs.StringVar(&global.ConfigPath, "config", "", "Explicit configuration file path.")
	fs.BoolVar(&global.Verbose, "verbose", false, "Enable debug logging to .agentomniguard/logs/agentomniguard.log.")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit.")
	fs.Usage = func() { printRootUsage(ioStreams.Stdout) }

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if showVersion {
		fmt.Fprintf(ioStreams.Stdout, "AgentOmniGuard %s\n", Version)
		return ExitOK
	}

	rest := fs.Args()
	if len(rest) == 0 {
		printRootUsage(ioStreams.Stdout)
		return ExitOK
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "hook":
		return runHook(global, cmdArgs, ioStreams)
	case "capture":
		return runCapture(global, cmdArgs, ioStreams)
	case "check":
		return runCheck(global, cmdArgs, ioStreams)
	case "install":
		return runInstall(global, cmdArgs, ioStreams)
	case "uninstall":
		return runUninstall(global, cmdArgs, ioStreams)
	case "doctor":
		return runDoctor(global, cmdArgs, ioStreams)
	case "warmup":
		return runWarmup(global, cmdArgs, ioStreams)
	case "handoff":
		return runHandoff(global, cmdArgs, ioStreams)
	case "consult":
		return runConsult(global, cmdArgs, ioStreams)
	case "rules":
		return runRules(global, cmdArgs, ioStreams)
	case "state":
		return runState(global, cmdArgs, ioStreams)
	case "baseline":
		return runBaseline(global, cmdArgs, ioStreams)
	case "help", "-h", "--help":
		printRootUsage(ioStreams.Stdout)
		return ExitOK
	default:
		fmt.Fprintf(ioStreams.Stderr, "Unknown command %q. Run 'agentomniguard --help' for usage.\n", cmd)
		return ExitUsage
	}
}

func runStub(name, desc string, args []string, ioStreams IO, phase int) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(ioStreams.Stdout, "Usage: agentomniguard %s [options]\n\n%s\n", name, desc)
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	fmt.Fprintf(ioStreams.Stderr, "Command %q is scheduled for Phase %d.\n", name, phase)
	return ExitOK
}

func printRootUsage(w io.Writer) {
	fmt.Fprintf(w, `AgentOmniGuard %s - polyglot quality gate for AI coding agents

Usage:
  agentomniguard [global flags] <command> [command flags]

Global flags:
  --project-dir <path>   Project root directory (default: auto)
  --config <file>        Explicit configuration file
  --verbose              Enable debug logging to .agentomniguard/logs/agentomniguard.log
  --version              Print version and exit
  --help                 Show help

Commands:
  hook        Hook entry point invoked by Claude Code, Gemini CLI, or Codex
  check       Run checks manually against files or uncommitted changes
  install     Install AgentOmniGuard hooks into agent configuration
  uninstall   Remove AgentOmniGuard hooks from agent configuration
  doctor      Verify environment, toolchains, git, and agent hooks
  warmup      Pre-warm project caches
  capture     Capture raw hook payloads and redacted env metadata
  handoff     Generate AI_HANDOFF_CONTEXT.md on demand
  rules       List rules with effective severity and enabled state
  state       Manage session state (state clear)
  baseline    Manage baselines (baseline reset)
`, Version)
}
