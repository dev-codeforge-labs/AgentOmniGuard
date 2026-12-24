package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func runState(global GlobalOptions, args []string, ioStreams IO) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard state clear [--session <id> | --all]")
		return ExitOK
	}
	if args[0] != "clear" {
		fmt.Fprintf(ioStreams.Stderr, "Unknown state subcommand %q. Expected 'clear'.\n", args[0])
		return ExitUsage
	}
	var sessionID string
	var all bool
	fs := flag.NewFlagSet("state clear", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&sessionID, "session", "", "Clear state for a specific session id.")
	fs.BoolVar(&all, "all", false, "Clear state for all sessions.")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	root := resolveCommandRoot(global, ioStreams)
	tracker := change.NewTracker(state.NewPaths(root), nil)
	if err := tracker.ClearState(sessionID, all || sessionID == ""); err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Failed to clear state: %v\n", err)
		return ExitInternalError
	}
	fmt.Fprintln(ioStreams.Stdout, "Session state cleared.")
	return ExitOK
}

func runBaseline(global GlobalOptions, args []string, ioStreams IO) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard baseline reset [--session <id>]")
		return ExitOK
	}
	if args[0] != "reset" {
		fmt.Fprintf(ioStreams.Stderr, "Unknown baseline subcommand %q. Expected 'reset'.\n", args[0])
		return ExitUsage
	}
	var sessionID string
	fs := flag.NewFlagSet("baseline reset", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&sessionID, "session", "", "Reset baselines for a specific session id (default: all sessions).")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	root := resolveCommandRoot(global, ioStreams)
	tracker := change.NewTracker(state.NewPaths(root), nil)
	if err := tracker.ResetBaselines(sessionID); err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Failed to reset baselines: %v\n", err)
		return ExitInternalError
	}
	fmt.Fprintln(ioStreams.Stdout, "Baselines reset.")
	return ExitOK
}

func resolveCommandRoot(global GlobalOptions, ioStreams IO) string {
	if explicit := resolveExplicitRoot(global.ProjectDir, ioStreams.Env); explicit != "" {
		return explicit
	}
	cwd := ioStreams.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	if abs, err := filepath.Abs(cwd); err == nil {
		return abs
	}
	return cwd
}
