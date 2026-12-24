package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/consult"
	"github.com/dev-codeforge-labs/agentomniguard/internal/handoff"
	"github.com/dev-codeforge-labs/agentomniguard/internal/install"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func runInstall(global GlobalOptions, args []string, ioStreams IO) int {
	var agentFlag, scope, preEdit, commandPath string
	var dryRun bool

	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&agentFlag, "agent", "", "Required: claude | gemini | codex | all.")
	fs.StringVar(&scope, "scope", "project", "project | user.")
	fs.StringVar(&preEdit, "pre-edit", "auto", "auto | always | never.")
	fs.StringVar(&commandPath, "command", "", "Path to agentomniguard binary (default: current executable).")
	fs.BoolVar(&dryRun, "dry-run", false, "Print resulting hook configuration without writing files.")
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard install --agent claude|gemini|codex|all [--scope project|user] [--pre-edit auto|always|never] [--command <path>] [--dry-run]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}

	agents, err := parseTargetAgents(agentFlag)
	if err != nil {
		fmt.Fprintln(ioStreams.Stderr, err)
		return ExitUsage
	}

	root := resolveCommandRoot(global, ioStreams)
	userHome, _ := os.UserHomeDir()
	if commandPath == "" {
		if exe, err := os.Executable(); err == nil {
			commandPath = exe
		} else {
			commandPath = "agentomniguard"
		}
	}

	includePreEdit := false
	switch strings.ToLower(strings.TrimSpace(preEdit)) {
	case "always":
		includePreEdit = true
	case "never":
		includePreEdit = false
	case "auto":
		gitClient := change.NewGitClient(proc.NewRunner(), root, 3*time.Second)
		isRepo, _ := gitClient.IsRepo(context.Background())
		includePreEdit = !isRepo
	default:
		fmt.Fprintf(ioStreams.Stderr, "Invalid --pre-edit value %q (expected auto, always, or never).\n", preEdit)
		return ExitUsage
	}

	windows := runtime.GOOS == "windows"
	for _, agent := range agents {
		targetPath, err := install.SettingsPath(agent, scope, root, userHome)
		if err != nil {
			fmt.Fprintln(ioStreams.Stderr, err)
			return ExitUsage
		}
		existing, _, err := install.ReadSettings(targetPath)
		if err != nil {
			fmt.Fprintf(ioStreams.Stderr, "Cannot parse %s: %v\n", targetPath, err)
			return ExitConfig
		}
		merged := install.MergeHooks(existing, agent, commandPath, windows, includePreEdit)
		if dryRun {
			formatted, _ := install.FormatJSON(merged)
			fmt.Fprintf(ioStreams.Stdout, "# %s\n%s\n", filepath.ToSlash(targetPath), formatted)
			continue
		}
		if err := install.WriteSettingsWithBackup(targetPath, merged); err != nil {
			fmt.Fprintf(ioStreams.Stderr, "Failed to write %s: %v\n", targetPath, err)
			return ExitInternalError
		}
		fmt.Fprintf(ioStreams.Stdout, "Installed %s hooks in %s\n", agent.DisplayName(), filepath.ToSlash(targetPath))
	}

	if !dryRun && strings.EqualFold(scope, "project") {
		paths := state.NewPaths(root)
		_ = paths.EnsureLayout()
		projCfg := filepath.Join(root, config.ProjectFileName)
		if _, err := os.Stat(projCfg); os.IsNotExist(err) {
			_ = os.WriteFile(projCfg, config.DefaultsYAML, 0o644)
			fmt.Fprintf(ioStreams.Stdout, "Created default %s\n", config.ProjectFileName)
		}
	}
	return ExitOK
}

func runUninstall(global GlobalOptions, args []string, ioStreams IO) int {
	var agentFlag, scope string
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&agentFlag, "agent", "", "Required: claude | gemini | codex | all.")
	fs.StringVar(&scope, "scope", "project", "project | user.")
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard uninstall --agent claude|gemini|codex|all [--scope project|user]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	agents, err := parseTargetAgents(agentFlag)
	if err != nil {
		fmt.Fprintln(ioStreams.Stderr, err)
		return ExitUsage
	}
	root := resolveCommandRoot(global, ioStreams)
	userHome, _ := os.UserHomeDir()
	for _, agent := range agents {
		targetPath, _ := install.SettingsPath(agent, scope, root, userHome)
		existing, exists, err := install.ReadSettings(targetPath)
		if err != nil {
			fmt.Fprintf(ioStreams.Stderr, "Cannot parse %s: %v\n", targetPath, err)
			return ExitConfig
		}
		if !exists {
			continue
		}
		cleaned := install.UninstallHooks(existing, agent)
		if err := install.WriteSettingsWithBackup(targetPath, cleaned); err != nil {
			fmt.Fprintf(ioStreams.Stderr, "Failed to update %s: %v\n", targetPath, err)
			return ExitInternalError
		}
		fmt.Fprintf(ioStreams.Stdout, "Removed %s hooks from %s\n", agent.DisplayName(), filepath.ToSlash(targetPath))
	}
	return ExitOK
}

func runDoctor(global GlobalOptions, args []string, ioStreams IO) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard doctor")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}

	root := resolveCommandRoot(global, ioStreams)
	userHome, _ := os.UserHomeDir()
	rows := install.RunDoctor(context.Background(), root, userHome, global.ConfigPath, ioStreams.Env)

	tw := tabwriter.NewWriter(ioStreams.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tCHECK\tDETAIL")
	hasFail := false
	for _, r := range rows {
		if r.Status == "FAIL" {
			hasFail = true
		}
		detail := r.Detail
		if r.Remediation != "" {
			detail += " -> " + r.Remediation
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Status, r.Check, detail)
	}
	_ = tw.Flush()
	if hasFail {
		return ExitEnvironment
	}
	return ExitOK
}

func runWarmup(global GlobalOptions, args []string, ioStreams IO) int {
	fs := flag.NewFlagSet("warmup", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard warmup")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}

	root := resolveCommandRoot(global, ioStreams)
	paths := state.NewPaths(root)
	if err := paths.EnsureLayout(); err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Failed to initialize state layout: %v\n", err)
		return ExitInternalError
	}

	start := time.Now()
	idx, err := project.BuildIndex(root)
	if err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Warmup failed: %v\n", err)
		return ExitInternalError
	}
	cachePath := filepath.Join(paths.CacheDir(), "index.json")
	if err := project.SaveIndex(cachePath, idx); err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Failed to save index: %v\n", err)
		return ExitInternalError
	}
	fmt.Fprintf(ioStreams.Stdout, "Warmup complete: %d stack(s), %d file(s) indexed in %s.\n",
		len(idx.Repository.Stacks), len(idx.Files), time.Since(start).Round(time.Millisecond))
	return ExitOK
}

func runHandoff(global GlobalOptions, args []string, ioStreams IO) int {
	var sessionID, consultAgent string
	fs := flag.NewFlagSet("handoff", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&sessionID, "session", "manual", "Session id to generate handoff for.")
	fs.StringVar(&consultAgent, "consult", "", "Optional second model CLI to consult immediately (claude|gemini|codex).")
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard handoff [--session <id>] [--consult claude|gemini|codex]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}

	root := resolveCommandRoot(global, ioStreams)
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	userHome, _ := os.UserHomeDir()
	src := config.DefaultSources(root, userHome, ioStreams.Env)
	src.Explicit = global.ConfigPath
	loaded, err := config.Load(src)
	if err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Configuration error: %v\n", err)
		return ExitConfig
	}
	cfg := loaded.Config

	repo, _ := project.Detect(root)
	tracker := change.NewTracker(paths, nil)
	ledger := tracker.LoadLedger(sessionID)
	touched := make(map[string]string, len(ledger.Files))
	for rel := range ledger.Files {
		touched[rel] = filepath.Join(root, filepath.FromSlash(rel))
	}

	handoffPath, err := handoff.BuildAndWrite(handoff.Request{
		Paths:        paths,
		Config:       &cfg,
		SessionID:    sessionID,
		AgentName:    "Manual",
		Gate:         model.GateEndOfTurn,
		Detector:     "manual",
		Attempts:     1,
		TouchedFiles: touched,
		Repo:         repo,
		Now:          time.Now().UTC(),
	})
	if err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Failed to generate handoff: %v\n", err)
		return ExitInternalError
	}
	fmt.Fprintf(ioStreams.Stdout, "Handoff written: %s\n", filepath.ToSlash(handoffPath))

	if strings.TrimSpace(consultAgent) != "" {
		cfg.Consult.Enabled = true
		cfg.Consult.Order = []string{consultAgent}
		cand, ok := consult.SelectAgent(model.AgentManual, cfg.Consult, ioStreams.Env, consult.IsWindows())
		if !ok {
			fmt.Fprintf(ioStreams.Stderr, "Consultation CLI %q not found on PATH.\n", consultAgent)
			return ExitEnvironment
		}
		rawHandoff, _ := os.ReadFile(handoffPath)
		solPath, err := consult.RunSync(context.Background(), proc.NewRunner(), paths, sessionID, cand,
			string(rawHandoff), time.Duration(cfg.Consult.TimeoutSeconds)*time.Second)
		if err != nil {
			fmt.Fprintf(ioStreams.Stderr, "Consultation failed: %v\n", err)
			return ExitInternalError
		}
		fmt.Fprintf(ioStreams.Stdout, "Solution written: %s\n", filepath.ToSlash(solPath))
	}
	return ExitOK
}

func parseTargetAgents(raw string) ([]model.AgentKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "claude":
		return []model.AgentKind{model.AgentClaude}, nil
	case "gemini":
		return []model.AgentKind{model.AgentGemini}, nil
	case "codex":
		return []model.AgentKind{model.AgentCodex}, nil
	case "all":
		return []model.AgentKind{model.AgentClaude, model.AgentGemini, model.AgentCodex}, nil
	default:
		return nil, fmt.Errorf("--agent is required and must be one of: claude, gemini, codex, all (got %q)", raw)
	}
}
