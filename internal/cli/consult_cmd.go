package cli

import (
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/consult"
	"github.com/dev-codeforge-labs/agentomniguard/internal/gate"
	"github.com/dev-codeforge-labs/agentomniguard/internal/loop"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/notify"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// launchConsultation starts "consult" as a detached process, because a hook has to answer the agent
// right away and a second model needs minutes.
func launchConsultation(global GlobalOptions, root string) func(loop.ConsultRequest) error {
	return func(req loop.ConsultRequest) error {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		command := []string{exe, "--project-dir=" + root}
		if global.ConfigPath != "" {
			explicit, err := filepath.Abs(global.ConfigPath)
			if err != nil {
				return err
			}
			command = append(command, "--config="+explicit)
		}
		command = append(command, "consult",
			"--session="+req.SessionID, "--agent="+string(req.Agent), "--handoff="+req.HandoffPath)
		return proc.StartDetached(command, root)
	}
}

// runConsult asks the second model about a handoff and leaves the answer, or the failure, where the
// next hook of the session finds it. Only hooks run it, so it is not part of the documented commands.
func runConsult(global GlobalOptions, args []string, ioStreams IO) int {
	var sessionID, agentFlag, handoffPath string
	fs := flag.NewFlagSet("consult", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&sessionID, "session", "", "Session that is stuck.")
	fs.StringVar(&agentFlag, "agent", "", "Agent that is stuck; another one is consulted.")
	fs.StringVar(&handoffPath, "handoff", "", "Handoff document to send.")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if sessionID == "" || handoffPath == "" {
		return ExitUsage
	}

	root := resolveCommandRoot(global, ioStreams)
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	logger, _ := state.OpenLogger(paths, global.Verbose)
	defer func() { _ = logger.Close() }()

	userHome, _ := os.UserHomeDir()
	loaded, err := config.Load(sessionSources(global, root, userHome, ioStreams.Env, newConfigGuard(global, paths, userHome), sessionID))
	if err != nil {
		logger.Warn("consultation skipped: invalid configuration", "error", err)
		return ExitConfig
	}
	cfg := loaded.Config
	runner := proc.NewRunner()
	notifier := notify.NewSystemNotifier(cfg.Notify, runner)

	solution, err := consultSecondModel(paths, &cfg, runner, sessionID, agentFlag, handoffPath, ioStreams.Env)
	if errors.Is(err, consult.ErrInFlight) {
		return ExitOK // the one already running answers for the whole session
	}
	if err != nil {
		logger.Warn("consultation failed", "session", sessionID, "error", err)
		loop.NewGuard(paths, &cfg, notifier, ioStreams.Env).RecordConsultationFailure(sessionID)
		return ExitEnvironment
	}
	logger.Info("consultation finished", "session", sessionID, "solution", solution)
	if cfg.Notify.Consultation {
		notifier.Send(context.Background(), notify.Event{
			Title:   "AgentOmniGuard second opinion",
			Message: "The second opinion for " + filepath.Base(root) + " is ready: " + filepath.ToSlash(solution),
		})
	}
	return ExitOK
}

func consultSecondModel(
	paths state.Paths,
	cfg *config.Config,
	runner proc.Runner,
	sessionID, stuckAgent, handoffPath string,
	env map[string]string,
) (string, error) {
	current, _ := model.ParseAgentKind(stuckAgent)
	candidate, ok := consult.SelectAgent(current, cfg.Consult, env, consult.IsWindows())
	if !ok {
		return "", errors.New("no other agent CLI is available")
	}
	text, err := os.ReadFile(handoffPath)
	if err != nil {
		return "", err
	}
	return consult.RunSync(context.Background(), runner, paths, sessionID, candidate, string(text),
		time.Duration(cfg.Consult.TimeoutSeconds)*time.Second)
}

func newConfigGuard(global GlobalOptions, paths state.Paths, userHome string) gate.ConfigGuard {
	guard := gate.NewConfigGuard(paths, userHome)
	if global.ConfigPath != "" {
		if abs, err := filepath.Abs(global.ConfigPath); err == nil {
			guard.ExplicitFile = abs
		}
	}
	return guard
}

// sessionSources points at the frozen session copies when there are any, so that what an agent edits
// mid-session cannot disable rules or choose the command to run.
func sessionSources(
	global GlobalOptions,
	root, userHome string,
	env map[string]string,
	guard gate.ConfigGuard,
	sessionID string,
) config.Sources {
	src := config.DefaultSources(root, userHome, env)
	src.Explicit = global.ConfigPath
	if guard.HasBaseline(sessionID) {
		src.ProjectFile = guard.FrozenProjectFile(sessionID)
		src.UserFile = guard.FrozenUserFile(sessionID)
		if frozen := guard.FrozenExplicitFile(sessionID); frozen != "" {
			src.Explicit = frozen
		}
	}
	return src
}
