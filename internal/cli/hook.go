package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter/registry"
	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/gate"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/loop"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/notify"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/report"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// FailOpen executes fn and guarantees that any panic is caught and mapped to
// fallback so a broken hook never blocks the developer's agent.
func FailOpen[T any](logger *slog.Logger, fn func() T, fallback func() T) (res T) {
	defer func() {
		if r := recover(); r != nil {
			if logger != nil {
				logger.Error("panic recovered in hook mode; failing open", "panic", fmt.Sprint(r))
			}
			res = fallback()
		}
	}()
	return fn()
}

func runHook(global GlobalOptions, args []string, ioStreams IO) int {
	return FailOpen(nil, func() int {
		var agentFlag, gateFlag string
		fs := flag.NewFlagSet("hook", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.StringVar(&agentFlag, "agent", "", "claude | gemini | codex | antigravity")
		fs.StringVar(&gateFlag, "gate", "", "pre-edit | post-edit | end-of-turn | turn-start")
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard hook [--agent claude|gemini|codex|antigravity] [--gate pre-edit|post-edit|end-of-turn|turn-start]")
				return ExitOK
			}
			return ExitOK
		}

		userDir := ioStreams.Cwd
		if userDir == "" {
			userDir, _ = os.Getwd()
		}
		if abs, err := filepath.Abs(userDir); err == nil {
			userDir = abs
		}

		if state.DisabledByEnv(ioStreams.Env) {
			return ExitOK
		}

		explicitRoot := resolveExplicitRoot(global.ProjectDir, ioStreams.Env)
		resp := handleHook(global, agentFlag, gateFlag, explicitRoot, userDir, ioStreams)
		if resp.Stdout != "" {
			_, _ = io.WriteString(ioStreams.Stdout, resp.Stdout)
		}
		if resp.Stderr != "" {
			_, _ = io.WriteString(ioStreams.Stderr, resp.Stderr)
		}
		return resp.ExitCode
	}, func() int { return ExitOK })
}

func handleHook(global GlobalOptions, agentFlag, gateFlag, explicitRoot, userDir string, ioStreams IO) adapter.Response {
	requestedAgent, _ := model.ParseAgentKind(agentFlag)
	if requestedAgent == model.AgentManual {
		requestedAgent = ""
	}
	requestedGate, _ := model.ParseGateKind(gateFlag)

	payload, _, payloadErr := adapter.ReadPayload(ioStreams.Stdin, adapter.ReadTimeout)

	root := explicitRoot
	if kind, _ := adapter.DetectAgent(payload, nil); kind == model.AgentAntigravity && global.ProjectDir == "" {
		root = "" // it names the project itself: the variables belong to the agent that started agy
	}
	if root == "" {
		root = adapter.ProjectDir(payload, adapter.ForCurrentOS(), userDir)
	}
	paths := state.NewPaths(root)
	userHome, _ := os.UserHomeDir()
	cfgGuard := newConfigGuard(global, paths, userHome)
	// A marker created after the session was first seen is the agent's doing: keep checking and
	// let ConfigGuard report it.
	if paths.HasDisabledMarker() && !cfgGuard.HasBaseline(adapter.SessionID(payload)) {
		return adapter.SilentResponse()
	}

	_ = paths.EnsureLayout()
	logger, _ := state.OpenLogger(paths, global.Verbose)
	defer func() { _ = logger.Close() }()

	return FailOpen(logger.Logger, func() adapter.Response {
		if payloadErr != nil {
			logger.Warn("unusable hook payload; failing open", "error", payloadErr)
			if requestedAgent != "" {
				if a, err := registry.ForKind(requestedAgent); err == nil {
					return a.RenderInternalError()
				}
			}
			return adapter.SilentResponse()
		}

		kind := requestedAgent
		if kind == "" {
			if detected, ok := adapter.DetectAgent(payload, ioStreams.Env); ok {
				kind = detected
			}
		}
		if kind == "" {
			evName, _ := adapter.EventName(payload)
			logger.Warn("cannot identify agent from payload; failing open", "hook_event_name", evName)
			return adapter.SilentResponse()
		}

		agentAdapter, err := registry.ForKind(kind)
		if err != nil {
			logger.Warn("no adapter for agent; failing open", "agent", kind, "error", err)
			return adapter.SilentResponse()
		}

		ctx := adapter.NewParseContext(requestedGate, root, logger.Logger)
		event, err := agentAdapter.Parse(payload, ctx)
		if errors.Is(err, adapter.ErrIgnored) {
			logger.Debug("nothing to do", "agent", kind, "reason", err)
			return agentAdapter.Render(model.GatePreEdit, model.PassFeedback())
		}
		if err != nil {
			logger.Warn("failed to parse hook payload; failing open", "agent", kind, "error", err)
			return agentAdapter.RenderInternalError()
		}

		cfgGuard.EnsureBaseline(event.SessionID)

		cfg := config.Default()
		var configNotices []string
		if event.Gate != model.GatePreEdit && event.Gate != model.GateTurnStart {
			src := sessionSources(global, root, userHome, ioStreams.Env, cfgGuard, event.SessionID)
			loaded, cfgErr := config.Load(src)
			if cfgErr != nil {
				logger.Warn("invalid configuration in hook mode; falling back to defaults", "error", cfgErr)
				configNotices = append(configNotices, invalidConfigNotice(cfgErr, src, global.ConfigPath))
			} else {
				cfg = loaded.Config
				for _, w := range loaded.Warnings {
					logger.Warn("config warning", "detail", w)
				}
			}
		}

		logger.Info("hook received",
			"agent", event.Agent,
			"gate", event.Gate,
			"session", event.SessionID,
			"tool", event.ToolName,
			"changes", len(event.Changes))

		runner := proc.NewRunner()
		gitClient := change.NewGitClient(runner, root, 5*time.Second)
		tracker := change.NewTracker(paths, gitClient)
		loopGuard := loop.NewGuard(paths, &cfg, notify.NewSystemNotifier(cfg.Notify, runner), ioStreams.Env)
		loopGuard.Consult = launchConsultation(global, root)
		bgCtx := context.Background()

		switch event.Gate {
		case model.GateTurnStart:
			gate.NewTurnBaseline(paths, gitClient).Record(bgCtx, event.SessionID)
			return agentAdapter.Render(event.Gate, model.PassFeedback(takeNotices(paths, event.SessionID)...))

		case model.GatePreEdit:
			if trackErr := tracker.SnapshotPreEdit(event); trackErr != nil {
				logger.Warn("pre-edit snapshot failed; continuing", "error", trackErr)
			}
			return agentAdapter.Render(event.Gate, model.PassFeedback())

		case model.GatePostEdit:
			pg := &gate.PostEditGate{
				Paths:       paths,
				Config:      &cfg,
				Tracker:     tracker,
				Git:         gitClient,
				Registry:    lang.Default(),
				ConfigGuard: cfgGuard,
				LoopHook:    loopGuard.Hook(),
			}
			feedback := finishGate(paths, &cfg, logger.Logger, pg.Run(bgCtx, event))
			feedback.ToolResult = event.ToolResult
			return agentAdapter.Render(event.Gate, feedback)

		case model.GateEndOfTurn:
			eot := &gate.EndOfTurnGate{
				Paths:       paths,
				Config:      &cfg,
				Tracker:     tracker,
				Git:         gitClient,
				Registry:    lang.Default(),
				ConfigGuard: cfgGuard,
				LoopHook:    loopGuard.Hook(),
				Env:         ioStreams.Env,
			}
			feedback := finishGate(paths, &cfg, logger.Logger, eot.Run(bgCtx, event))
			state.Prune(paths, event.SessionID, cfg.State.RetentionDays, time.Now())
			// Once per turn is enough: POST_EDIT would repeat it after every edit.
			feedback.UserNotices = append(feedback.UserNotices, configNotices...)
			if adapter.KeepsNoticesForNextTurn(kind) {
				if err := keepNotices(paths, event.SessionID, feedback); err != nil {
					logger.Warn("could not keep the notices for the user", "error", err)
				}
			}
			return agentAdapter.Render(event.Gate, feedback)

		default:
			return agentAdapter.Render(event.Gate, model.PassFeedback())
		}
	}, func() adapter.Response {
		if requestedAgent != "" {
			if a, err := registry.ForKind(requestedAgent); err == nil {
				return a.RenderInternalError()
			}
		}
		return adapter.SilentResponse()
	})
}

// invalidConfigNotice tells the user, in one line, that their settings are not being applied.
// The error names the session's frozen copies, so they are changed back to the files to edit.
func invalidConfigNotice(err error, src config.Sources, explicit string) string {
	text := err.Error()
	for path, shown := range map[string]string{
		src.ProjectFile: config.ProjectFileName,
		src.UserFile:    "~/" + config.UserConfigDir + "/" + config.UserFileName,
		src.Explicit:    explicit,
	} {
		if path != "" && shown != "" {
			text = strings.ReplaceAll(text, path, shown)
		}
	}
	var parts []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- ")); line != "" && line != "invalid configuration:" {
			parts = append(parts, line)
		}
	}
	return "AgentOmniGuard is ignoring your configuration and using its defaults, because it is invalid: " +
		strings.Join(parts, "; ") + ". Fix it and start a new session."
}

// finishGate leaves the traces of a gate run and turns its result into the answer for the agent.
func finishGate(paths state.Paths, cfg *config.Config, logger *slog.Logger, result model.GateResult) model.AgentFeedback {
	logUnverified(logger, result)
	if cfg.Report.SARIF {
		doc, err := report.RenderSARIF(append(append([]model.Finding{}, result.Blocking...), result.Advisory...), Version)
		if err == nil {
			err = os.WriteFile(filepath.Join(paths.ReportsDir(), "last-report.sarif"), []byte(doc), 0o644)
		}
		if err != nil {
			logger.Warn("could not write the SARIF report", "error", err)
		}
	}
	feedback := report.RenderAgent(result, cfg.Report)
	feedback.RingBell = feedback.RingBell && cfg.Notify.TerminalBell
	return feedback
}

// logUnverified keeps the whole list of skipped checks, which the notice for the user shortens.
func logUnverified(logger *slog.Logger, result model.GateResult) {
	for _, reason := range result.Unverified {
		logger.Warn("not verified", "gate", result.Gate, "reason", reason)
	}
}

func resolveExplicitRoot(flagDir string, env map[string]string) string {
	for _, candidate := range []string{flagDir, env["CLAUDE_PROJECT_DIR"], env["GEMINI_PROJECT_DIR"]} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			if abs, err := filepath.Abs(trimmed); err == nil {
				return abs
			}
			return trimmed
		}
	}
	return ""
}
