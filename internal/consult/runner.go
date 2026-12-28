package consult

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/handoff"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

const consultInstruction = "Read the handoff document from stdin and answer the Request section."

// Candidate describes the chosen second-model CLI and its read-only command line.
type Candidate struct {
	Agent   model.AgentKind
	Command []string
}

// SelectAgent chooses the first agent in consult.order different from currentAgent
// that is available on PATH (or configured via consult.commands).
func SelectAgent(currentAgent model.AgentKind, cfg config.ConsultConfig, env map[string]string, windows bool) (Candidate, bool) {
	if !cfg.Enabled {
		return Candidate{}, false
	}
	for _, raw := range cfg.Order {
		kind, ok := model.ParseAgentKind(raw)
		if !ok || kind == model.AgentManual || kind == currentAgent {
			continue
		}
		if override, has := cfg.Commands[string(kind)]; has && strings.TrimSpace(override) != "" {
			fields := strings.Fields(override)
			if len(fields) > 0 {
				return Candidate{Agent: kind, Command: fields}, true
			}
		}
		// "antigravity" on the PATH is the editor, and "agy -p" does not read the question from stdin.
		if kind == model.AgentAntigravity {
			continue
		}
		exe, found := project.FindOnPath(string(kind), env, windows)
		if !found {
			continue
		}
		return Candidate{
			Agent:   kind,
			Command: defaultCommand(kind, exe, cfg),
		}, true
	}
	return Candidate{}, false
}

func defaultCommand(kind model.AgentKind, exe string, cfg config.ConsultConfig) []string {
	switch kind {
	case model.AgentGemini:
		return []string{exe, "-p", consultInstruction, "--approval-mode", "plan"}
	case model.AgentCodex:
		return []string{exe, "exec", "--sandbox", "read-only", consultInstruction}
	case model.AgentClaude:
		cmd := []string{exe, "-p", consultInstruction, "--permission-mode", "plan"}
		if strings.TrimSpace(cfg.Claude.Model) != "" {
			cmd = append(cmd, "--model", cfg.Claude.Model)
		}
		return cmd
	default:
		return []string{exe}
	}
}

// ErrInFlight reports that the session is already waiting for a second opinion.
var ErrInFlight = errors.New("consultation already in flight for this session")

// lockGrace is added to the time limit before the lock of a consultation that was killed is ignored.
const lockGrace = time.Minute

// RunSync executes a single read-only consultation and waits for it,
// writing stdout to SOLUTION-<session-short>.md on exit 0. Enforces single in-flight lock per session.
func RunSync(
	ctx context.Context,
	runner proc.Runner,
	paths state.Paths,
	sessionID string,
	candidate Candidate,
	handoffText string,
	timeout time.Duration,
) (string, error) {
	lockPath := filepath.Join(paths.SessionDir(sessionID), "consult.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return "", err
	}
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	if info, err := os.Stat(lockPath); err == nil && time.Since(info.ModTime()) > timeout+lockGrace {
		_ = os.Remove(lockPath)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if errors.Is(err, os.ErrExist) {
		return "", ErrInFlight
	}
	if err != nil {
		return "", err
	}
	_ = lockFile.Close()
	defer func() { _ = os.Remove(lockPath) }()

	res, err := runner.Run(ctx, proc.Request{
		Command: candidate.Command,
		Dir:     paths.ProjectRoot(),
		Stdin:   bytes.NewBufferString(handoffText),
		Timeout: timeout,
	})
	if err != nil {
		return "", err
	}
	if res.TimedOut {
		return "", fmt.Errorf("consultation timed out after %s", timeout)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("consultation exited with code %d", res.ExitCode)
	}
	if strings.TrimSpace(res.Output) == "" {
		return "", errors.New("consultation produced empty output")
	}
	solPath := handoff.SolutionPath(paths, sessionID)
	if err := os.MkdirAll(filepath.Dir(solPath), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(solPath, []byte(res.Output), 0o644); err != nil {
		return "", err
	}
	return solPath, nil
}

// IsWindows reports host OS.
func IsWindows() bool { return runtime.GOOS == "windows" }
