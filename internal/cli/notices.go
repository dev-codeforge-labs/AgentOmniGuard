package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func noticeFile(paths state.Paths, sessionID string) string {
	return filepath.Join(paths.SessionDir(sessionID), "pending-notice.txt")
}

// keepNotices saves what the user must know about the turn that ends, for an agent that cannot show
// it now. It replaces the notices of an earlier attempt of the same turn.
func keepNotices(paths state.Paths, sessionID string, feedback model.AgentFeedback) error {
	lines := feedback.UserNotices
	if feedback.Verdict == model.VerdictHalt {
		lines = append([]string{feedback.HaltMessage}, lines...)
	}
	file := noticeFile(paths, sessionID)
	if len(lines) == 0 {
		_ = os.Remove(file)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	return os.WriteFile(file, []byte(strings.Join(lines, "\n")), 0o644)
}

// takeNotices returns the saved notices once.
func takeNotices(paths state.Paths, sessionID string) []string {
	file := noticeFile(paths, sessionID)
	data, err := os.ReadFile(file)
	if err != nil || os.Remove(file) != nil {
		return nil
	}
	return []string{string(data)}
}
