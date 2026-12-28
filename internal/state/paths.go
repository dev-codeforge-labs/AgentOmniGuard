package state

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// StateDirName is the hidden directory created inside a project root.
	StateDirName = ".agentomniguard"

	// DisableEnvVar disables AgentOmniGuard entirely when set to "1" (recursion guard).
	DisableEnvVar = "AGENTOMNIGUARD_DISABLED"
)

var nonSessionChars = regexp.MustCompile(`[^A-Za-z0-9_-]`)

// Paths manages the .agentomniguard/ directory layout inside a project root.
type Paths struct {
	projectRoot string
	stateDir    string
}

// NewPaths creates a Paths instance rooted at projectRoot.
func NewPaths(projectRoot string) Paths {
	abs, err := filepath.Abs(projectRoot)
	if err != nil {
		abs = filepath.Clean(projectRoot)
	}
	return Paths{
		projectRoot: abs,
		stateDir:    filepath.Join(abs, StateDirName),
	}
}

func (p Paths) ProjectRoot() string               { return p.projectRoot }
func (p Paths) StateDir() string                  { return p.stateDir }
func (p Paths) CacheDir() string                  { return filepath.Join(p.stateDir, "cache") }
func (p Paths) BaselineFindingsCacheDir() string  { return filepath.Join(p.CacheDir(), "baseline-findings") }
func (p Paths) TmpDir() string                    { return filepath.Join(p.CacheDir(), "tmp") }
func (p Paths) SessionsDir() string               { return filepath.Join(p.stateDir, "state") }
func (p Paths) SessionDir(sessionID string) string { return filepath.Join(p.SessionsDir(), SanitizeSessionID(sessionID)) }
func (p Paths) ReportsDir() string                { return filepath.Join(p.stateDir, "reports") }
func (p Paths) HandoffDir() string                { return filepath.Join(p.stateDir, "handoff") }
func (p Paths) LogsDir() string                   { return filepath.Join(p.stateDir, "logs") }
func (p Paths) LogFile() string                   { return filepath.Join(p.LogsDir(), "agentomniguard.log") }
func (p Paths) DisabledMarkerFile() string        { return filepath.Join(p.stateDir, "disabled") }
func (p Paths) GitignoreFile() string             { return filepath.Join(p.stateDir, ".gitignore") }

// EnsureLayout creates every directory in the state layout (idempotent) and
// writes the self-ignoring .gitignore containing "*".
func (p Paths) EnsureLayout() error {
	dirs := []string{
		p.stateDir,
		p.CacheDir(),
		p.BaselineFindingsCacheDir(),
		p.TmpDir(),
		p.SessionsDir(),
		p.ReportsDir(),
		p.HandoffDir(),
		p.LogsDir(),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create state directory %s: %w", d, err)
		}
	}
	return p.ensureSelfIgnore()
}

func (p Paths) ensureSelfIgnore() error {
	gi := p.GitignoreFile()
	if data, err := os.ReadFile(gi); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "*" {
				return nil
			}
		}
	}
	return os.WriteFile(gi, []byte("*\n"), 0o644)
}

// IsDisabled reports whether AgentOmniGuard must exit 0 immediately without
// reading or writing anything (either AGENTOMNIGUARD_DISABLED=1 or the
// .agentomniguard/disabled marker file exists).
func (p Paths) IsDisabled(env map[string]string) bool {
	return DisabledByEnv(env) || p.HasDisabledMarker()
}

// DisabledByEnv reports whether AGENTOMNIGUARD_DISABLED=1 is set. An agent cannot set it for its own hooks.
func DisabledByEnv(env map[string]string) bool {
	return env[DisableEnvVar] == "1"
}

// HasDisabledMarker reports whether .agentomniguard/disabled exists. An agent can create that file, so
// hooks only honor it when it was there before the session started (see gate.ConfigGuard).
func (p Paths) HasDisabledMarker() bool {
	_, err := os.Stat(p.DisabledMarkerFile())
	return err == nil
}

// SanitizeSessionID ensures an agent-supplied session id cannot escape the
// sessions directory (dots are excluded so ".." can never traverse).
func SanitizeSessionID(sessionID string) string {
	trimmed := strings.TrimSpace(sessionID)
	if trimmed == "" {
		return "manual"
	}
	sanitized := nonSessionChars.ReplaceAllString(trimmed, "_")
	if strings.TrimSpace(sanitized) == "" {
		return "manual"
	}
	return sanitized
}
