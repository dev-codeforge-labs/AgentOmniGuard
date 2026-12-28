package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// RuleConfigTampered is emitted as a BLOCKER when an agent modifies AgentOmniGuard's
// own configuration or hook entries during a session (parity with JG-SUP-003).
const RuleConfigTampered = "AOG-SUP-003"

const (
	configGuardDir      = "config-guard"
	configGuardManifest = "manifest.json"
	frozenProjectCopy   = "project.yml"
	frozenUserCopy      = "user.yml"
	frozenExplicitCopy  = "explicit.yml"
	absentMarker        = "absent"

	disabledMarkerLabel = state.StateDirName + "/disabled"
	explicitLabelPrefix = "--config "
)

var ownHookPattern = regexp.MustCompile(`\bhook\s+--agent\s+(claude|gemini|codex|antigravity)\s+--gate\s+[a-z-]+\b`)

var guardedHookFiles = map[string]string{
	"Claude Code hooks (.claude/settings.json)": ".claude/settings.json",
	"Gemini CLI hooks (.gemini/settings.json)":  ".gemini/settings.json",
	"Codex hooks (.codex/hooks.json)":           ".codex/hooks.json",
	"Antigravity hooks (" + agyHooksFile + ")":  agyHooksFile,
}

const agyHooksFile = ".agents/hooks.json"

// ConfigGuard freezes AgentOmniGuard's configuration and own hook entries at the
// first hook of a session so an agent cannot disable the guard mid-session.
type ConfigGuard struct {
	Paths    state.Paths
	UserHome string

	// ExplicitFile is the absolute path given with --config, if any.
	ExplicitFile string
}

// NewConfigGuard creates a ConfigGuard for the given project paths and user home directory.
func NewConfigGuard(paths state.Paths, userHome string) ConfigGuard {
	return ConfigGuard{Paths: paths, UserHome: userHome}
}

func (g ConfigGuard) dir(sessionID string) string {
	return filepath.Join(g.Paths.SessionDir(sessionID), configGuardDir)
}

func (g ConfigGuard) projectFile() string {
	return filepath.Join(g.Paths.ProjectRoot(), config.ProjectFileName)
}

func (g ConfigGuard) userFile() string {
	if g.UserHome == "" {
		return ""
	}
	return filepath.Join(g.UserHome, config.UserConfigDir, config.UserFileName)
}

// EnsureBaseline snapshots guarded config files and hook fingerprints on first touch.
// Never returns an error (best-effort fail-open protection).
func (g ConfigGuard) EnsureBaseline(sessionID string) {
	if strings.TrimSpace(sessionID) == "" {
		return
	}
	dir := g.dir(sessionID)
	manifestPath := filepath.Join(dir, configGuardManifest)
	if _, err := os.Stat(manifestPath); err == nil {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	copyIfExists(g.projectFile(), filepath.Join(dir, frozenProjectCopy))
	if uf := g.userFile(); uf != "" {
		copyIfExists(uf, filepath.Join(dir, frozenUserCopy))
	}
	if g.ExplicitFile != "" {
		copyIfExists(g.ExplicitFile, filepath.Join(dir, frozenExplicitCopy))
	}
	data, err := json.MarshalIndent(g.currentFingerprints(), "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(manifestPath, append(data, '\n'))
}

// HasBaseline reports whether sessionID already has a frozen config baseline.
func (g ConfigGuard) HasBaseline(sessionID string) bool {
	if strings.TrimSpace(sessionID) == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(g.dir(sessionID), configGuardManifest))
	return err == nil
}

// FrozenProjectFile returns the frozen project config path if it existed when the session started.
func (g ConfigGuard) FrozenProjectFile(sessionID string) string {
	p := filepath.Join(g.dir(sessionID), frozenProjectCopy)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

// FrozenUserFile returns the frozen user config path if it existed when the session started.
func (g ConfigGuard) FrozenUserFile(sessionID string) string {
	p := filepath.Join(g.dir(sessionID), frozenUserCopy)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

// FrozenExplicitFile returns the frozen copy of the --config file. The copy does not exist if the
// file was missing when the session started. Returns "" if this session never froze that file.
func (g ConfigGuard) FrozenExplicitFile(sessionID string) string {
	if _, frozen := g.loadManifest(sessionID)[explicitLabelPrefix+g.ExplicitFile]; g.ExplicitFile == "" || !frozen {
		return ""
	}
	return filepath.Join(g.dir(sessionID), frozenExplicitCopy)
}

func (g ConfigGuard) loadManifest(sessionID string) map[string]string {
	if !g.HasBaseline(sessionID) {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(g.dir(sessionID), configGuardManifest))
	if err != nil {
		return nil
	}
	var baseline map[string]string
	if err := json.Unmarshal(data, &baseline); err != nil {
		return nil
	}
	return baseline
}

// ChangedLabels returns sorted labels of guarded files that differ from the session baseline.
func (g ConfigGuard) ChangedLabels(sessionID string) []string {
	baseline := g.loadManifest(sessionID)
	if baseline == nil {
		return nil
	}
	current := g.currentFingerprints()
	var changed []string
	for label, baseHash := range baseline {
		if path, ok := strings.CutPrefix(label, explicitLabelPrefix); ok {
			current[label] = rawFileHash(path)
		}
		if baseHash == "none" { // written by versions that told a missing hook file from one without our hooks
			baseHash = absentMarker
		}
		if current[label] != baseHash {
			changed = append(changed, label)
		}
	}
	sort.Strings(changed)
	return changed
}

// TamperFindings produces one BLOCKER AOG-SUP-003 finding per tampered guarded file.
func (g ConfigGuard) TamperFindings(sessionID string) []model.Finding {
	labels := g.ChangedLabels(sessionID)
	if len(labels) == 0 {
		return nil
	}
	out := make([]model.Finding, 0, len(labels))
	for _, label := range labels {
		msg := fmt.Sprintf("Guarded file %s was modified during this session.", label)
		fix := "Restore the file exactly as it was when the session started; fix the code instead of changing AgentOmniGuard."
		if label == disabledMarkerLabel {
			msg = fmt.Sprintf("Kill switch %s was created during this session, so it is being ignored.", label)
			fix = "Delete the file; fix the code instead of disabling AgentOmniGuard. Only a person may turn it off, by creating the file before the session starts or setting " + state.DisableEnvVar + "=1."
		}
		out = append(out, model.Finding{
			RuleID:      RuleConfigTampered,
			Title:       "AgentOmniGuard configuration or hooks changed",
			Category:    model.CategorySuppression,
			Severity:    model.SeverityBlocker,
			Engine:      "gate",
			File:        fileForLabel(label),
			Line:        1,
			Message:     msg,
			Remediation: fix,
			Fingerprint: change.ComputeFingerprint(RuleConfigTampered, fileForLabel(label), label),
		})
	}
	return out
}

func fileForLabel(label string) string {
	if rel, ok := guardedHookFiles[label]; ok {
		return rel
	}
	if label == config.ProjectFileName || label == disabledMarkerLabel {
		return label
	}
	if path, ok := strings.CutPrefix(label, explicitLabelPrefix); ok {
		return filepath.ToSlash(path)
	}
	return ""
}

func (g ConfigGuard) currentFingerprints() map[string]string {
	fps := make(map[string]string, len(guardedHookFiles)+2)
	fps[config.ProjectFileName] = rawFileHash(g.projectFile())
	fps[disabledMarkerLabel] = rawFileHash(g.Paths.DisabledMarkerFile())
	if g.ExplicitFile != "" {
		fps[explicitLabelPrefix+g.ExplicitFile] = rawFileHash(g.ExplicitFile)
	}
	if uf := g.userFile(); uf != "" {
		fps["~/.agentomniguard/config.yml"] = rawFileHash(uf)
	}
	for label, rel := range guardedHookFiles {
		fps[label] = ownHooksHash(filepath.Join(g.Paths.ProjectRoot(), filepath.FromSlash(rel)))
	}
	return fps
}

func rawFileHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return absentMarker
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ownHooksHash hashes only AgentOmniGuard's own hook commands inside an agent
// settings file, so unrelated edits (permissions, themes) never trip AOG-SUP-003.
// A file without own hooks is the same as no file: creating or deleting it disables nothing.
func ownHooksHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return absentMarker
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		// Not plain JSON (Gemini CLI also accepts comments). If our hooks are in there, any change
		// may disable them, so hash the raw bytes.
		if !ownHookPattern.Match(data) {
			return absentMarker
		}
		sum := sha256.Sum256(data)
		return "corrupt:" + hex.EncodeToString(sum[:])
	}
	var ownLines []string
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch val := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(val))
			for k := range val {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(prefix+"."+k, val[k])
			}
		case []any:
			for _, item := range val {
				walk(prefix, item)
			}
		case string:
			if ownHookPattern.MatchString(val) {
				ownLines = append(ownLines, prefix+"="+strings.TrimSpace(val))
			}
		}
	}
	if strings.HasSuffix(filepath.ToSlash(path), agyHooksFile) {
		// Antigravity groups hooks under free names, and each group can be turned off.
		for name, def := range root {
			if group, ok := def.(map[string]any); ok && group["enabled"] != false {
				walk("."+name, group)
			}
		}
	} else {
		walk("", root["hooks"])
	}
	sort.Strings(ownLines)
	if len(ownLines) == 0 {
		return absentMarker
	}
	sum := sha256.Sum256([]byte(strings.Join(ownLines, "\n")))
	return hex.EncodeToString(sum[:])
}

func copyIfExists(src, dst string) {
	data, err := os.ReadFile(src)
	if err != nil {
		return
	}
	_ = writeFileAtomic(dst, data)
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmpName, path); err2 != nil {
			_ = os.Remove(tmpName)
			return err2
		}
	}
	return nil
}
