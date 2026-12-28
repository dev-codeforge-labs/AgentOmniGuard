package change

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

const (
	turnStartDir      = "turn-start"
	turnStartManifest = "manifest.json"

	// Larger trees keep git HEAD as their baseline, so that starting a turn stays fast.
	maxTurnStartFileBytes  = 1 << 20
	maxTurnStartTotalBytes = 50 << 20
	maxTurnStartFiles      = 5000
)

// TurnStartHashes returns path -> content hash of the files saved by SnapshotTurnStart.
func (t *Tracker) TurnStartHashes(sessionID string) map[string]string {
	hashes := map[string]string{}
	data, err := os.ReadFile(filepath.Join(t.Paths.SessionDir(sessionID), turnStartDir, turnStartManifest))
	if err != nil || json.Unmarshal(data, &hashes) != nil || hashes == nil {
		return map[string]string{}
	}
	return hashes
}

// SnapshotTurnStart saves the current content of relPaths, replacing what was saved for them before.
// Files that do not exist or exceed the limits are skipped.
func (t *Tracker) SnapshotTurnStart(sessionID string, relPaths []string) error {
	if len(relPaths) == 0 || strings.TrimSpace(sessionID) == "" {
		return nil
	}
	hashes := t.TurnStartHashes(sessionID)
	dir := filepath.Join(t.Paths.SessionDir(sessionID), turnStartDir)
	total := int64(0)
	for _, rel := range relPaths {
		rel = relpath.Slash(rel)
		abs := filepath.Join(t.Paths.ProjectRoot(), filepath.FromSlash(rel))
		info, err := os.Stat(abs)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxTurnStartFileBytes {
			continue
		}
		if total += info.Size(); total > maxTurnStartTotalBytes || len(hashes) >= maxTurnStartFiles {
			break
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		if err := atomicWriteFile(filepath.Join(dir, shortPathHash(rel)), data); err != nil {
			return err
		}
		hashes[rel] = contentHash(string(data))
	}
	data, err := json.MarshalIndent(hashes, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(dir, turnStartManifest), append(data, '\n'))
}

// ReadTurnStart returns the content that relPath had at TURN_START, if it was saved.
func (t *Tracker) ReadTurnStart(sessionID, relPath string) (Baseline, bool) {
	rel := relpath.Slash(relPath)
	hash, saved := t.TurnStartHashes(sessionID)[rel]
	if !saved {
		return Baseline{}, false
	}
	data, err := os.ReadFile(filepath.Join(t.Paths.SessionDir(sessionID), turnStartDir, shortPathHash(rel)))
	if err != nil || contentHash(string(data)) != hash {
		return Baseline{}, false
	}
	return Baseline{Text: string(data), Source: BaselineTurnStart, Hash: hash}, true
}
