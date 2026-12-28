package change

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// BaselineSource records how a file's pre-session content was obtained.
type BaselineSource string

const (
	BaselineSnapshot      BaselineSource = "snapshot"
	BaselineReconstructed BaselineSource = "reconstructed"
	BaselineTurnStart     BaselineSource = "turn-start" // already uncommitted when the turn started
	BaselineGit           BaselineSource = "git"
	BaselineEmpty         BaselineSource = "empty"
)

// LedgerEntry records tracking metadata for a single file touched in a session.
type LedgerEntry struct {
	FirstTouch          time.Time      `json:"firstTouch"`
	BaselineSource      BaselineSource `json:"baselineSource"`
	BaselineApproximate bool           `json:"baselineApproximate,omitempty"`
	BaselineHash        string         `json:"baselineHash"`
	LastContentHash     string         `json:"lastContentHash"`
	MovedFrom           string         `json:"movedFrom,omitempty"`
	Deleted             bool           `json:"deleted,omitempty"`
}

// Ledger persists every file touched during a session.
type Ledger struct {
	Version int                    `json:"version"`
	Files   map[string]LedgerEntry `json:"files"`
}

// TrackedFile identifies one file inside the project root touched by a hook event.
type TrackedFile struct {
	AbsPath  string
	RelPath  string
	Change   model.FileChange
	Baseline Baseline
}

// Baseline holds the materialized pre-session content and provenance of a file.
type Baseline struct {
	Text        string
	Source      BaselineSource
	Hash        string
	Approximate bool
}

// Tracker manages session baselines, ledgers, locks, and scoped analysis caching.
type Tracker struct {
	Paths       state.Paths
	Git         GitClient
	LockTimeout time.Duration
	Now         func() time.Time
}

// NewTracker constructs a Tracker with default clock and lock timeout.
func NewTracker(paths state.Paths, git GitClient) *Tracker {
	return &Tracker{
		Paths:       paths,
		Git:         git,
		LockTimeout: DefaultLockTimeout,
		Now:         time.Now,
	}
}

func (t *Tracker) lockFile(sessionID string) string {
	return filepath.Join(t.Paths.SessionDir(sessionID), ".lock")
}

func (t *Tracker) ledgerFile(sessionID string) string {
	return filepath.Join(t.Paths.SessionDir(sessionID), "ledger.json")
}

func (t *Tracker) baselineFile(sessionID, relPath string) string {
	return filepath.Join(t.Paths.SessionDir(sessionID), "baseline", shortPathHash(relPath))
}

// LoadLedger reads the session ledger (corrupt or missing ledgers return an empty Ledger fail-open).
func (t *Tracker) LoadLedger(sessionID string) Ledger {
	data, err := os.ReadFile(t.ledgerFile(sessionID))
	if err != nil {
		return Ledger{Version: 1, Files: map[string]LedgerEntry{}}
	}
	var l Ledger
	if err := json.Unmarshal(data, &l); err != nil || l.Files == nil {
		return Ledger{Version: 1, Files: map[string]LedgerEntry{}}
	}
	if l.Version == 0 {
		l.Version = 1
	}
	return l
}

func (t *Tracker) saveLedger(sessionID string, l Ledger) error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(t.ledgerFile(sessionID), append(data, '\n'))
}

// SnapshotPreEdit snapshots files before the agent modifies them (PRE_EDIT gate).
// First touch wins: files already recorded in the ledger are untouched.
func (t *Tracker) SnapshotPreEdit(event model.HookEvent) error {
	if len(event.Changes) == 0 {
		return nil
	}
	lock, err := AcquireLock(t.lockFile(event.SessionID), t.LockTimeout)
	if err != nil {
		return err
	}
	defer lock.Release()

	ledger := t.LoadLedger(event.SessionID)
	changed := false
	for _, ch := range event.Changes {
		rel, ok := t.projectRel(ch.Path)
		if !ok {
			continue
		}
		if _, exists := ledger.Files[rel]; exists {
			continue
		}
		srcPath := ch.Path
		if ch.Type == model.ChangeMove && ch.MovedFrom != "" {
			srcPath = ch.MovedFrom
		}
		var text string
		source := BaselineEmpty
		if data, err := os.ReadFile(srcPath); err == nil {
			text = string(data)
			source = BaselineSnapshot
		}
		if err := atomicWriteFile(t.baselineFile(event.SessionID, rel), []byte(text)); err != nil {
			return err
		}
		h := contentHash(text)
		ledger.Files[rel] = LedgerEntry{
			FirstTouch:      t.now(),
			BaselineSource:  source,
			BaselineHash:    h,
			LastContentHash: h,
		}
		changed = true
	}
	if changed {
		return t.saveLedger(event.SessionID, ledger)
	}
	return nil
}

// RecordAfterEdit records edits after a tool call using two-phase locking so
// read-only git calls never run while holding the session lock.
func (t *Tracker) RecordAfterEdit(ctx context.Context, event model.HookEvent) ([]TrackedFile, error) {
	type pending struct {
		rel      string
		abs      string
		ch       model.FileChange
		needBase bool
	}

	var items []pending
	for _, ch := range event.Changes {
		rel, ok := t.projectRel(ch.Path)
		if !ok {
			continue
		}
		items = append(items, pending{rel: rel, abs: ch.Path, ch: ch})
	}
	if len(items) == 0 {
		return nil, nil
	}

	// Phase 1 (locked): determine which files are first touches.
	lock1, err := AcquireLock(t.lockFile(event.SessionID), t.LockTimeout)
	if err != nil {
		return nil, err
	}
	ledger1 := t.LoadLedger(event.SessionID)
	for i := range items {
		if _, exists := ledger1.Files[items[i].rel]; !exists {
			items[i].needBase = true
		}
	}
	lock1.Release()

	// Phase 2 (unlocked): acquire baselines for first touches (reconstruct -> turn start -> git -> empty).
	acquired := make(map[string]Baseline)
	currentHashes := make(map[string]string)
	for _, it := range items {
		curText := ""
		if it.ch.Type != model.ChangeDelete {
			if data, err := os.ReadFile(it.abs); err == nil {
				curText = string(data)
			}
		}
		currentHashes[it.rel] = contentHash(curText)
		if it.needBase {
			acquired[it.rel] = t.acquireBaseline(ctx, event.SessionID, it.rel, curText, it.ch)
		}
	}

	// Phase 3 (locked): store baselines if still absent (first writer wins) and update ledger.
	lock2, err := AcquireLock(t.lockFile(event.SessionID), t.LockTimeout)
	if err != nil {
		return nil, err
	}
	defer lock2.Release()

	ledger2 := t.LoadLedger(event.SessionID)
	out := make([]TrackedFile, 0, len(items))
	for _, it := range items {
		entry, exists := ledger2.Files[it.rel]
		var resolvedBase Baseline
		if !exists {
			base := acquired[it.rel]
			if err := atomicWriteFile(t.baselineFile(event.SessionID, it.rel), []byte(base.Text)); err != nil {
				return nil, err
			}
			movedFromRel := ""
			if it.ch.Type == model.ChangeMove && it.ch.MovedFrom != "" {
				movedFromRel, _ = t.projectRel(it.ch.MovedFrom)
			}
			entry = LedgerEntry{
				FirstTouch:          t.now(),
				BaselineSource:      base.Source,
				BaselineApproximate: base.Approximate,
				BaselineHash:        base.Hash,
				LastContentHash:     currentHashes[it.rel],
				MovedFrom:           movedFromRel,
				Deleted:             it.ch.Type == model.ChangeDelete,
			}
			ledger2.Files[it.rel] = entry
			resolvedBase = base
		} else {
			entry.LastContentHash = currentHashes[it.rel]
			entry.Deleted = it.ch.Type == model.ChangeDelete
			ledger2.Files[it.rel] = entry
			baseBytes, _ := os.ReadFile(t.baselineFile(event.SessionID, it.rel))
			resolvedBase = Baseline{
				Text:        string(baseBytes),
				Source:      entry.BaselineSource,
				Hash:        entry.BaselineHash,
				Approximate: entry.BaselineApproximate,
			}
		}

		out = append(out, TrackedFile{
			AbsPath:  it.abs,
			RelPath:  it.rel,
			Change:   it.ch,
			Baseline: resolvedBase,
		})
	}
	if err := t.saveLedger(event.SessionID, ledger2); err != nil {
		return nil, err
	}
	return out, nil
}

func (t *Tracker) acquireBaseline(ctx context.Context, sessionID, rel, currentText string, ch model.FileChange) Baseline {
	// 1. Exact reconstruction from edit fragments.
	if len(ch.Fragments) > 0 {
		if reconstructed, ok := ReconstructBaseline(currentText, ch.Fragments); ok {
			return Baseline{
				Text:   reconstructed,
				Source: BaselineReconstructed,
				Hash:   contentHash(reconstructed),
			}
		}
	}
	gitPath := rel // for MOVE, the old path
	if ch.Type == model.ChangeMove && ch.MovedFrom != "" {
		if oldRel, ok := t.projectRel(ch.MovedFrom); ok {
			gitPath = oldRel
		}
	}
	// 2. Content the file had at TURN_START, when it was already untracked or modified.
	if base, ok := t.ReadTurnStart(sessionID, gitPath); ok {
		return base
	}
	// 3. Git HEAD.
	if t.Git != nil {
		if headText, found, err := t.Git.ShowHEAD(ctx, gitPath); err == nil && found {
			return Baseline{
				Text:        headText,
				Source:      BaselineGit,
				Hash:        contentHash(headText),
				Approximate: true,
			}
		}
	}
	// 4. New file: empty baseline.
	return Baseline{
		Text:   "",
		Source: BaselineEmpty,
		Hash:   contentHash(""),
	}
}

// ReadBaseline reads the materialized baseline for relPath in sessionID.
func (t *Tracker) ReadBaseline(sessionID, relPath string) (Baseline, bool) {
	rel := slashPath(relPath)
	ledger := t.LoadLedger(sessionID)
	entry, ok := ledger.Files[rel]
	if !ok {
		return Baseline{}, false
	}
	data, err := os.ReadFile(t.baselineFile(sessionID, rel))
	if err != nil {
		return Baseline{}, false
	}
	return Baseline{
		Text:        string(data),
		Source:      entry.BaselineSource,
		Hash:        entry.BaselineHash,
		Approximate: entry.BaselineApproximate,
	}, true
}

// ResetBaselines removes stored baselines and ledger entries (and config-guard) for a session or all sessions.
func (t *Tracker) ResetBaselines(sessionID string) error {
	if strings.TrimSpace(sessionID) != "" {
		dir := t.Paths.SessionDir(sessionID)
		resetSessionBaselines(dir)
		return nil
	}
	entries, err := os.ReadDir(t.Paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		resetSessionBaselines(filepath.Join(t.Paths.SessionsDir(), e.Name()))
	}
	return nil
}

func resetSessionBaselines(sessionDir string) {
	_ = os.RemoveAll(filepath.Join(sessionDir, "baseline"))
	_ = os.RemoveAll(filepath.Join(sessionDir, turnStartDir))
	_ = os.RemoveAll(filepath.Join(sessionDir, "config-guard"))
	_ = os.Remove(filepath.Join(sessionDir, "ledger.json"))
}

// ClearState deletes session state directories (one session or all sessions).
func (t *Tracker) ClearState(sessionID string, all bool) error {
	if all || strings.TrimSpace(sessionID) == "" {
		entries, err := os.ReadDir(t.Paths.SessionsDir())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(t.Paths.SessionsDir(), e.Name()))
		}
		return nil
	}
	return os.RemoveAll(t.Paths.SessionDir(sessionID))
}

func (t *Tracker) projectRel(absPath string) (string, bool) {
	cleanAbs, err := filepath.Abs(absPath)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(t.Paths.ProjectRoot(), cleanAbs)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", false
	}
	return slashPath(rel), true
}

func (t *Tracker) now() time.Time {
	if t.Now != nil {
		return t.Now().UTC()
	}
	return time.Now().UTC()
}

// --- Scoped analysis with baseline-findings caching ---

// FileAnalyzer analyzes a single file's content and returns raw findings.
type FileAnalyzer interface {
	ID() string
	Analyze(relPath, content string) ([]model.Finding, error)
}

// ScopedResult bundles findings introduced by the session alongside new suppressions.
type ScopedResult struct {
	Findings        []model.Finding
	NewSuppressions []model.Suppression
}

// AnalyzeScoped runs analyzer symmetrically on baseline and current content
// (caching baseline fingerprints under .agentomniguard/cache/baseline-findings/),
// applies config policy and suppressions on both sides, and returns only new findings.
func AnalyzeScoped(
	paths state.Paths,
	cfg *config.Config,
	analyzer FileAnalyzer,
	relPath, baselineText, currentText string,
) (ScopedResult, error) {
	changed := ChangedLineRanges(baselineText, currentText)

	curRaw, err := analyzer.Analyze(relPath, currentText)
	if err != nil {
		return ScopedResult{}, err
	}
	curPolicy := ApplyConfigPolicy(curRaw, cfg)

	curMarkers := ScanSuppressions(currentText)
	baseMarkers := ScanSuppressions(baselineText)
	allowAgent := true
	if cfg != nil {
		allowAgent = cfg.Suppressions.AllowAgentAdded
	}
	activeCurMarkers, newSups, supFindings := EvaluateSuppressions(relPath, curMarkers, baseMarkers, allowAgent, changed)
	curSuppressed := SuppressSingleSide(curPolicy, activeCurMarkers)

	baseFPs, err := loadOrComputeBaselineFingerprints(paths, cfg, analyzer, relPath, baselineText, baseMarkers)
	if err != nil {
		return ScopedResult{}, err
	}

	newFindings := FilterNewFindings(curSuppressed, baseFPs, changed)
	newFindings = append(newFindings, ApplyConfigPolicy(supFindings, cfg)...)
	return ScopedResult{
		Findings:        newFindings,
		NewSuppressions: newSups,
	}, nil
}

func loadOrComputeBaselineFingerprints(
	paths state.Paths,
	cfg *config.Config,
	analyzer FileAnalyzer,
	relPath, baselineText string,
	baseMarkers []SuppressionMarker,
) ([]model.Fingerprint, error) {
	if baselineText == "" {
		return nil, nil
	}
	cacheKey := baselineCacheKey(analyzer.ID(), cfg, relPath, baselineText)
	cachePath := filepath.Join(paths.BaselineFindingsCacheDir(), cacheKey+".json")
	if data, err := os.ReadFile(cachePath); err == nil {
		var cached []model.Fingerprint
		if json.Unmarshal(data, &cached) == nil {
			return cached, nil
		}
	}

	raw, err := analyzer.Analyze(relPath, baselineText)
	if err != nil {
		return nil, err
	}
	filtered := SuppressSingleSide(ApplyConfigPolicy(raw, cfg), baseMarkers)
	fps := make([]model.Fingerprint, 0, len(filtered))
	for _, f := range filtered {
		fps = append(fps, f.Fingerprint)
	}
	if data, err := json.Marshal(fps); err == nil {
		_ = atomicWriteFile(cachePath, data)
	}
	return fps, nil
}

func baselineCacheKey(analyzerID string, cfg *config.Config, relPath, baselineText string) string {
	cfgBytes, _ := json.Marshal(cfg)
	h := sha256.New()
	fmt.Fprintf(h, "v%d|%s|%s|%s|", FingerprintVersion, analyzerID, slashPath(relPath), contentHash(baselineText))
	h.Write(cfgBytes)
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func contentHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func shortPathHash(relPath string) string {
	sum := sha256.Sum256([]byte(slashPath(relPath)))
	return hex.EncodeToString(sum[:])[:16]
}

func atomicWriteFile(path string, data []byte) error {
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
		// Windows fallback when destination exists under transient lock
		_ = os.Remove(path)
		if err2 := os.Rename(tmpName, path); err2 != nil {
			_ = os.Remove(tmpName)
			return err2
		}
	}
	return nil
}
