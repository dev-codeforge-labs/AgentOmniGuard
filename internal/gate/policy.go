package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/cfgcheck"
	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/db"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// EndOfTurnState persists working-tree hashes and block counters across turns in a session.
type EndOfTurnState struct {
	Version           int               `json:"version"`
	LastRun           time.Time         `json:"lastRun,omitempty"`
	KnownHashes       map[string]string `json:"knownHashes"`
	PendingFiles      []string          `json:"pendingFiles,omitempty"`
	ConsecutiveBlocks int               `json:"consecutiveBlocks"`
	LastBlockingCount int               `json:"lastBlockingCount"`

	// TurnOpen is true from TURN_START until an END_OF_TURN run lets the turn finish. If it is
	// still true at the next TURN_START, the previous turn was interrupted and never verified.
	TurnOpen bool `json:"turnOpen,omitempty"`
}

// StateStore reads and writes EndOfTurnState under .agentomniguard/state/<session>/end-of-turn.json.
type StateStore struct {
	Paths state.Paths
}

func (s StateStore) file(sessionID string) string {
	return filepath.Join(s.Paths.SessionDir(sessionID), "end-of-turn.json")
}

func (s StateStore) Load(sessionID string) (EndOfTurnState, bool) {
	data, err := os.ReadFile(s.file(sessionID))
	if err != nil {
		return EndOfTurnState{}, false
	}
	var st EndOfTurnState
	if err := json.Unmarshal(data, &st); err != nil {
		return EndOfTurnState{}, false
	}
	if st.KnownHashes == nil {
		st.KnownHashes = map[string]string{}
	}
	return st, true
}

func (s StateStore) Save(sessionID string, st EndOfTurnState) error {
	if st.Version == 0 {
		st.Version = 1
	}
	if st.KnownHashes == nil {
		st.KnownHashes = map[string]string{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.file(sessionID), append(data, '\n'))
}

func (s StateStore) SaveIfAbsent(sessionID string, st EndOfTurnState) error {
	if _, ok := s.Load(sessionID); ok {
		return nil
	}
	return s.Save(sessionID, st)
}

// HashFile returns a stable SHA-256 hex digest of absPath, or "missing" if unreadable/deleted.
func HashFile(absPath string) string {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return "missing"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// TurnBaseline records already-uncommitted relevant files at TURN_START so that
// shell edits (sed, cat >, PowerShell Set-Content) made during the turn are
// distinguished from pre-existing work on the very first END_OF_TURN.
type TurnBaseline struct {
	Paths state.Paths
	Git   change.GitClient
	Store StateStore
}

func NewTurnBaseline(paths state.Paths, git change.GitClient) TurnBaseline {
	return TurnBaseline{
		Paths: paths,
		Git:   git,
		Store: StateStore{Paths: paths},
	}
}

func (tb TurnBaseline) Record(ctx context.Context, sessionID string) {
	if tb.Git == nil {
		return
	}
	dirty, err := tb.Git.DirtyFiles(ctx)
	if err != nil {
		return
	}
	current := make(map[string]string, len(dirty))
	for _, rel := range dirty {
		if !IsRelevantFile(rel) {
			continue
		}
		abs := filepath.Join(tb.Paths.ProjectRoot(), filepath.FromSlash(rel))
		current[rel] = HashFile(abs)
	}

	prev, exists := tb.Store.Load(sessionID)
	tb.snapshotUserWork(sessionID, current, prev.KnownHashes)
	if !exists {
		_ = tb.Store.SaveIfAbsent(sessionID, EndOfTurnState{
			Version:     1,
			KnownHashes: current,
			TurnOpen:    true,
		})
		return
	}
	// After an interrupted turn, files the agent edited stay unknown so the next END_OF_TURN
	// still verifies them. Anything else changed meanwhile is taken as the user's own work.
	var unverified map[string]change.LedgerEntry
	if prev.TurnOpen {
		unverified = change.NewTracker(tb.Paths, nil).LoadLedger(sessionID).Files
	}
	for k, v := range current {
		if _, byAgent := unverified[k]; !byAgent {
			prev.KnownHashes[k] = v
		}
	}
	prev.TurnOpen = true
	_ = tb.Store.Save(sessionID, prev)
}

// snapshotUserWork keeps the content of the uncommitted files, because git cannot tell later what an
// untracked or already modified file looked like before the agent rewrote it. Files that the agent
// may have changed in earlier turns are left out: they no longer have the content that was last
// snapshotted (or were never snapshotted), or are in the ledger, which has its own baseline.
func (tb TurnBaseline) snapshotUserWork(sessionID string, current, known map[string]string) {
	tracker := change.NewTracker(tb.Paths, nil)
	saved := tracker.TurnStartHashes(sessionID)
	ledger := tracker.LoadLedger(sessionID).Files
	var rels []string
	for rel, hash := range current {
		if _, byAgent := ledger[rel]; !byAgent && saved[rel] == known[rel] && saved[rel] != hash {
			rels = append(rels, rel)
		}
	}
	_ = tracker.SnapshotTurnStart(sessionID, rels)
}

// IsRelevantFile reports whether relPath is a source, test, build, config, or migration file
// that AgentOmniGuard tracks across turns.
func IsRelevantFile(relPath string) bool {
	p := strings.ToLower(filepath.ToSlash(relPath))
	if strings.HasPrefix(p, ".agentomniguard/") || strings.HasPrefix(p, ".git/") {
		return false
	}
	if cfgcheck.IsConfigFile(p) || db.IsMigrationPath(p) {
		return true
	}
	base := filepath.Base(p)
	switch base {
	case "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
		"go.mod", "go.sum", "cargo.toml", "cargo.lock", "pyproject.toml", "setup.py",
		"package.json", "tsconfig.json", "angular.json", "directory.packages.props":
		return true
	}
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return true
	}
	switch filepath.Ext(p) {
	case ".java", ".go", ".cs", ".csproj", ".sln", ".py", ".rs",
		".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".html", ".sql":
		return true
	}
	return false
}

// --- Gate verdict policies ---

// PartitionPostEdit separates findings into blocking and advisory for POST_EDIT.
func PartitionPostEdit(findings []model.Finding, cfg *config.Config) (blocking, advisory []model.Finding) {
	compileBlocks := cfg != nil && strings.EqualFold(cfg.FastGate.CompileErrors, "block")
	for _, f := range findings {
		switch {
		case f.Category == model.CategoryInfrastructure:
			advisory = append(advisory, f)
		case f.RuleID == "AOG-SYN-001" || f.Severity == model.SeverityBlocker:
			blocking = append(blocking, f)
		case f.Category == model.CategoryTestIntegrity && f.Severity.AtLeast(model.SeverityCritical):
			blocking = append(blocking, f)
		case f.Category == model.CategoryCompilation:
			if compileBlocks {
				blocking = append(blocking, f)
			} else {
				f.Message = "Compilation (will be enforced at end of turn): " + f.Message
				advisory = append(advisory, f)
			}
		default:
			advisory = append(advisory, f)
		}
	}
	return blocking, advisory
}

// PartitionEndOfTurn separates findings into blocking and advisory for END_OF_TURN.
func PartitionEndOfTurn(findings []model.Finding, cfg *config.Config) (blocking, advisory []model.Finding) {
	unrelatedBlocks := cfg != nil && strings.EqualFold(cfg.Tests.UnrelatedFailures, "block")
	for _, f := range findings {
		switch {
		case f.Category == model.CategoryInfrastructure:
			advisory = append(advisory, f)
		case f.Category == model.CategoryCompilation:
			blocking = append(blocking, f)
		case f.Category == model.CategoryTestFailure:
			if f.Detail != nil && f.Detail["possiblyPreExisting"] == "true" && !unrelatedBlocks {
				advisory = append(advisory, f)
			} else {
				blocking = append(blocking, f)
			}
		case f.RuleID == "AOG-DEP-003":
			blocking = append(blocking, f)
		case f.Severity.AtLeast(model.SeverityCritical):
			blocking = append(blocking, f)
		case f.Category == model.CategoryTestIntegrity && f.Severity.AtLeast(model.SeverityMajor):
			blocking = append(blocking, f)
		default:
			advisory = append(advisory, f)
		}
	}
	return blocking, advisory
}

// DecideVerdict computes the final gate Verdict per spec §6.4.
func DecideVerdict(gateKind model.GateKind, blocking, advisory []model.Finding, esc *model.Escalation, cfg *config.Config) model.Verdict {
	if esc != nil && esc.Level >= 3 {
		return model.VerdictHalt
	}
	if len(blocking) > 0 {
		return model.VerdictBlock
	}
	adviseOnPost := true
	if cfg != nil {
		adviseOnPost = cfg.Report.AdviseOnPostEdit
	}
	if len(advisory) > 0 && (gateKind != model.GatePostEdit || adviseOnPost) {
		return model.VerdictAdvise
	}
	return model.VerdictPass
}
