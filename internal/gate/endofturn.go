package gate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/report"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// EndOfTurnGate runs full per-stack compilation, affected tests, deep analyzers,
// and file-local catch-up (catching shell edits invisible to edit hooks).
type EndOfTurnGate struct {
	Paths       state.Paths
	Config      *config.Config
	Tracker     *change.Tracker
	Git         change.GitClient
	Registry    *lang.Registry
	ConfigGuard ConfigGuard
	LoopHook    LoopHook
	Env         map[string]string
	Now         func() time.Time

	// AllUncommitted judges every uncommitted change against HEAD and neither reads nor
	// writes session state. Manual runs (check --full) have no session to compare with.
	AllUncommitted bool
}

// Run evaluates everything changed in the current turn across all affected stacks.
func (g *EndOfTurnGate) Run(ctx context.Context, event model.HookEvent) model.GateResult {
	start := time.Now()
	var notes []string
	store := StateStore{Paths: g.Paths}

	tamperFindings := g.ConfigGuard.TamperFindings(event.SessionID)
	if g.Config != nil && !g.Config.FullGate.Enabled {
		return g.finalize(event, tamperFindings, nil, notes, nil, start)
	}

	// 1. Compute the turn's changed set: ledger U git dirty files + pending files from prior block.
	var ledger change.Ledger
	var prevState EndOfTurnState
	hasPrev := false
	if !g.AllUncommitted {
		ledger = g.Tracker.LoadLedger(event.SessionID)
		prevState, hasPrev = store.Load(event.SessionID)
	}

	candidates := make(map[string]string) // rel -> abs
	for rel := range ledger.Files {
		if IsRelevantFile(rel) {
			candidates[rel] = filepath.Join(g.Paths.ProjectRoot(), filepath.FromSlash(rel))
		}
	}
	if g.Git != nil {
		dirty, err := g.Git.DirtyFiles(ctx)
		if err != nil {
			if errors.Is(err, change.ErrGitDubiousOwnership) {
				notes = append(notes, err.Error()+"; shell edits could not be detected.")
			}
		} else {
			for _, rel := range dirty {
				if IsRelevantFile(rel) {
					candidates[rel] = filepath.Join(g.Paths.ProjectRoot(), filepath.FromSlash(rel))
				}
			}
		}
	}

	hashes := make(map[string]string, len(candidates))
	for rel, abs := range candidates {
		hashes[rel] = HashFile(abs)
	}

	changedSet := make(map[string]bool)
	for rel := range candidates {
		if g.AllUncommitted {
			changedSet[rel] = true
		} else if hasPrev {
			if prevState.KnownHashes[rel] != hashes[rel] {
				changedSet[rel] = true
			}
		} else if _, inLedger := ledger.Files[rel]; inLedger {
			changedSet[rel] = true
		}
	}
	if hasPrev {
		for _, pending := range prevState.PendingFiles {
			if IsRelevantFile(pending) {
				abs := filepath.Join(g.Paths.ProjectRoot(), filepath.FromSlash(pending))
				candidates[pending] = abs
				hashes[pending] = HashFile(abs)
				changedSet[pending] = true
			}
		}
	}

	// Fast path: nothing relevant changed and no tampering.
	if len(changedSet) == 0 && len(tamperFindings) == 0 {
		if !g.AllUncommitted {
			_ = store.Save(event.SessionID, EndOfTurnState{
				Version:     1,
				LastRun:     g.now(),
				KnownHashes: hashes,
			})
		}
		return g.finalize(event, nil, nil, notes, nil, start)
	}

	changedRel := make([]string, 0, len(changedSet))
	touched := make(map[string]string, len(changedSet))
	for rel := range changedSet {
		changedRel = append(changedRel, rel)
		touched[rel] = candidates[rel]
	}
	sort.Strings(changedRel)

	budget := 540 * time.Second
	if g.Config != nil && g.Config.FullGate.BudgetSeconds > 0 {
		budget = time.Duration(g.Config.FullGate.BudgetSeconds) * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	repo, _ := project.Detect(g.Paths.ProjectRoot())
	reg := g.registry()

	var allFindings []model.Finding
	allFindings = append(allFindings, tamperFindings...)

	// 2. Per-stack compile -> affected tests (only for stacks touched in this turn).
	affectedStacks := repo.AffectedStacks(changedRel)
	affectedStacks = append(affectedStacks, repo.DependentTestStacks(affectedStacks)...)
	allCompiled := true
	broken := make(map[string]bool) // .NET projects that do not compile
	for _, st := range affectedStacks {
		if runCtx.Err() != nil {
			notes = append(notes, "Some builds/tests were skipped: time budget exhausted (end-of-turn).")
			break
		}
		if slices.ContainsFunc(st.References, func(ref string) bool { return broken[ref] }) {
			continue // it would only repeat the errors of the project it references
		}
		runner, ok := reg.BuildRunnerFor(st.Kind, g.Config)
		if !ok {
			continue
		}
		stackFiles := filterFilesForStack(changedRel, st)
		compileOut, err := runner.Compile(runCtx, st, stackFiles)
		notes = append(notes, compileOut.Notes...)
		if err != nil {
			notes = append(notes, "Build runner ("+string(st.Kind)+") failed: "+err.Error())
			allCompiled = false
			continue
		}
		allFindings = append(allFindings, compileOut.Findings...)
		if !compileOut.CompileOK {
			allCompiled = false
			broken[st.RelRoot] = st.Kind == project.StackCSharp
			continue
		}
		if g.Config == nil || g.Config.Tests.Scope != "none" {
			testOut, err := runner.RunAffectedTests(runCtx, st, stackFiles, g.testOptions())
			notes = append(notes, testOut.Notes...)
			if err != nil {
				notes = append(notes, "Test runner ("+string(st.Kind)+") failed: "+err.Error())
			} else {
				allFindings = append(allFindings, testOut.Findings...)
			}
		}
	}

	// 2b. Tests that already failed before the session must not be blamed on it.
	if g.Config == nil || !strings.EqualFold(g.Config.Tests.UnrelatedFailures, "block") {
		notes = append(notes, g.markPreExistingFailures(runCtx, event.SessionID, reg, affectedStacks, changedRel, allFindings)...)
	}

	// 3. Acquire baselines for every changed file (including shell-edited files not yet in ledger).
	resolved := make(map[string]change.Baseline, len(changedRel))
	for _, rel := range changedRel {
		resolved[rel] = g.resolveBaseline(runCtx, event.SessionID, rel)
	}
	renamedFrom := g.findRenames(runCtx, event.SessionID, candidates, hashes, changedRel, resolved)
	renamed := make(map[string]bool, len(renamedFrom))
	for newRel, oldRel := range renamedFrom {
		renamed[oldRel] = true
		resolved[newRel] = resolved[oldRel]
	}

	baselines := make(map[string]string, len(changedRel))
	filesUnderCheck := make([]FileUnderCheck, 0, len(changedRel))
	for _, rel := range changedRel {
		abs := candidates[rel]
		deleted := false
		if _, err := os.Stat(abs); os.IsNotExist(err) {
			deleted = true
		}
		baselines[rel] = resolved[rel].Text
		if renamed[rel] {
			continue // checked under its new name
		}
		filesUnderCheck = append(filesUnderCheck, FileUnderCheck{
			AbsPath:      abs,
			RelPath:      rel,
			BaselineText: resolved[rel].Text,
			Deleted:      deleted,
			Applied:      migrationApplied(runCtx, g.Git, rel, resolved[rel].Source),
		})
	}

	// 4. Deep analyzers (only if compile succeeded and budget remains).
	if allCompiled && runCtx.Err() == nil {
		req := lang.DeepRequest{
			ProjectRoot:  g.Paths.ProjectRoot(),
			Repo:         repo,
			ChangedFiles: changedRel,
			Baselines:    baselines,
			Config:       g.Config,
			Env:          g.Env,
		}
		for _, da := range reg.DeepAnalyzers() {
			if runCtx.Err() != nil {
				notes = append(notes, "Deep analyzer "+da.Name()+" skipped: time budget exhausted.")
				break
			}
			fnd, daNotes, err := da.Analyze(runCtx, req)
			notes = append(notes, daNotes...)
			if err != nil {
				notes = append(notes, "Deep analyzer "+da.Name()+" error: "+err.Error())
				continue
			}
			fnd = slices.DeleteFunc(change.ApplyConfigPolicy(fnd, g.Config), func(f model.Finding) bool {
				return change.InBuildOutput(g.Paths.ProjectRoot(), f.File)
			})
			allFindings = append(allFindings, fnd...)
		}
	}

	// 5. File-local catch-up for all changed files (catches shell edits invisible to edit hooks).
	fastFindings, newSups, fastNotes := RunFastPipeline(runCtx, g.Paths, g.Config, repo, reg, filesUnderCheck)
	allFindings = append(allFindings, fastFindings...)
	notes = append(notes, fastNotes...)

	res := g.finalize(event, allFindings, newSups, notes, touched, start)

	if g.AllUncommitted {
		return res
	}

	// Persist updated EndOfTurnState.
	var pending []string
	consecutive := 0
	if res.Verdict == model.VerdictBlock || res.Verdict == model.VerdictHalt {
		pending = changedRel
		if hasPrev {
			consecutive = prevState.ConsecutiveBlocks + 1
		} else {
			consecutive = 1
		}
	}
	_ = store.Save(event.SessionID, EndOfTurnState{
		Version:           1,
		LastRun:           g.now(),
		KnownHashes:       hashes,
		PendingFiles:      pending,
		ConsecutiveBlocks: consecutive,
		LastBlockingCount: len(res.Blocking),
		TurnOpen:          res.Verdict == model.VerdictBlock, // the agent keeps working after a BLOCK
	})
	return res
}

func (g *EndOfTurnGate) resolveBaseline(ctx context.Context, sessionID, rel string) change.Baseline {
	if !g.AllUncommitted {
		if base, ok := g.Tracker.ReadBaseline(sessionID, rel); ok {
			return base
		}
		if base, ok := g.Tracker.ReadTurnStart(sessionID, rel); ok {
			return base
		}
	}
	if g.Git != nil {
		if headText, found, err := g.Git.ShowHEAD(ctx, rel); err == nil && found {
			return change.Baseline{Text: headText, Source: change.BaselineGit}
		}
	}
	return change.Baseline{Source: change.BaselineEmpty}
}

func (g *EndOfTurnGate) finalize(
	event model.HookEvent,
	allFindings []model.Finding,
	newSups []model.Suppression,
	notes []string,
	touched map[string]string,
	start time.Time,
) model.GateResult {
	blocking, advisory := PartitionEndOfTurn(allFindings, g.Config)
	verdict := DecideVerdict(model.GateEndOfTurn, blocking, advisory, nil, g.Config)
	res := model.GateResult{
		Gate:            model.GateEndOfTurn,
		Verdict:         verdict,
		Blocking:        blocking,
		Advisory:        advisory,
		Notes:           notes,
		NewSuppressions: newSups,
		Elapsed:         time.Since(start),
	}
	if len(blocking) > 0 || len(advisory) > 0 {
		if path, err := report.WriteHumanReport(g.Paths.ReportsDir(), res, g.now()); err == nil {
			res.FullReportPath = path
		}
	}
	if g.LoopHook != nil {
		res = g.LoopHook(res, event, touched)
	}
	return res
}

func (g *EndOfTurnGate) registry() *lang.Registry {
	if g.Registry != nil {
		return g.Registry
	}
	return lang.Default()
}

func (g *EndOfTurnGate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func filterFilesForStack(relPaths []string, st project.Stack) []string {
	var out []string
	for _, p := range relPaths {
		if st.CoversFile(p) {
			out = append(out, p)
		}
	}
	return out
}
