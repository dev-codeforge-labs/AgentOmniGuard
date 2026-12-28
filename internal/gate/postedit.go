package gate

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/cfgcheck"
	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/db"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/report"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

const maxParallelFiles = 4

// LoopHook lets Phase 7's LoopGuard post-process a GateResult (escalation/HALT/solution pickup).
type LoopHook func(res model.GateResult, event model.HookEvent, touchedFiles map[string]string) model.GateResult

// FileUnderCheck represents one file with its resolved session baseline ready for fast analysis.
type FileUnderCheck struct {
	AbsPath      string
	RelPath      string
	MovedFrom    string
	BaselineText string
	Deleted      bool
	Applied      bool // true for a migration that may already have run (see migrationApplied)
}

// PostEditGate executes fast per-edit checks in parallel under fastGate.budgetMillis.
type PostEditGate struct {
	Paths       state.Paths
	Config      *config.Config
	Tracker     *change.Tracker
	Git         change.GitClient
	Registry    *lang.Registry
	ConfigGuard ConfigGuard
	LoopHook    LoopHook
	Now         func() time.Time
}

// Run records the edit, seeds EndOfTurnState on first edit, and executes the fast pipeline.
func (g *PostEditGate) Run(ctx context.Context, event model.HookEvent) model.GateResult {
	start := time.Now()
	var notes []string

	tamperFindings := g.ConfigGuard.TamperFindings(event.SessionID)

	tracked, err := g.Tracker.RecordAfterEdit(ctx, event)
	if err != nil {
		notes = append(notes, "Change tracking failed (see the log); this edit was not analyzed.")
		return g.finalize(event, tamperFindings, nil, notes, nil, start)
	}
	g.seedEndOfTurnState(ctx, event.SessionID, tracked)

	if g.Config != nil && !g.Config.FastGate.Enabled {
		return g.finalize(event, tamperFindings, nil, notes, nil, start)
	}

	repo, _ := project.Detect(g.Paths.ProjectRoot())
	files := make([]FileUnderCheck, 0, len(tracked))
	touched := make(map[string]string, len(tracked))
	for _, tf := range tracked {
		touched[tf.RelPath] = tf.AbsPath
		movedFrom := tf.Change.MovedFrom
		if rel, err := filepath.Rel(g.Paths.ProjectRoot(), movedFrom); err == nil && filepath.IsAbs(movedFrom) {
			movedFrom = filepath.ToSlash(rel)
		}
		files = append(files, FileUnderCheck{
			AbsPath:      tf.AbsPath,
			RelPath:      tf.RelPath,
			MovedFrom:    movedFrom,
			BaselineText: tf.Baseline.Text,
			Deleted:      tf.Change.Type == model.ChangeDelete,
			Applied:      migrationApplied(ctx, g.Git, cmp.Or(movedFrom, tf.RelPath), tf.Baseline.Source),
		})
	}

	budget := 3000 * time.Millisecond
	if g.Config != nil && g.Config.FastGate.BudgetMillis > 0 {
		budget = time.Duration(g.Config.FastGate.BudgetMillis) * time.Millisecond
	}
	runCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	findings, newSups, runNotes := RunFastPipeline(runCtx, g.Paths, g.Config, repo, g.registry(), files)
	notes = append(notes, runNotes...)
	findings = append(tamperFindings, findings...)

	return g.finalize(event, findings, newSups, notes, touched, start)
}

func (g *PostEditGate) finalize(
	event model.HookEvent,
	allFindings []model.Finding,
	newSups []model.Suppression,
	notes []string,
	touched map[string]string,
	start time.Time,
) model.GateResult {
	blocking, advisory := PartitionPostEdit(allFindings, g.Config)
	verdict := DecideVerdict(model.GatePostEdit, blocking, advisory, nil, g.Config)
	res := model.GateResult{
		Gate:            model.GatePostEdit,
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

func (g *PostEditGate) seedEndOfTurnState(ctx context.Context, sessionID string, tracked []change.TrackedFile) {
	store := StateStore{Paths: g.Paths}
	if _, exists := store.Load(sessionID); exists || g.Git == nil {
		return
	}
	ledgerFiles := make(map[string]bool)
	for _, tf := range tracked {
		ledgerFiles[tf.RelPath] = true
	}
	for rel := range g.Tracker.LoadLedger(sessionID).Files {
		ledgerFiles[rel] = true
	}
	dirty, err := g.Git.DirtyFiles(ctx)
	if err != nil {
		return
	}
	known := make(map[string]string)
	for _, rel := range dirty {
		if !ledgerFiles[rel] && IsRelevantFile(rel) {
			known[rel] = HashFile(filepath.Join(g.Paths.ProjectRoot(), filepath.FromSlash(rel)))
		}
	}
	TurnBaseline{Paths: g.Paths}.snapshotUserWork(sessionID, known, nil)
	_ = store.SaveIfAbsent(sessionID, EndOfTurnState{Version: 1, KnownHashes: known, TurnOpen: true})
}

func (g *PostEditGate) registry() *lang.Registry {
	if g.Registry != nil {
		return g.Registry
	}
	return lang.Default()
}

func (g *PostEditGate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// migrationApplied reports whether relPath may already have run against a database: it existed before
// the session and, in a git repository, it was committed. A draft that was never committed may be
// rewritten freely.
func migrationApplied(ctx context.Context, git change.GitClient, relPath string, source change.BaselineSource) bool {
	if source == change.BaselineEmpty {
		return false
	}
	if source == change.BaselineGit || git == nil || !db.IsMigrationPath(relPath) {
		return true
	}
	if isRepo, err := git.IsRepo(ctx); err != nil || !isRepo {
		return true
	}
	_, committed, err := git.ShowHEAD(ctx, relPath)
	return committed || err != nil
}

// RunFastPipeline executes file-local checks over files in parallel (max 4 workers)
// respecting ctx deadline. When the budget runs out it returns at once with the files already
// finished + a note (never blocks by itself). Analyzers cannot be interrupted, so one that is still
// running is abandoned: it ends on its own or with the process, and its result is discarded.
func RunFastPipeline(
	ctx context.Context,
	paths state.Paths,
	cfg *config.Config,
	repo project.Repository,
	reg *lang.Registry,
	files []FileUnderCheck,
) (findings []model.Finding, newSups []model.Suppression, notes []string) {
	if len(files) == 0 {
		return nil, nil, nil
	}
	type fileOut struct {
		idx      int
		findings []model.Finding
		sups     []model.Suppression
		note     string
	}

	analyze := func(idx int, item FileUnderCheck) (out fileOut) {
		// A panic in this goroutine is out of reach of cli.FailOpen and would kill the
		// process with exit code 2, which Claude Code reads as BLOCK.
		defer func() {
			if r := recover(); r != nil {
				out = fileOut{idx: idx, note: panicNote(item.RelPath, r)}
			}
		}()
		fnd, sup, note := AnalyzeFileLocal(ctx, paths, cfg, repo, reg, item)
		return fileOut{idx: idx, findings: fnd, sups: sup, note: note}
	}

	// Both channels have room for every file, so abandoned workers never block on them.
	queue := make(chan int, len(files))
	for i := range files {
		queue <- i
	}
	close(queue)
	done := make(chan fileOut, len(files))
	for range min(maxParallelFiles, len(files)) {
		go func() {
			for i := range queue {
				if ctx.Err() != nil {
					return
				}
				done <- analyze(i, files[i])
			}
		}()
	}

	results := make([]fileOut, len(files))
	finished := make([]bool, len(files))
	for pending := len(files); pending > 0 && ctx.Err() == nil; {
		select {
		case r := <-done:
			results[r.idx], finished[r.idx] = r, true
			pending--
		case <-ctx.Done():
		}
	}
	for drained := false; !drained; { // results that arrived together with the deadline
		select {
		case r := <-done:
			results[r.idx], finished[r.idx] = r, true
		default:
			drained = true
		}
	}

	var skipped []string
	for i, r := range results {
		if !finished[i] {
			skipped = append(skipped, filepath.ToSlash(files[i].RelPath))
		}
		findings = append(findings, r.findings...)
		newSups = append(newSups, r.sups...)
		if r.note != "" {
			notes = append(notes, r.note)
		}
	}
	if len(skipped) > 0 {
		notes = append(notes, "Some checks were skipped: time budget exhausted (fast gate). Not checked: "+listSome(skipped, 5)+".")
	}
	return findings, newSups, notes
}

func listSome(names []string, limit int) string {
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:limit], ", "), len(names)-limit)
}

func panicNote(relPath string, r any) string {
	return fmt.Sprintf("Internal error while analyzing %s; its checks were skipped: %v", filepath.ToSlash(relPath), r)
}

// AnalyzeFileLocal runs all applicable file-local checks (cross-language + matching lang.Analyzers)
// scoped against item.BaselineText.
func AnalyzeFileLocal(
	ctx context.Context,
	paths state.Paths,
	cfg *config.Config,
	repo project.Repository,
	reg *lang.Registry,
	item FileUnderCheck,
) (findings []model.Finding, newSups []model.Suppression, note string) {
	rel := filepath.ToSlash(item.RelPath)
	if cfg != nil && change.IsExcluded(paths.ProjectRoot(), cfg.Exclude, rel) {
		return nil, nil, ""
	}

	var curBytes []byte
	if !item.Deleted {
		var err error
		curBytes, err = os.ReadFile(item.AbsPath)
		if err != nil {
			return nil, nil, fmt.Sprintf("Could not read %s: %v", rel, err)
		}
	}
	curText := string(curBytes)

	// 1. Database migration checks (Flyway / Liquibase — also run on deletes/renames).
	if db.IsMigrationPath(rel) || (item.MovedFrom != "" && db.IsMigrationPath(item.MovedFrom)) {
		siblings := listSiblingFiles(filepath.Dir(item.AbsPath), paths.ProjectRoot())
		migFindings := db.CheckMigration(db.MigrationContext{
			RelPath:      rel,
			MovedFrom:    item.MovedFrom,
			BaselineText: item.BaselineText,
			CurrentText:  curText,
			Deleted:      item.Deleted,
			Applied:      item.Applied,
			SiblingPaths: siblings,
		})
		findings = append(findings, change.ApplyConfigPolicy(migFindings, cfg)...)
	}

	// 2. Determine deepest stack and matching language analyzers.
	var primaryStack *project.Stack
	if stacks := repo.StacksForFile(rel); len(stacks) > 0 {
		s := stacks[0]
		primaryStack = &s
	}
	var matchedAnalyzers []lang.Analyzer
	if reg != nil {
		matchedAnalyzers = reg.AnalyzersForFile(rel, primaryStack, cfg)
	}

	isTest := inferTestFile(rel, primaryStack, matchedAnalyzers)

	// 3. Diff-based language checks (e.g. test-integrity — runs even on deleted test files!).
	for _, az := range matchedAnalyzers {
		fc := lang.FileContext{
			ProjectRoot: paths.ProjectRoot(),
			RelPath:     rel,
			AbsPath:     item.AbsPath,
			Language:    az.ID(),
			IsTest:      isTest,
			Content:     curBytes,
			Baseline:    []byte(item.BaselineText),
			Deleted:     item.Deleted,
			MovedFrom:   item.MovedFrom,
			Stack:       primaryStack,
			Config:      cfg,
		}
		if diffFindings, err := az.AnalyzeDiff(ctx, fc); err == nil {
			findings = append(findings, change.ApplyConfigPolicy(diffFindings, cfg)...)
		}
	}

	if item.Deleted {
		return findings, newSups, ""
	}

	// 4. Configuration file secret checks (AOG-CFG-001) scoped to session additions.
	if cfgcheck.IsConfigFile(rel) {
		scoped, err := change.AnalyzeScoped(paths, cfg, funcAnalyzer{
			id: "cfg-secrets-v1",
			fn: func(p, content string) ([]model.Finding, error) {
				return cfgcheck.CheckConfigSecrets(p, content), nil
			},
		}, rel, item.BaselineText, curText)
		if err == nil {
			findings = append(findings, scoped.Findings...)
			newSups = append(newSups, scoped.NewSuppressions...)
		}
		return findings, newSups, ""
	}

	// 5. Hard-coded host check (AOG-CFG-003) on production code.
	if !isTest {
		if scoped, err := change.AnalyzeScoped(paths, cfg, funcAnalyzer{
			id: "cfg-hosts-v1",
			fn: func(p, content string) ([]model.Finding, error) {
				return cfgcheck.CheckHardcodedHosts(p, content, false), nil
			},
		}, rel, item.BaselineText, curText); err == nil {
			findings = append(findings, scoped.Findings...)
			newSups = append(newSups, scoped.NewSuppressions...)
		}
	}

	// 6. Registered language analyzers (AST / framework rules) scoped to session additions.
	if len(matchedAnalyzers) > 0 {
		for _, az := range matchedAnalyzers {
			az := az
			scoped, err := change.AnalyzeScoped(paths, cfg, funcAnalyzer{
				id: "lang-" + string(az.ID()) + "-v2",
				fn: func(p, content string) ([]model.Finding, error) {
					return az.AnalyzeFile(ctx, lang.FileContext{
						ProjectRoot: paths.ProjectRoot(),
						RelPath:     p,
						AbsPath:     item.AbsPath,
						Language:    az.ID(),
						IsTest:      isTest,
						Content:     []byte(content),
						Baseline:    []byte(item.BaselineText),
						Stack:       primaryStack,
						Config:      cfg,
					})
				},
			}, rel, item.BaselineText, curText)
			if err == nil {
				findings = append(findings, scoped.Findings...)
				newSups = append(newSups, scoped.NewSuppressions...)
			}
		}
	} else {
		// Fallback generic known-format secret scan for files with no dedicated analyzer yet.
		if scoped, err := change.AnalyzeScoped(paths, cfg, funcAnalyzer{
			id: "generic-secrets-v1",
			fn: func(p, content string) ([]model.Finding, error) {
				return scanGenericSecrets(p, content, isTest), nil
			},
		}, rel, item.BaselineText, curText); err == nil {
			findings = append(findings, scoped.Findings...)
			newSups = append(newSups, scoped.NewSuppressions...)
		}
	}

	return findings, dedupSuppressions(newSups), ""
}

type funcAnalyzer struct {
	id string
	fn func(relPath, content string) ([]model.Finding, error)
}

func (f funcAnalyzer) ID() string { return f.id }
func (f funcAnalyzer) Analyze(relPath, content string) ([]model.Finding, error) {
	return f.fn(relPath, content)
}

func scanGenericSecrets(relPath, content string, isTest bool) []model.Finding {
	var out []model.Finding
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	sev := model.SeverityBlocker
	if isTest {
		sev = model.SeverityMajor
	}
	for i, line := range lines {
		for _, m := range secrets.FindKnownFormats(line) {
			msg := fmt.Sprintf("Hard-coded %s detected in source code.", m.Kind)
			out = append(out, model.Finding{
				RuleID:      "AOG-SEC-008",
				Title:       "Hard-coded secret",
				Category:    model.CategorySecret,
				Severity:    sev,
				Engine:      "secrets",
				File:        filepath.ToSlash(relPath),
				Line:        i + 1,
				EndLine:     i + 1,
				Message:     msg,
				Remediation: "Move the secret to an environment variable or secret manager and rotate it if committed.",
				Fingerprint: change.ComputeFingerprint("AOG-SEC-008", relPath, m.Kind),
			})
		}
	}
	return out
}

func inferTestFile(rel string, stack *project.Stack, analyzers []lang.Analyzer) bool {
	for _, az := range analyzers {
		if az.IsTestFile(rel, stack) {
			return true
		}
	}
	low := strings.ToLower(rel)
	base := filepath.Base(low)
	return strings.Contains(low, "/test/") || strings.Contains(low, "/tests/") ||
		strings.Contains(low, "/__tests__/") || strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, "test.java") || strings.HasSuffix(base, "tests.java") ||
		strings.HasSuffix(base, "tests.cs") || strings.HasSuffix(base, "test.cs") ||
		strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") ||
		strings.Contains(base, ".spec.") || strings.Contains(base, ".test.")
}

func listSiblingFiles(dir, projectRoot string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(dir, e.Name())
		if rel, err := filepath.Rel(projectRoot, full); err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
	}
	return out
}

func dedupSuppressions(in []model.Suppression) []model.Suppression {
	if len(in) <= 1 {
		return in
	}
	type key struct {
		rule string
		file string
		line int
	}
	seen := make(map[key]bool, len(in))
	out := make([]model.Suppression, 0, len(in))
	for _, s := range in {
		k := key{s.RuleID, s.File, s.Line}
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}
