package gate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/cfgcheck"
	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/db"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
	"github.com/dev-codeforge-labs/agentomniguard/internal/report"
	"github.com/dev-codeforge-labs/agentomniguard/internal/safe"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

const maxParallelChecks = 4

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
	var unverified []string

	tamperFindings := g.ConfigGuard.TamperFindings(event.SessionID)

	tracked, err := g.Tracker.RecordAfterEdit(ctx, event)
	if err != nil {
		unverified = append(unverified, "Change tracking failed (see the log); this edit was not analyzed.")
		return g.finalize(event, tamperFindings, nil, unverified, nil, start)
	}
	g.seedEndOfTurnState(ctx, event.SessionID, tracked)

	if g.Config != nil && !g.Config.FastGate.Enabled {
		return g.finalize(event, tamperFindings, nil, unverified, nil, start)
	}

	repo, _ := project.Detect(g.Paths.ProjectRoot())
	files := make([]FileUnderCheck, 0, len(tracked))
	touched := make(map[string]string, len(tracked))
	for _, tf := range tracked {
		touched[tf.RelPath] = tf.AbsPath
		movedFrom := tf.Change.MovedFrom
		if rel, ok := relpath.Within(g.Paths.ProjectRoot(), movedFrom); ok {
			movedFrom = rel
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

	findings, newSups, fastUnverified := RunFastPipeline(runCtx, g.Paths, g.Config, repo, g.registry(), files)
	unverified = append(unverified, fastUnverified...)
	findings = append(tamperFindings, findings...)

	return g.finalize(event, findings, newSups, unverified, touched, start)
}

func (g *PostEditGate) finalize(
	event model.HookEvent,
	allFindings []model.Finding,
	newSups []model.Suppression,
	unverified []string,
	touched map[string]string,
	start time.Time,
) model.GateResult {
	blocking, advisory := PartitionPostEdit(allFindings, g.Config)
	blocking, unsure := splitUnsureSyntaxErrors(blocking, g.Config)
	advisory = append(unsure, advisory...)
	verdict := DecideVerdict(model.GatePostEdit, blocking, advisory, nil, g.Config)
	res := model.GateResult{
		Gate:            model.GatePostEdit,
		Verdict:         verdict,
		Blocking:        blocking,
		Advisory:        advisory,
		Unverified:      unverified,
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

// fileCheck is one independent check of one file.
type fileCheck struct {
	file string
	name string
	run  func() (checkOutcome, error)
}

type checkOutcome struct {
	findings []model.Finding
	sups     []model.Suppression
}

// RunFastPipeline runs every file-local check of files in parallel (max 4 workers) until ctx ends.
// It never blocks past that: a check that panics, takes too long or does not start in time loses
// only its own result, and is named in unverified. What the others found is kept.
func RunFastPipeline(
	ctx context.Context,
	paths state.Paths,
	cfg *config.Config,
	repo project.Repository,
	reg *lang.Registry,
	files []FileUnderCheck,
) (findings []model.Finding, newSups []model.Suppression, unverified []string) {
	var checks []fileCheck
	for _, item := range files {
		err := safe.Do(func() error {
			planned, err := planFileChecks(ctx, paths, cfg, repo, reg, item)
			checks = append(checks, planned...)
			return err
		})
		if err != nil {
			unverified = append(unverified, fmt.Sprintf("%s was not checked: %v", relpath.Slash(item.RelPath), err))
		}
	}

	type result struct {
		out      checkOutcome
		err      error
		finished bool
	}
	results := make([]result, len(checks))
	queue := make(chan int, len(checks))
	for i := range checks {
		queue <- i
	}
	close(queue)
	var workers sync.WaitGroup
	for range min(maxParallelChecks, len(checks)) {
		workers.Go(func() {
			for i := range queue {
				if ctx.Err() != nil {
					return
				}
				checkCtx, cancel := context.WithTimeout(ctx, maxCheckTime)
				out, err := bounded(checkCtx, 0, checks[i].run)
				cancel()
				// Out of time together with the whole gate: reported below, once for all the files.
				ranOut := ctx.Err() != nil && errors.Is(err, ctx.Err())
				results[i] = result{out: out, err: err, finished: !ranOut}
			}
		})
	}
	workers.Wait()

	var skipped []string
	for i, r := range results {
		c := checks[i]
		switch {
		case !r.finished:
			if !slices.Contains(skipped, c.file) {
				skipped = append(skipped, c.file)
			}
		case errors.Is(r.err, context.DeadlineExceeded):
			unverified = append(unverified, fmt.Sprintf("The %s check of %s was stopped after %s.", c.name, c.file, maxCheckTime))
		case r.err != nil:
			unverified = append(unverified, fmt.Sprintf("The %s check of %s failed: %v", c.name, c.file, r.err))
		}
		findings = append(findings, r.out.findings...)
		newSups = append(newSups, r.out.sups...)
	}
	if len(skipped) > 0 {
		unverified = append(unverified, "The time budget ran out before every check finished. Not fully checked: "+listSome(skipped, 5)+".")
	}
	return findings, dedupSuppressions(newSups), unverified
}

func listSome(names []string, limit int) string {
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:limit], ", "), len(names)-limit)
}

// planFileChecks lists the checks that apply to item: the cross-language ones and those of the
// matching lang.Analyzers. Except for the diff-based ones, they report only what the session added
// to item.BaselineText.
func planFileChecks(
	ctx context.Context,
	paths state.Paths,
	cfg *config.Config,
	repo project.Repository,
	reg *lang.Registry,
	item FileUnderCheck,
) ([]fileCheck, error) {
	rel := relpath.Slash(item.RelPath)
	if cfg != nil && change.IsExcluded(paths.ProjectRoot(), cfg.Exclude, rel) {
		return nil, nil
	}
	var curBytes []byte
	if !item.Deleted {
		var err error
		if curBytes, err = os.ReadFile(item.AbsPath); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil // deleted since the edit; END_OF_TURN judges the deletion
			}
			return nil, err
		}
	}
	curText := string(curBytes)

	var checks []fileCheck
	add := func(name string, run func() (checkOutcome, error)) {
		checks = append(checks, fileCheck{file: rel, name: name, run: run})
	}
	addScoped := func(name, id string, fn func(p, content string) ([]model.Finding, error)) {
		add(name, func() (checkOutcome, error) {
			scoped, err := change.AnalyzeScoped(paths, cfg, funcAnalyzer{id: id, fn: fn}, rel, item.BaselineText, curText)
			return checkOutcome{scoped.Findings, scoped.NewSuppressions}, err
		})
	}

	// 1. Database migrations (Flyway / Liquibase), also when one is deleted or renamed.
	if db.IsMigrationPath(rel) || (item.MovedFrom != "" && db.IsMigrationPath(item.MovedFrom)) {
		add("migration", func() (checkOutcome, error) {
			found := db.CheckMigration(db.MigrationContext{
				RelPath:      rel,
				MovedFrom:    item.MovedFrom,
				BaselineText: item.BaselineText,
				CurrentText:  curText,
				Deleted:      item.Deleted,
				Applied:      item.Applied,
				SiblingPaths: listSiblingFiles(filepath.Dir(item.AbsPath), paths.ProjectRoot()),
			})
			return checkOutcome{findings: change.ApplyConfigPolicy(found, cfg)}, nil
		})
	}

	// 2. The deepest stack decides which language analyzers apply.
	var primaryStack *project.Stack
	if stacks := repo.StacksForFile(rel); len(stacks) > 0 {
		s := stacks[0]
		primaryStack = &s
	}
	var analyzers []lang.Analyzer
	if reg != nil {
		analyzers = reg.AnalyzersForFile(rel, primaryStack, cfg)
	}
	isTest := inferTestFile(rel, primaryStack, analyzers)
	fileContext := func(az lang.Analyzer, relPath string, content []byte) lang.FileContext {
		return lang.FileContext{
			ProjectRoot: paths.ProjectRoot(),
			RelPath:     relPath,
			AbsPath:     item.AbsPath,
			Language:    az.ID(),
			IsTest:      isTest,
			Content:     content,
			Baseline:    []byte(item.BaselineText),
			Deleted:     item.Deleted,
			MovedFrom:   item.MovedFrom,
			Stack:       primaryStack,
			Config:      cfg,
		}
	}

	// 3. Checks of the change itself (test integrity), also on deleted test files.
	for _, az := range analyzers {
		add(string(az.ID())+" change", func() (checkOutcome, error) {
			found, err := az.AnalyzeDiff(ctx, fileContext(az, rel, curBytes))
			return checkOutcome{findings: change.ApplyConfigPolicy(found, cfg)}, err
		})
	}
	if item.Deleted {
		return checks, nil
	}

	// 4. Secrets in configuration files (AOG-CFG-001).
	if cfgcheck.IsConfigFile(rel) {
		addScoped("configuration secrets", "cfg-secrets-v1", func(p, content string) ([]model.Finding, error) {
			return cfgcheck.CheckConfigSecrets(p, content), nil
		})
		return checks, nil
	}

	// 5. Hard-coded hosts (AOG-CFG-003) in production code.
	if !isTest {
		addScoped("hard-coded host", "cfg-hosts-v1", func(p, content string) ([]model.Finding, error) {
			return cfgcheck.CheckHardcodedHosts(p, content, false), nil
		})
	}

	// 6. Language analyzers or, for a file without any, the search for known secret formats.
	for _, az := range analyzers {
		addScoped(string(az.ID()), "lang-"+string(az.ID())+"-v2", func(p, content string) ([]model.Finding, error) {
			return az.AnalyzeFile(ctx, fileContext(az, p, []byte(content)))
		})
	}
	if len(analyzers) == 0 {
		addScoped("secrets", "generic-secrets-v1", func(p, content string) ([]model.Finding, error) {
			return scanGenericSecrets(p, content, isTest), nil
		})
	}
	return checks, nil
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
		if rel, ok := relpath.Within(projectRoot, filepath.Join(dir, e.Name())); ok {
			out = append(out, rel)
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
