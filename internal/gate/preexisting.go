package gate

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/safe"
)

const (
	maxBaselineRunTime   = 2 * time.Minute
	maxBaselineCopyFiles = 20000
	maxBaselineCopyBytes = 300 * 1024 * 1024
)

// baselineTestKinds are the stacks whose tests can run from a copy of the sources alone. Python and
// Node resolve code through the environment (editable installs, node_modules links), so a copy could
// silently exercise the edited files and make a regression look old.
var baselineTestKinds = map[project.StackKind]bool{
	project.StackGo: true, project.StackJava: true, project.StackRust: true, project.StackCSharp: true,
}

// baselineSkipDirs are version control, dependency and output directories that a build recreates.
var baselineSkipDirs = map[string]bool{
	".git": true, ".agentomniguard": true, ".gradle": true, ".idea": true, ".vs": true,
	"node_modules": true, "target": true,
}

var (
	errCopyTooLarge  = errors.New("the project is too large to copy")
	reLineCol        = regexp.MustCompile(`:\d+(?::\d+)?\b`)
	reElapsedSeconds = regexp.MustCompile(`\d+(?:\.\d+)?m?s\b`)
)

// markPreExistingFailures flags the failing tests that fail in the same way on the session's
// baseline, so that PartitionEndOfTurn only advises on them. It runs the affected tests again on a
// temporary copy where every file changed by the session has its original content; the project and
// its git state are never touched. When in doubt a failure stays unflagged, and therefore blocking.
func (g *EndOfTurnGate) markPreExistingFailures(
	ctx context.Context,
	sessionID string,
	reg *lang.Registry,
	stacks []project.Stack,
	changedRel []string,
	findings []model.Finding,
) (notes []string) {
	known := g.loadBaselineFailures(sessionID)
	learned := false
	for _, st := range stacks {
		runner, ok := reg.BuildRunnerFor(st.Kind, g.Config)
		if !ok || !baselineTestKinds[st.Kind] {
			continue
		}
		var failing []int
		pending := false
		for i, f := range findings {
			if f.Category != model.CategoryTestFailure || f.Detail["test"] == "" ||
				f.Language != string(st.Kind) || !st.ContainsFile(f.File) {
				continue
			}
			failing = append(failing, i)
			if _, seen := known[testKey(st, f)]; !seen {
				pending = true
			}
		}
		if pending && ctx.Err() == nil {
			var failures map[string]string
			err := safe.Do(func() (err error) {
				failures, err = g.runBaselineTests(ctx, sessionID, runner, st, changedRel)
				return err
			})
			if err != nil {
				notes = append(notes, "Could not check whether the failing tests failed before this session: "+err.Error())
			}
			for _, i := range failing {
				key := testKey(st, findings[i])
				if _, seen := known[key]; !seen {
					known[key] = failures[key] // "" when it passed, or could not run, on the baseline
					learned = true
				}
			}
		}
		for _, i := range failing {
			f := &findings[i]
			if before := known[testKey(st, *f)]; before == "" || before != failureText(*f) {
				continue
			}
			detail := make(map[string]string, len(f.Detail)+1)
			for k, v := range f.Detail {
				detail[k] = v
			}
			detail["possiblyPreExisting"] = "true"
			f.Detail = detail
			f.Remediation = "This test already failed in the same way before this session. Do not weaken or delete it; fix it only if that is part of the task."
		}
	}
	if learned {
		g.saveBaselineFailures(sessionID, known)
	}
	return notes
}

// runBaselineTests returns testKey -> failureText of the affected tests that fail on the baseline.
func (g *EndOfTurnGate) runBaselineTests(
	ctx context.Context,
	sessionID string,
	runner lang.BuildRunner,
	st project.Stack,
	changedRel []string,
) (map[string]string, error) {
	// Leave at least half of the remaining budget to the checks that follow.
	limit := maxBaselineRunTime
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)/2)
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	tmp, err := os.MkdirTemp("", "aog-base-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = resolved
	}
	copyRoot := filepath.Join(tmp, filepath.Base(st.AbsRoot))
	if len(st.References) > 0 { // .NET projects find each other by relative path
		copyRoot = filepath.Join(tmp, "repo", filepath.FromSlash(st.RelRoot))
		if err := g.copyReferencedProjects(ctx, st, filepath.Join(tmp, "repo")); err != nil {
			return nil, err
		}
	}
	if err := copyTree(ctx, st.AbsRoot, copyRoot); err != nil {
		return nil, err
	}
	stackFiles := filterFilesForStack(changedRel, st)
	for _, rel := range stackFiles {
		inStack, err := filepath.Rel(st.AbsRoot, filepath.Join(g.Paths.ProjectRoot(), filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		dst := filepath.Join(copyRoot, inStack)
		base := g.resolveBaseline(ctx, sessionID, rel)
		if base.Source == change.BaselineEmpty {
			_ = os.Remove(dst)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, []byte(base.Text), 0o644); err != nil {
			return nil, err
		}
	}

	base := st
	base.AbsRoot = copyRoot
	base.Modules = make([]project.Module, len(st.Modules))
	for i, m := range st.Modules {
		if rel, err := filepath.Rel(st.AbsRoot, m.AbsPath); err == nil {
			m.AbsPath = filepath.Join(copyRoot, rel)
		}
		base.Modules[i] = m
	}
	if st.Kind == project.StackJava || st.Kind == project.StackCSharp { // their test step expects compiled classes
		out, err := runner.Compile(ctx, base, stackFiles)
		if err != nil {
			return nil, err
		}
		if !out.CompileOK {
			return nil, errors.New("the original sources do not compile on their own")
		}
	}
	out, err := runner.RunAffectedTests(ctx, base, stackFiles, g.testOptions())
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, errors.New("the original tests took too long")
	}
	failures := make(map[string]string)
	for _, f := range out.Findings {
		if f.Category == model.CategoryTestFailure && f.Detail["test"] != "" {
			f.Message = strings.NewReplacer(copyRoot, st.AbsRoot, filepath.ToSlash(copyRoot), filepath.ToSlash(st.AbsRoot)).Replace(f.Message)
			failures[testKey(st, f)] = failureText(f)
		}
	}
	return failures, nil
}

// copyReferencedProjects copies the projects that st needs to the same place under dst, with the
// settings that MSBuild and NuGet look for in the folders above them.
func (g *EndOfTurnGate) copyReferencedProjects(ctx context.Context, st project.Stack, dst string) error {
	root := g.Paths.ProjectRoot()
	shared := map[string]bool{}
	for _, rel := range append([]string{st.RelRoot}, st.References...) {
		if strings.HasPrefix(rel, "..") {
			return errors.New("it references a project outside the repository")
		}
		if rel != st.RelRoot {
			if err := copyTree(ctx, filepath.Join(root, filepath.FromSlash(rel)), filepath.Join(dst, filepath.FromSlash(rel))); err != nil {
				return err
			}
		}
		for dir := rel; dir != "" && dir != "."; {
			dir = path.Dir(dir)
			shared[dir] = true
		}
	}
	for dir := range shared {
		from := filepath.Join(root, filepath.FromSlash(dir))
		entries, err := os.ReadDir(from)
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := strings.ToLower(e.Name())
			if !e.Type().IsRegular() || !(name == "global.json" || name == "nuget.config" ||
				strings.HasSuffix(name, ".props") || strings.HasSuffix(name, ".targets")) {
				continue
			}
			data, err := os.ReadFile(filepath.Join(from, e.Name()))
			if err != nil {
				return err
			}
			to := filepath.Join(dst, filepath.FromSlash(dir), e.Name())
			if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(to, data, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *EndOfTurnGate) testOptions() lang.TestOptions {
	if g.Config == nil {
		return lang.TestOptions{Scope: "affected", MaxClasses: 50}
	}
	return lang.TestOptions{
		Scope:              g.Config.Tests.Scope,
		MaxClasses:         g.Config.Tests.MaxClasses,
		IncludeIntegration: g.Config.Tests.IncludeIntegration,
	}
}

func testKey(st project.Stack, f model.Finding) string {
	return string(st.Kind) + "|" + st.RelRoot + "|" + f.Detail["test"]
}

// failureText is the failure message without what changes between two identical failures.
func failureText(f model.Finding) string {
	return reElapsedSeconds.ReplaceAllString(reLineCol.ReplaceAllString(f.Message, ":N"), "Ns")
}

func (g *EndOfTurnGate) baselineFailuresFile(sessionID string) string {
	return filepath.Join(g.Paths.SessionDir(sessionID), "baseline-tests.json")
}

// loadBaselineFailures reads what earlier turns learned, so each test runs on the baseline only once.
func (g *EndOfTurnGate) loadBaselineFailures(sessionID string) map[string]string {
	known := map[string]string{}
	if g.AllUncommitted {
		return known
	}
	if data, err := os.ReadFile(g.baselineFailuresFile(sessionID)); err == nil {
		if json.Unmarshal(data, &known) != nil || known == nil {
			return map[string]string{}
		}
	}
	return known
}

func (g *EndOfTurnGate) saveBaselineFailures(sessionID string, known map[string]string) {
	if g.AllUncommitted {
		return
	}
	if data, err := json.MarshalIndent(known, "", "  "); err == nil {
		_ = writeFileAtomic(g.baselineFailuresFile(sessionID), append(data, '\n'))
	}
}

// copyTree copies regular files, skipping links and baselineSkipDirs.
func copyTree(ctx context.Context, src, dst string) error {
	files, bytes := 0, int64(0)
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return errors.New("copying the project took too long")
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if rel != "." && baselineSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files++
		bytes += info.Size()
		if files > maxBaselineCopyFiles || bytes > maxBaselineCopyBytes {
			return errCopyTooLarge
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm()|0o200)
	})
}
