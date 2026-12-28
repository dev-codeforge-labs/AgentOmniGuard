package gate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// moduleTestRunner behaves like the Maven runner: it needs a compile step and reads the sources
// through the module path. LegacyTest always fails; ATest fails unless A.java contains "good".
type moduleTestRunner struct {
	roots            []string
	baselineCompiles bool
}

func (*moduleTestRunner) ID() project.StackKind { return project.StackJava }

func (r *moduleTestRunner) Compile(_ context.Context, st project.Stack, _ []string) (lang.BuildOutcome, error) {
	r.roots = append(r.roots, st.AbsRoot)
	return lang.BuildOutcome{CompileOK: len(r.roots) == 1 || r.baselineCompiles}, nil
}

func (r *moduleTestRunner) RunAffectedTests(_ context.Context, st project.Stack, _ []string, _ lang.TestOptions) (lang.TestOutcome, error) {
	failure := func(name, msg string) model.Finding {
		return model.Finding{
			RuleID: "AOG-TEST-001", Category: model.CategoryTestFailure, Severity: model.SeverityBlocker, Language: "java",
			File: "core/" + name + ".java", Message: msg, Detail: map[string]string{"test": name}, Fingerprint: model.Fingerprint(name),
		}
	}
	out := lang.TestOutcome{Findings: []model.Finding{failure("LegacyTest", "failed in "+st.AbsRoot+" after 12 ms")}}
	src, err := os.ReadFile(filepath.Join(st.Modules[0].AbsPath, "A.java"))
	if err != nil {
		return out, err
	}
	if !strings.Contains(string(src), "good") {
		out.Findings = append(out.Findings, failure("ATest", "A is bad"))
	}
	return out, nil
}

func TestOldFailuresAreToldApartOnACopyOfTheBaseline(t *testing.T) {
	for _, baselineCompiles := range []bool{true, false} {
		root := t.TempDir()
		for rel, content := range map[string]string{
			"pom.xml":           "<project><modules><module>core</module></modules></project>",
			"core/pom.xml":      "<project><artifactId>core</artifactId></project>",
			"core/A.java":       "class A { /* broken by the agent */ }",
			"core/target/x.txt": "build output",
		} {
			p := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		paths := state.NewPaths(root)
		_ = paths.EnsureLayout()
		git := &fakeGit{dirty: []string{"core/A.java"}, head: map[string]string{"core/A.java": "class A { /* good */ }"}}
		cfg := config.Default()
		runner := &moduleTestRunner{baselineCompiles: baselineCompiles}
		reg := lang.NewRegistry()
		reg.RegisterBuildRunner(runner)
		eot := &EndOfTurnGate{
			Paths: paths, Config: &cfg, Tracker: change.NewTracker(paths, git), Git: git, Registry: reg,
			ConfigGuard: NewConfigGuard(paths, t.TempDir()), AllUncommitted: true,
		}
		res := eot.Run(context.Background(), model.HookEvent{Gate: model.GateEndOfTurn, SessionID: "manual", Cwd: root})

		var blocking []string
		for _, f := range res.Blocking {
			blocking = append(blocking, f.Detail["test"])
		}
		want := "ATest"
		if !baselineCompiles {
			want = "LegacyTest ATest" // no evidence that it is old, so it keeps blocking
		}
		if got := strings.Join(blocking, " "); got != want {
			t.Errorf("baselineCompiles=%v: blocking %q, want %q (notes %q)", baselineCompiles, got, want, res.Unverified)
		}
		if len(runner.roots) != 2 || runner.roots[1] == root {
			t.Fatalf("expected one run on a copy, got %q", runner.roots)
		}
		if _, err := os.Stat(runner.roots[1]); !os.IsNotExist(err) {
			t.Errorf("the temporary copy was left behind: %v", err)
		}
		if src, _ := os.ReadFile(filepath.Join(root, "core", "A.java")); !strings.Contains(string(src), "broken") {
			t.Errorf("the working tree was modified: %s", src)
		}
	}
}
