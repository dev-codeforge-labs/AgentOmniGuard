package gate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/csharp"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// fakeDotnet compiles anything without "syntax error" and has one test, in App.Tests, that fails
// unless Calc.cs contains "good".
type fakeDotnet struct{ calls []string }

func (f *fakeDotnet) Run(_ context.Context, req proc.Request) (proc.Result, error) {
	project, verb := filepath.Base(req.Dir), req.Command[1]
	f.calls = append(f.calls, project+" "+verb)
	calc := filepath.Join(req.Dir, "Calc.cs")
	if project == "App.Tests" {
		if data, err := os.ReadFile(filepath.Join(req.Dir, "..", "..", "Directory.Build.props")); err != nil || len(data) == 0 {
			return proc.Result{ExitCode: 1, Output: "shared settings not found"}, nil
		}
		calc = filepath.Join(req.Dir, "..", "..", "src", "App", "Calc.cs")
	}
	src, err := os.ReadFile(calc)
	if err != nil {
		return proc.Result{ExitCode: 1, Output: err.Error()}, nil
	}
	if strings.Contains(string(src), "syntax error") {
		return proc.Result{ExitCode: 1, Output: calc + "(1,2): error CS1002: ; expected [App.csproj]"}, nil
	}
	filter := slices.Index(req.Command, "--filter")
	if verb != "test" || project != "App.Tests" || filter < 0 || !strings.Contains(req.Command[filter+1], "CalcTests") ||
		strings.Contains(string(src), "good") {
		return proc.Result{}, nil
	}
	results := req.Command[slices.Index(req.Command, "--results-directory")+1]
	trx := fmt.Sprintf(`<TestRun><Results><UnitTestResult testName="CalcTests.T" outcome="Failed"><Output><ErrorInfo><Message>wrong</Message><StackTrace>   at App.Calc.F() in %s:line 2
   at CalcTests.T() in %s:line 5</StackTrace></ErrorInfo></Output></UnitTestResult></Results></TestRun>`,
		calc, filepath.Join(req.Dir, "CalcTests.cs"))
	return proc.Result{ExitCode: 1}, os.WriteFile(filepath.Join(results, "results.trx"), []byte(trx), 0o644)
}

func TestDotnetTestsLiveInAnotherProject(t *testing.T) {
	bin := t.TempDir()
	tool := "dotnet"
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	if err := os.WriteFile(filepath.Join(bin, tool), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)

	for _, c := range []struct{ name, before, after, blocking, calls string }{
		{"the change breaks a test", "good", "bad", "tests/App.Tests/CalcTests.cs:5",
			"App build, App test, App.Tests build, App.Tests test"},
		{"the test was already failing", "bad", "worse", "", "App build, App test, App.Tests build, App.Tests test"},
		{"the change does not compile", "good", "syntax error", "src/App/Calc.cs:1", "App build"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range map[string]string{
				"Directory.Build.props":    "<Project />",
				"src/App/App.csproj":       `<Project Sdk="Microsoft.NET.Sdk"></Project>`,
				"src/App/Calc.cs":          "// " + c.after,
				"src/Other/Other.csproj":   `<Project Sdk="Microsoft.NET.Sdk"></Project>`,
				"src/Middle/Middle.csproj": `<Project><ItemGroup><ProjectReference Include="..\App\App.csproj" /></ItemGroup></Project>`,
				"tests/App.Tests/App.Tests.csproj": `<Project><ItemGroup><PackageReference Include="xunit" Version="2.9.0" />
<ProjectReference Include="..\..\src\Middle\Middle.csproj" /></ItemGroup></Project>`,
				"tests/App.Tests/CalcTests.cs":         "// test",
				"tests/Other.Tests/Other.Tests.csproj": `<Project><ItemGroup><ProjectReference Include="../../src/Other/Other.csproj" /></ItemGroup></Project>`,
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
			git := &fakeGit{dirty: []string{"src/App/Calc.cs"}, head: map[string]string{"src/App/Calc.cs": "// " + c.before}}
			cfg := config.Default()
			dotnet := &fakeDotnet{}
			reg := lang.NewRegistry()
			reg.RegisterBuildRunner(csharp.NewBuildRunner(dotnet))
			eot := &EndOfTurnGate{
				Paths: paths, Config: &cfg, Tracker: change.NewTracker(paths, git), Git: git, Registry: reg,
				ConfigGuard: NewConfigGuard(paths, t.TempDir()), AllUncommitted: true,
			}
			res := eot.Run(context.Background(), model.HookEvent{Gate: model.GateEndOfTurn, SessionID: "manual", Cwd: root})

			var blocking []string
			for _, f := range res.Blocking {
				blocking = append(blocking, fmt.Sprintf("%s:%d", f.File, f.Line))
			}
			if got := strings.Join(blocking, " "); got != c.blocking {
				t.Errorf("blocking %q, want %q (notes %q)", got, c.blocking, res.Unverified)
			}
			if got := strings.Join(dotnet.calls, ", "); !strings.HasPrefix(got, c.calls) || strings.Contains(got, "Other") {
				t.Errorf("dotnet calls %q, want %q first", got, c.calls)
			}
		})
	}
}
