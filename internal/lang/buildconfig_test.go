package lang_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/angular"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/csharp"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/golang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/java"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/python"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/rust"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/typescript"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

// recorder keeps the commands it gets, without the path of the tool.
type recorder struct {
	commands []string
	answer   func(command string) proc.Result
}

func (r *recorder) Run(_ context.Context, req proc.Request) (proc.Result, error) {
	tool := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(req.Command[0]), ".exe"), ".cmd")
	command := strings.Join(append([]string{tool}, req.Command[1:]...), " ")
	r.commands = append(r.commands, command)
	if r.answer != nil {
		return r.answer(command), nil
	}
	return proc.Result{}, nil
}

// fakeTools leaves only the given tools on PATH.
func fakeTools(t *testing.T, names ...string) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		writeTool(t, dir, name, ".exe")
	}
	t.Setenv("PATH", dir)
}

func writeTool(t *testing.T, dir, name, windowsExt string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += windowsExt
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func buildAndTest(t *testing.T, br lang.BuildRunner, cfg config.Config, st project.Stack, changed []string, scope string) {
	t.Helper()
	reg := lang.NewRegistry()
	reg.RegisterBuildRunner(br)
	runner, ok := reg.BuildRunnerFor(br.ID(), &cfg)
	if !ok {
		t.Fatal("runner not found")
	}
	if out, err := runner.Compile(context.Background(), st, changed); err != nil || !out.CompileOK {
		t.Fatalf("compile: %+v %v", out, err)
	}
	if out, err := runner.RunAffectedTests(context.Background(), st, changed, lang.TestOptions{Scope: scope, MaxClasses: 5}); err != nil || len(out.Findings) > 0 {
		t.Fatalf("tests: %+v %v", out, err)
	}
}

func TestBuildSettingsReachTheCommands(t *testing.T) {
	fakeTools(t, "mvn", "mvnd", "gradle", "go", "cargo", "dotnet", "python", "python3")
	root := t.TempDir()
	for _, tool := range []string{"vitest", "ng", "tsc"} {
		writeTool(t, filepath.Join(root, "node_modules", ".bin"), tool, ".cmd")
	}
	cfg := config.Default()
	cfg.Build.Maven = config.MavenBuildConfig{ExtraArgs: []string{"-Pci"}} // no daemon, not offline
	cfg.Build.Gradle.ExtraArgs = []string{"-Pci"}
	cfg.Build.Go.ExtraArgs = []string{"-tags", "it", "-short"}
	cfg.Build.Cargo.ExtraArgs = []string{"--features", "x", "--", "--nocapture"}
	cfg.Build.Dotnet.ExtraArgs = []string{"-c", "Release"}
	cfg.Build.Python.ExtraArgs = []string{"--no-cov"}
	cfg.Build.Node.ExtraArgs = []string{"--silent"}

	cases := []struct {
		name    string
		runner  func(proc.Runner) lang.BuildRunner
		stack   project.Stack
		compile string // how the first command starts or ends
		test    string // part of the last one
	}{
		{"maven", func(r proc.Runner) lang.BuildRunner { return java.NewBuildRunner(r) },
			project.Stack{Kind: project.StackJava, BuildTool: project.ToolMaven}, "mvn -q -B test-compile -Pci", "mvn -q -B surefire:test"},
		{"gradle", func(r proc.Runner) lang.BuildRunner { return java.NewBuildRunner(r) },
			project.Stack{Kind: project.StackJava, BuildTool: project.ToolGradle}, "compileTestJava -Pci", "test -Pci"},
		{"go", func(r proc.Runner) lang.BuildRunner { return golang.NewBuildRunner(r) },
			project.Stack{Kind: project.StackGo}, "go vet -tags it ./...", "-count=1 -vet=off -tags it -short ./..."},
		{"cargo", func(r proc.Runner) lang.BuildRunner { return rust.NewBuildRunner(r) },
			project.Stack{Kind: project.StackRust}, "--message-format=json --features x", "--workspace --features x -- --color=never --nocapture"},
		{"dotnet", func(r proc.Runner) lang.BuildRunner { return csharp.NewBuildRunner(r) },
			project.Stack{Kind: project.StackCSharp}, "--no-restore -c Release", "-c Release"},
		{"python", func(r proc.Runner) lang.BuildRunner { return python.NewBuildRunner(r) },
			project.Stack{Kind: project.StackPython}, "", "--no-cov"},
		{"vitest", func(r proc.Runner) lang.BuildRunner { return typescript.NewBuildRunner(r) },
			project.Stack{Kind: project.StackTypeScript}, "", "--silent"},
		{"ng test", func(r proc.Runner) lang.BuildRunner { return angular.NewBuildRunner(r) },
			project.Stack{Kind: project.StackAngular}, "", "--silent"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{}
			c.stack.AbsRoot = root
			buildAndTest(t, c.runner(rec), cfg, c.stack, nil, "all")
			if len(rec.commands) == 0 || !strings.Contains(rec.commands[0], c.compile) {
				t.Errorf("compile command without %q: %q", c.compile, rec.commands)
			}
			if last := rec.commands[len(rec.commands)-1]; !strings.Contains(last, c.test) {
				t.Errorf("test command without %q: %q", c.test, last)
			}
		})
	}
}

// TestMavenGoesOnlineForAPluginNeverUsed: the first tests on a new machine blocked the agent.
func TestMavenGoesOnlineForAPluginNeverUsed(t *testing.T) {
	fakeTools(t, "mvn")
	// What Maven 3.9 says with an empty local repository.
	rec := &recorder{answer: func(command string) proc.Result {
		if strings.Contains(command, "surefire:test") && strings.Contains(command, " -o ") {
			return proc.Result{ExitCode: 1, Output: "[ERROR] No plugin found for prefix 'surefire' in the current project and in the plugin groups " +
				"[org.apache.maven.plugins, org.codehaus.mojo] available from the repositories [local (/home/x/.m2/repository), " +
				"central (https://repo.maven.apache.org/maven2)] -> [Help 1]"}
		}
		return proc.Result{}
	}}
	stack := project.Stack{Kind: project.StackJava, BuildTool: project.ToolMaven, AbsRoot: t.TempDir()}
	buildAndTest(t, java.NewBuildRunner(rec), config.Default(), stack, nil, "all")
	last := rec.commands[len(rec.commands)-1]
	if !strings.Contains(last, "surefire:test") || strings.Contains(last, " -o ") {
		t.Errorf("the tests were not run again online: %q", rec.commands)
	}
}

func TestJavaTestsOfOneModuleDoNotFailInTheOthers(t *testing.T) {
	fakeTools(t, "mvn", "gradle")
	root := t.TempDir()
	stack := project.Stack{Kind: project.StackJava, AbsRoot: root}
	for _, m := range []string{"core", "api"} {
		dir := filepath.Join(root, m)
		stack.Modules = append(stack.Modules, project.Module{Name: m, RelPath: m, AbsPath: dir, TestRoots: []string{"src/test/java"}})
		if err := os.MkdirAll(filepath.Join(dir, "src", "test", "java"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "core", "src", "test", "java", "ATest.java"), []byte("class ATest {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed := []string{"core/src/main/java/A.java"}

	// What Surefire 3 and Maven do, seen with the real tools.
	rec := &recorder{answer: func(command string) proc.Result {
		if strings.Contains(command, "surefire:test") {
			if !strings.Contains(command, " test-compile ") {
				return proc.Result{ExitCode: 1, Output: "[ERROR] Could not resolve dependencies for project g:api:jar:1: g:core:jar:1 (absent)"}
			}
			if !strings.Contains(command, "-Dsurefire.failIfNoSpecifiedTests=false") {
				return proc.Result{ExitCode: 1, Output: `[ERROR] No tests matching pattern "ATest" were executed!`}
			}
		}
		return proc.Result{}
	}}
	stack.BuildTool = project.ToolMaven
	buildAndTest(t, java.NewBuildRunner(rec), config.Default(), stack, changed, "affected")
	if last := rec.commands[len(rec.commands)-1]; !strings.Contains(last, "-Dtest=ATest") {
		t.Errorf("the affected test was not run: %q", rec.commands)
	}

	script := ""
	rec = &recorder{answer: func(command string) proc.Result {
		if strings.Contains(command, "--tests ATest") {
			_, path, ok := strings.Cut(command, "--init-script ")
			if data, err := os.ReadFile(path); !ok || err != nil || !strings.Contains(string(data), "failOnNoMatchingTests = false") {
				return proc.Result{ExitCode: 1, Output: "> No tests found for given includes: [ATest](--tests filter)"}
			}
			script = path
		}
		return proc.Result{}
	}}
	stack.BuildTool = project.ToolGradle
	buildAndTest(t, java.NewBuildRunner(rec), config.Default(), stack, changed, "affected")
	if _, err := os.Stat(script); script == "" || !os.IsNotExist(err) {
		t.Errorf("the init script %q was not used or was left behind", script)
	}
}

func TestMavenModuleWhoseSiblingIsNotInstalled(t *testing.T) {
	fakeTools(t, "mvn")
	stack := project.Stack{Kind: project.StackJava, BuildTool: project.ToolMaven, AbsRoot: t.TempDir(),
		Modules: []project.Module{{RelPath: "core"}, {RelPath: "api"}}}
	rec := &recorder{answer: func(command string) proc.Result {
		if strings.Contains(command, "-pl api") { // the message of a release version, without "SNAPSHOT"
			return proc.Result{ExitCode: 1, Output: "[ERROR] Failed to execute goal on project api: Could not resolve dependencies for project g:api:jar:1: Could not find artifact g:core:jar:1 in central"}
		}
		return proc.Result{}
	}}
	buildAndTest(t, java.NewBuildRunner(rec), config.Default(), stack, []string{"api/src/main/java/B.java"}, "all")
}

func TestFindingsAreLocatedFromTheFolderThatTheToolUsed(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"api/api/main.py", "api/tests/test_a.py", "crates/other/src/lib.rs"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ stack, printed, want string }{
		{"api", "api/main.py", "api/api/main.py"},                            // relative to the stack
		{"api", "api/tests/test_a.py", "api/tests/test_a.py"},                // relative to the repository
		{"crates/app", "crates/other/src/lib.rs", "crates/other/src/lib.rs"}, // another crate
		{"api", "gone.py", "api/gone.py"},
	} {
		st := project.Stack{RelRoot: c.stack, AbsRoot: filepath.Join(root, filepath.FromSlash(c.stack))}
		got := lang.RelocateToWorkspace([]model.Finding{{File: relpath.Join(c.stack, c.printed)}}, st)
		if got[0].File != c.want {
			t.Errorf("%s printed in %s: got %s, want %s", c.printed, c.stack, got[0].File, c.want)
		}
	}
}

func TestLinterThatGivesNoResultIsReported(t *testing.T) {
	for want, got := range map[string]string{
		"":                             lang.RunProblem("ruff", proc.Result{ExitCode: 1}, nil), // it has findings
		"ruff timed out.":              lang.RunProblem("ruff", proc.Result{TimedOut: true}, nil),
		"ruff failed to start: denied": lang.RunProblem("ruff", proc.Result{}, errors.New("denied")),
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
