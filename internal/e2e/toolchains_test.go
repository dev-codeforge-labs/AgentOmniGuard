package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/cli"
)

// requireTools (AOG_REQUIRE_TOOLS=1, set in CI) turns a missing tool into a failure, so that a
// language cannot silently stop being tested.
var requireTools = os.Getenv("AOG_REQUIRE_TOOLS") == "1"

const (
	config = "deps:\n  osv:\n    enabled: false\nnotify:\n  sound: false\n  toast: false\n"
	ignore = "target/\nbin/\nobj/\nbuild/\n.gradle/\nnode_modules\n__pycache__/\n.pytest_cache/\n.agentomniguard/\n"

	javaMain = "package com.acme;\n\npublic class Calc {\n    public int add(int a, int b) {\n        return %s;\n    }\n}\n"
	javaTest = "package com.acme;\n\nimport static org.junit.jupiter.api.Assertions.assertEquals;\n\nimport org.junit.jupiter.api.Test;\n\nclass CalcTest {\n    @Test\n    void adds() {\n        assertEquals(5, new Calc().add(2, 3));\n    }\n}\n"
)

// toolchain is one project of a language with three versions of one of its sources.
type toolchain struct {
	name   string
	needs  []string // programs that must be on the PATH
	files  map[string]string
	source string // the file the agent edits; its content has one %s

	good, better       string // before the session, and the correct change
	broken, brokenAt   string // does not compile, and where that must be reported
	failing, failingAt string // compiles and fails the test, and where that must be reported
}

var toolchains = []toolchain{
	{
		name: "go", needs: []string{"go"},
		files: map[string]string{
			"go.mod":       "module example.com/svc\n\ngo 1.21\n",
			"calc/calc.go": "package calc\n\nfunc Add(a, b int) int {\n\treturn %s\n}\n",
			"calc/calc_test.go": "package calc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n" +
				"\tif got := Add(2, 3); got != 5 {\n\t\tt.Errorf(\"got %d\", got)\n\t}\n}\n",
		},
		source: "calc/calc.go", good: "a + b", better: "b + a",
		broken: "a + c", brokenAt: "svc/calc/calc.go:4", failing: "a - b", failingAt: "svc/calc/calc_test.go:7",
	},
	{
		// The package is named like its project, as Django and many others do.
		name: "python", needs: []string{"python3"},
		files: map[string]string{
			"pyproject.toml":     "[project]\nname = \"svc\"\nversion = \"1.0\"\n\n[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
			"svc/__init__.py":    "",
			"svc/calc.py":        "def add(a, b):\n    return %s\n",
			"tests/test_calc.py": "from svc.calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n",
		},
		source: "svc/calc.py", good: "a + b", better: "b + a",
		broken: "a +", brokenAt: "svc/svc/calc.py:2", failing: "a - b", failingAt: "svc/tests/test_calc.py:5",
	},
	{
		name: "rust", needs: []string{"cargo"},
		files: map[string]string{
			"Cargo.toml": "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
			"Cargo.lock": "version = 3\n\n[[package]]\nname = \"svc\"\nversion = \"0.1.0\"\n",
			"src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 {\n    %s\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn adds() {\n        assert_eq!(add(2, 3), 5);\n    }\n}\n",
		},
		source: "src/lib.rs", good: "a + b", better: "b + a",
		broken: "a + c", brokenAt: "svc/src/lib.rs:2", failing: "a - b", failingAt: "svc/src/lib.rs:11",
	},
	{
		name: "maven", needs: []string{"mvn", "java"},
		files: map[string]string{
			"pom.xml": `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>svc</artifactId>
  <version>1.0.0</version>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>6.1.3</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin><artifactId>maven-compiler-plugin</artifactId><version>3.14.1</version></plugin>
      <plugin><artifactId>maven-surefire-plugin</artifactId><version>3.5.5</version></plugin>
    </plugins>
  </build>
</project>
`,
			"src/main/java/com/acme/Calc.java":     javaMain,
			"src/test/java/com/acme/CalcTest.java": javaTest,
		},
		source: "src/main/java/com/acme/Calc.java", good: "a + b", better: "b + a",
		broken: "a + c", brokenAt: "svc/src/main/java/com/acme/Calc.java:5",
		failing: "a - b", failingAt: "svc/src/test/java/com/acme/CalcTest.java:10",
	},
	{
		name: "gradle", needs: []string{"gradle", "java"},
		files: map[string]string{
			"settings.gradle": "rootProject.name = 'svc'\n",
			"build.gradle": "plugins { id 'java' }\n\nrepositories { mavenLocal(); mavenCentral() }\n\ndependencies {\n" +
				"    testImplementation 'org.junit.jupiter:junit-jupiter:6.1.3'\n    testRuntimeOnly 'org.junit.platform:junit-platform-launcher:6.1.3'\n}\n\ntest { useJUnitPlatform() }\n",
			"src/main/java/com/acme/Calc.java":     javaMain,
			"src/test/java/com/acme/CalcTest.java": javaTest,
		},
		source: "src/main/java/com/acme/Calc.java", good: "a + b", better: "b + a",
		broken: "a + c", brokenAt: "svc/src/main/java/com/acme/Calc.java:5",
		failing: "a - b", failingAt: "svc/src/test/java/com/acme/CalcTest.java:10",
	},
	{
		// The tests are in a project of their own, which references the edited one.
		name: "dotnet", needs: []string{"dotnet"},
		files: map[string]string{
			"App/App.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n</Project>\n",
			"App/Calc.cs":    "namespace App;\n\npublic static class Calc\n{\n    public static int Add(int a, int b) => %s;\n}\n",
			"App.Tests/App.Tests.csproj": `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework><IsPackable>false</IsPackable></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.1" />
    <PackageReference Include="xunit" Version="2.9.2" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.8.2" />
  </ItemGroup>
  <ItemGroup><ProjectReference Include="..\App\App.csproj" /></ItemGroup>
</Project>
`,
			"App.Tests/CalcTests.cs": "using Xunit;\n\nnamespace App.Tests;\n\npublic class CalcTests\n{\n    [Fact]\n    public void Adds() => Assert.Equal(5, Calc.Add(2, 3));\n}\n",
		},
		source: "App/Calc.cs", good: "a + b", better: "b + a",
		broken: "a + c", brokenAt: "svc/App/Calc.cs:5", failing: "a - b", failingAt: "svc/App.Tests/CalcTests.cs:8",
	},
	{
		// AOG_NODE_MODULES names a node_modules folder with typescript and vitest.
		name: "typescript", needs: []string{"node"},
		files: map[string]string{
			"package.json":     "{\"name\": \"svc\", \"version\": \"1.0.0\", \"type\": \"module\", \"devDependencies\": {\"typescript\": \"5.9.3\", \"vitest\": \"3.2.4\"}}\n",
			"tsconfig.json":    "{\"compilerOptions\": {\"strict\": true, \"module\": \"esnext\", \"moduleResolution\": \"bundler\", \"target\": \"es2022\", \"skipLibCheck\": true, \"noEmit\": true}, \"include\": [\"src\"]}\n",
			"src/calc.ts":      "export function add(a: number, b: number): number {\n  return %s;\n}\n",
			"src/calc.test.ts": "import { expect, test } from 'vitest';\nimport { add } from './calc';\n\ntest('adds', () => {\n  expect(add(2, 3)).toBe(5);\n});\n",
		},
		source: "src/calc.ts", good: "a + b", better: "b + a",
		broken: "a + c", brokenAt: "svc/src/calc.ts:2", failing: "a - b", failingAt: "svc/src/calc.test.ts:5",
	},
}

func TestRealToolchains(t *testing.T) {
	for _, tc := range toolchains {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			need(t, append([]string{"git"}, tc.needs...)...)
			s := &session{t: t, root: t.TempDir()}
			s.write("agentomniguard.yml", config)
			s.write(".gitignore", ignore)
			version := func(expr string) string { return strings.Replace(tc.files[tc.source], "%s", expr, 1) }
			for rel, content := range tc.files {
				if rel == tc.source {
					content = version(tc.good)
				}
				s.write("svc/"+rel, content)
			}
			if tc.name == "typescript" {
				modules := os.Getenv("AOG_NODE_MODULES")
				if modules == "" {
					missing(t, "AOG_NODE_MODULES is not set")
				}
				if err := os.CopyFS(filepath.Join(s.root, "svc", "node_modules"), os.DirFS(modules)); err != nil {
					t.Fatal(err)
				}
			}
			s.commit()
			s.prompt()

			s.write("svc/"+tc.source, version(tc.broken))
			s.mustBlock("does not compile", tc.brokenAt)
			s.write("svc/"+tc.source, version(tc.failing))
			s.mustBlock("fails its test", tc.failingAt)
			s.write("svc/"+tc.source, version(tc.better))
			// Silence means that everything ran: a missing tool or test would be told to the user.
			if code, out := s.stop(); code != 0 || strings.TrimSpace(out) != "" {
				t.Errorf("a correct change must pass and be fully verified, got exit %d:\n%s", code, out)
			}
		})
	}
}

// TestMonorepoJudgesEachProjectByItsOwnTools has two broken projects and repairs them one by one.
func TestMonorepoJudgesEachProjectByItsOwnTools(t *testing.T) {
	t.Parallel()
	need(t, "git", "go", "python3")
	s := &session{t: t, root: t.TempDir()}
	s.write("agentomniguard.yml", config)
	s.write(".gitignore", ignore)
	projects := []toolchain{toolchains[0], toolchains[1]}
	set := func(tc toolchain, expr string) {
		s.write(tc.name+"/"+tc.source, strings.Replace(tc.files[tc.source], "%s", expr, 1))
	}
	for _, tc := range projects {
		for rel, content := range tc.files {
			s.write(tc.name+"/"+rel, content)
		}
		set(tc, tc.good)
	}
	s.commit()
	s.prompt()

	const goAt, pyAt = "go/calc/calc_test.go:7", "python/tests/test_calc.py:5"
	set(projects[0], projects[0].failing)
	set(projects[1], projects[1].failing)
	s.mustBlock("both fail", goAt, pyAt)
	set(projects[0], projects[0].better)
	if out := s.mustBlock("only Python fails", pyAt); strings.Contains(out, goAt) {
		t.Errorf("the repaired project is still blamed:\n%s", out)
	}
	set(projects[1], projects[1].better)
	if code, out := s.stop(); code != 0 || strings.TrimSpace(out) != "" {
		t.Errorf("both are repaired, got exit %d:\n%s", code, out)
	}
}

func need(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			missing(t, tool+" is not on the PATH")
		}
	}
	for _, tool := range tools {
		if tool == "python3" && exec.Command(tool, "-m", "pytest", "--version").Run() != nil {
			missing(t, "pytest is not installed")
		}
	}
}

func missing(t *testing.T, what string) {
	t.Helper()
	if requireTools {
		t.Fatal(what)
	}
	t.Skip(what)
}

// session talks to the program like Claude Code does.
type session struct {
	t    *testing.T
	root string
}

func (s *session) write(rel, content string) {
	s.t.Helper()
	path := filepath.Join(s.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) commit() {
	s.t.Helper()
	for _, args := range [][]string{
		{"init", "-q"}, {"config", "core.autocrlf", "false"}, {"add", "-A"},
		{"-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "base"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = s.root
		if out, err := cmd.CombinedOutput(); err != nil {
			s.t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func (s *session) hook(event string) (int, string) {
	s.t.Helper()
	payload, err := json.Marshal(map[string]string{"session_id": "e2e", "cwd": s.root, "hook_event_name": event, "prompt": "x"})
	if err != nil {
		s.t.Fatal(err)
	}
	io := cli.DefaultIO()
	var stdout, stderr bytes.Buffer
	io.Stdin, io.Stdout, io.Stderr, io.Cwd = bytes.NewReader(payload), &stdout, &stderr, s.root
	io.Env["CLAUDE_PROJECT_DIR"] = s.root
	code := cli.Run([]string{"hook", "--agent", "claude"}, io)
	return code, stdout.String() + stderr.String()
}

func (s *session) prompt()             { s.hook("UserPromptSubmit") }
func (s *session) stop() (int, string) { return s.hook("Stop") }

func (s *session) mustBlock(why string, wants ...string) string {
	s.t.Helper()
	code, out := s.stop()
	if code != 2 {
		s.t.Fatalf("%s: expected BLOCK (exit 2), got exit %d:\n%s", why, code, out)
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			s.t.Fatalf("%s: expected %q in:\n%s", why, want, out)
		}
	}
	return out
}
