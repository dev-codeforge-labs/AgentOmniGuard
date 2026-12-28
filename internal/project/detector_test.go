package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixtureFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetectPolyglotMonorepo(t *testing.T) {
	root := t.TempDir()

	// 1. Java multi-module Maven reactor under services/orders
	writeFixtureFile(t, filepath.Join(root, "services/orders/pom.xml"), `<project>
  <artifactId>orders-parent</artifactId>
  <properties><maven.compiler.release>21</maven.compiler.release></properties>
  <modules><module>api</module><module>impl</module></modules>
</project>`)
	writeFixtureFile(t, filepath.Join(root, "services/orders/api/pom.xml"), `<project>
  <artifactId>orders-api</artifactId>
  <dependencies>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId><version>3.3.4</version></dependency>
    <dependency><groupId>org.projectlombok</groupId><artifactId>lombok</artifactId></dependency>
  </dependencies>
</project>`)
	writeFixtureFile(t, filepath.Join(root, "services/orders/impl/pom.xml"), `<project><artifactId>orders-impl</artifactId></project>`)

	// 2. Go service under services/billing
	writeFixtureFile(t, filepath.Join(root, "services/billing/go.mod"), "module example.com/billing\ngo 1.24\nrequire github.com/gin-gonic/gin v1.10.0\n")

	// 3. C# service under services/payments
	writeFixtureFile(t, filepath.Join(root, "services/payments/Payments.csproj"), `<Project Sdk="Microsoft.NET.Sdk.Web">
  <ItemGroup>
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="9.0.0" />
    <PackageReference Include="xunit" Version="2.9.0" />
  </ItemGroup>
</Project>`)

	// 4. Python ML service under services/ml
	writeFixtureFile(t, filepath.Join(root, "services/ml/pyproject.toml"), "[project]\ndependencies = [\"fastapi\", \"sqlalchemy\", \"pytest\"]\n")

	// 5. Rust worker under services/worker
	writeFixtureFile(t, filepath.Join(root, "services/worker/Cargo.toml"), "[package]\nname = \"worker\"\n[dependencies]\ntokio = \"1\"\n")

	// 6. Angular app under web/admin
	writeFixtureFile(t, filepath.Join(root, "web/admin/angular.json"), `{}`)
	writeFixtureFile(t, filepath.Join(root, "web/admin/package.json"), `{"dependencies":{"@angular/core":"19.0.0"},"devDependencies":{"typescript":"5.7.0","jasmine-core":"5.0.0"}}`)

	// 7. React app under web/storefront
	writeFixtureFile(t, filepath.Join(root, "web/storefront/pnpm-lock.yaml"), "lockfileVersion: '9.0'\n")
	writeFixtureFile(t, filepath.Join(root, "web/storefront/package.json"), `{"dependencies":{"react":"19.0.0"},"devDependencies":{"typescript":"5.7.0","vitest":"3.0.0"}}`)

	repo, err := Detect(root)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}

	// Verify Maven reactor collapsed submodules into 1 Java stack with 2 modules.
	javaStack, ok := repo.StackForFileAndKind("services/orders/api/src/main/java/Order.java", StackJava)
	if !ok {
		t.Fatal("expected Java stack for services/orders")
	}
	if javaStack.BuildTool != ToolMaven || len(javaStack.Modules) != 2 || javaStack.JavaRelease != 21 {
		t.Errorf("unexpected Java stack: %+v", javaStack)
	}
	if !javaStack.HasFramework("spring-boot") || !javaStack.HasFramework("jakarta") || !javaStack.HasFramework("lombok") {
		t.Errorf("missing Java frameworks: %v", javaStack.Frameworks)
	}

	// Verify Go, C#, Python, Rust, Angular, React all detected.
	for _, tc := range []struct {
		file string
		kind StackKind
		fw   string
	}{
		{"services/billing/main.go", StackGo, "gin"},
		{"services/payments/Controller.cs", StackCSharp, "ef-core"},
		{"services/ml/app.py", StackPython, "fastapi"},
		{"services/worker/src/main.rs", StackRust, "tokio"},
		{"web/admin/src/app.component.html", StackAngular, "angular"},
		{"web/storefront/src/App.tsx", StackReact, "vitest"},
	} {
		st, ok := repo.StackForFileAndKind(tc.file, tc.kind)
		if !ok {
			t.Errorf("missing stack %s for %s", tc.kind, tc.file)
			continue
		}
		if !st.HasFramework(tc.fw) {
			t.Errorf("stack %s missing framework %q (got %v)", tc.kind, tc.fw, st.Frameworks)
		}
	}

	// AffectedStacks should select only the stacks touched in a turn.
	affected := repo.AffectedStacks([]string{"services/billing/main.go", "web/storefront/src/App.tsx"})
	if len(affected) != 3 { // Go + TypeScript + React (both share web/storefront)
		t.Errorf("AffectedStacks count = %d, want 3: %+v", len(affected), affected)
	}
}

func TestFindOnPathWindowsPrefersCmdOverExtensionlessUnixScript(t *testing.T) {
	binDir := t.TempDir()
	// Maven ships both "mvn" (Unix shell script) and "mvn.cmd" side by side.
	writeFixtureFile(t, filepath.Join(binDir, "mvn"), "#!/bin/sh\n")
	writeFixtureFile(t, filepath.Join(binDir, "mvn.cmd"), "@echo off\n")

	env := map[string]string{
		"Path":    binDir,
		"PATHEXT": ".COM;.EXE;.BAT;.CMD",
	}
	got, ok := FindOnPath("mvn", env, true)
	if !ok {
		t.Fatal("expected FindOnPath to resolve mvn.cmd")
	}
	if !strings.HasSuffix(strings.ToLower(got), "mvn.cmd") {
		t.Errorf("Windows FindOnPath(\"mvn\") = %q, want mvn.cmd (must not return bare Unix script)", got)
	}
}

func TestGradleIncludeWithSeveralModules(t *testing.T) {
	for name, settings := range map[string]string{
		"one line":   "include 'a', 'b', 'nested:c'\n",
		"many lines": "include 'a',\n        'b',\n        ':nested:c'\n",
		"kotlin":     "rootProject.name = \"x\"\ninclude(\n    \"a\",\n    \"b\",\n    \":nested:c\"\n)\n",
		"separate":   "include 'a'\ninclude ':b' // , 'old'\ninclude(':nested:c')\n",
		"comments":   "/* include 'old' */\n// include 'old'\ninclude 'a', 'b', 'nested:c'\nincludeBuild 'old'\n",
	} {
		root := t.TempDir()
		writeFixtureFile(t, filepath.Join(root, "settings.gradle"), settings)
		for _, dir := range []string{"a", "b", "nested/c", "old"} {
			writeFixtureFile(t, filepath.Join(root, dir, "build.gradle"), "plugins { id 'java' }\n")
		}
		repo, err := Detect(root)
		if err != nil {
			t.Fatal(err)
		}
		var modules []string
		for _, m := range repo.Stacks[0].Modules {
			modules = append(modules, m.RelPath)
		}
		if got := strings.Join(modules, ","); got != "a,b,nested/c" {
			t.Errorf("%s: modules %q", name, got)
		}
		if len(repo.Stacks) != 2 || repo.Stacks[1].RelRoot != "old" { // the build that is not included
			t.Errorf("%s: expected one build plus the one that is not included, got %+v", name, repo.Stacks)
		}
	}
}

func TestSpringBootGeneration(t *testing.T) {
	const web = "<dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies>"
	parent := func(version string) string {
		return "<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>" +
			version + "</version></parent><artifactId>a</artifactId>" + web + "</project>"
	}
	bom := "<project><artifactId>a</artifactId><properties><boot.version>3.4.1</boot.version></properties><dependencyManagement><dependencies><dependency>" +
		"<groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId><version>${boot.version}</version><type>pom</type><scope>import</scope>" +
		"</dependency></dependencies></dependencyManagement>" + web + "</project>"
	for name, tc := range map[string]struct {
		file, content string
		jakarta, old  bool
	}{
		"parent 3":        {"pom.xml", parent("3.3.0"), true, false},
		"parent 4":        {"pom.xml", parent("4.0.0"), true, false},
		"parent 2":        {"pom.xml", parent("2.7.18"), false, true},
		"imported BOM":    {"pom.xml", bom, true, false},
		"unknown version": {"pom.xml", "<project><artifactId>a</artifactId>" + web + "</project>", false, false},
		"gradle plugin 3": {"build.gradle", "plugins { id 'org.springframework.boot' version '3.2.1' }\n", true, false},
		"kotlin plugin 2": {"build.gradle.kts", "plugins { id(\"org.springframework.boot\") version \"2.7.18\" }\n", false, true},
	} {
		root := t.TempDir()
		writeFixtureFile(t, filepath.Join(root, tc.file), tc.content)
		repo, err := Detect(root)
		if err != nil || len(repo.Stacks) != 1 {
			t.Fatalf("%s: %+v, %v", name, repo, err)
		}
		st := repo.Stacks[0]
		if !st.HasFramework("spring-boot") || st.HasFramework("jakarta") != tc.jakarta || st.HasFramework("spring-boot-2") != tc.old {
			t.Errorf("%s: frameworks %v", name, st.Frameworks)
		}
	}
}
