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
