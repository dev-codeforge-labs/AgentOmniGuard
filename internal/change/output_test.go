package change

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
)

func TestOnlyBuildOutputIsExcluded(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{
		"Cargo.toml", "go/go.mod", "npm/package.json", "net/App/App.csproj", "gradle/build.gradle",
		"py/pyproject.toml", "eclipse/.classpath", "maven/pom.xml",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for rel, want := range map[string]bool{
		"src/bin/tool.rs":                               false,
		"src/bin/multi/main.rs":                         false,
		"go/internal/build/plan.go":                     false,
		"go/build/ci.go":                                false,
		"npm/bin/cli.js":                                false,
		"npm/src/build/graph.ts":                        false,
		"maven/src/main/java/com/acme/build/Plan.java":  false,
		"gradle/src/main/java/com/acme/build/Plan.java": false,
		"build.py":                               false,
		"npm/build/static/main.js":               true,
		"net/App/bin/x64/App.cs":                 true,
		"net/bin/Debug/net8.0/App.cs":            true,
		"gradle/build/generated/sources/A.java":  true,
		"gradle/bin/main/application.yml":        true,
		"py/build/lib/pkg/mod.py":                true,
		"eclipse/bin/com/acme/config.properties": true,
		"net/App/obj/Debug/App.g.cs":             true,
		"target/debug/build/x/out.rs":            true,
		"npm/node_modules/lib/bin/cli.js":        true,
	} {
		if got := IsExcluded(root, config.Default().Exclude, rel); got != want {
			t.Errorf("%s: excluded = %v, want %v", rel, got, want)
		}
	}
}
