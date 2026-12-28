package change

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

// IsExcluded reports whether relPath matches a configured exclusion or is build output.
func IsExcluded(root string, globs []string, relPath string) bool {
	return MatchesAnyGlob(globs, relPath) || InBuildOutput(root, relPath)
}

// InBuildOutput reports whether relPath is inside a bin or build folder that a build tool writes.
// Both names are common for source code too (src/bin in Rust, bin in npm packages, a package named
// build), so what tells them apart is the file next to the folder, not its name.
func InBuildOutput(root, relPath string) bool {
	parts := strings.Split(strings.TrimPrefix(relpath.Slash(relPath), "./"), "/")
	for i, name := range parts[:len(parts)-1] {
		inside := strings.ToLower(parts[i+1])
		parent := filepath.Join(root, filepath.FromSlash(strings.Join(parts[:i], "/")))
		switch strings.ToLower(name) {
		case "bin":
			if inside == "debug" || inside == "release" || hasSibling(parent, ".csproj", ".fsproj", ".vbproj", ".classpath") {
				return true
			}
			// Where Eclipse and VS Code compile Gradle projects.
			if slices.Contains([]string{"main", "test", "default"}, inside) && hasSibling(parent, "build.gradle", "build.gradle.kts") {
				return true
			}
		case "build":
			if hasSibling(parent, "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
				"package.json", "pyproject.toml", "setup.py", "CMakeLists.txt", "meson.build") {
				return true
			}
		}
	}
	return false
}

// hasSibling reports whether dir has a file with one of the names, or with one of the extensions.
func hasSibling(dir string, suffixes ...string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		for _, suffix := range suffixes {
			if !e.IsDir() && (e.Name() == suffix || suffix[0] == '.' && strings.HasSuffix(e.Name(), suffix)) {
				return true
			}
		}
	}
	return false
}
