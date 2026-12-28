package relpath

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWithin(t *testing.T) {
	root := t.TempDir()
	for _, c := range []struct {
		name, want string
		ok         bool
	}{
		{"src/a.go", "src/a.go", true},
		{"..data/a.go", "..data/a.go", true}, // an ordinary name, as Kubernetes uses
		{"../other/a.go", "", false},
		{".", "", false},
	} {
		got, ok := Within(root, filepath.Join(root, filepath.FromSlash(c.name)))
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %q, %v", c.name, got, ok)
		}
	}
}

func TestJoinAndInStackAreInverse(t *testing.T) {
	for _, c := range []struct{ stack, file, joined string }{
		{"", "a.py", "a.py"},
		{".", "./a.py", "a.py"},
		{"svc", "a.py", "svc/a.py"},
		{"api", "api/main.py", "api/api/main.py"}, // a package named like its project
		{`apps\web`, `src\a.ts`, "apps/web/src/a.ts"},
	} {
		if got := Join(c.stack, c.file); got != c.joined {
			t.Errorf("Join(%q, %q) = %q, want %q", c.stack, c.file, got, c.joined)
		}
		if got, want := InStack(c.stack, c.joined), Join("", c.file); got != want {
			t.Errorf("InStack(%q, %q) = %q, want %q", c.stack, c.joined, got, want)
		}
	}
}

func TestFromTool(t *testing.T) {
	root := t.TempDir()
	abs := filepath.Join(root, "svc")
	for raw, want := range map[string]string{
		filepath.Join(abs, "src", "a.cs"):  "svc/src/a.cs",
		filepath.Join(root, "lib", "b.cs"): "lib/b.cs", // another project of the repository
		"src/a.cs":                         "svc/src/a.cs",
		" ./src/a.cs ":                     "svc/src/a.cs",
		"svc/a.cs":                         "svc/svc/a.cs",
		"/elsewhere/c.cs":                  "/elsewhere/c.cs",
	} {
		if got := FromTool(raw, abs, "svc"); got != want {
			t.Errorf("FromTool(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := FromTool("/C:/repo/src/A.java", "C:/repo", ""); filepath.Separator == '\\' && got != "src/A.java" {
		t.Errorf("Maven path: got %q", got)
	}
}

// TestProjectBehindASymbolicLink: on macOS /var is a link, and tools print /private/var.
func TestProjectBehindASymbolicLink(t *testing.T) {
	real := Real(t.TempDir())
	if err := os.MkdirAll(filepath.Join(real, "svc"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	// The agent may name an edited file by either path, also when it no longer exists.
	for _, c := range [][2]string{{link, real}, {real, link}, {link, link}} {
		if got, ok := Within(c[0], filepath.Join(c[1], "svc", "a.go")); !ok || got != "svc/a.go" {
			t.Errorf("Within(%q, %q) = %q, %v", c[0], c[1], got, ok)
		}
	}
	if got, ok := Within(link, filepath.Join(filepath.Dir(real), "other.go")); ok {
		t.Errorf("a file outside the project was named %q", got)
	}
	for raw, want := range map[string]string{
		filepath.Join(real, "svc", "a.go"): "svc/a.go",
		filepath.Join(link, "svc", "a.go"): "svc/a.go",
		filepath.Join(real, "lib", "b.go"): "lib/b.go", // another project of the repository
	} {
		if got := FromTool(raw, filepath.Join(link, "svc"), "svc"); got != want {
			t.Errorf("FromTool(%q) = %q, want %q", raw, got, want)
		}
	}
}
