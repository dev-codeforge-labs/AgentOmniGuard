package relpath

import (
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
