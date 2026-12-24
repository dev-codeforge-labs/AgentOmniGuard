package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPathsEnsureLayoutAndSelfIgnore(t *testing.T) {
	root := t.TempDir()
	paths := NewPaths(root)

	if err := paths.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout() error = %v", err)
	}
	// Idempotent second call.
	if err := paths.EnsureLayout(); err != nil {
		t.Fatalf("second EnsureLayout() error = %v", err)
	}

	for _, dir := range []string{
		paths.StateDir(),
		paths.CacheDir(),
		paths.BaselineFindingsCacheDir(),
		paths.TmpDir(),
		paths.SessionsDir(),
		paths.ReportsDir(),
		paths.HandoffDir(),
		paths.LogsDir(),
	} {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			t.Errorf("expected directory %s to exist, err=%v", dir, err)
		}
	}

	gi, err := os.ReadFile(paths.GitignoreFile())
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	if strings.TrimSpace(string(gi)) != "*" {
		t.Errorf(".gitignore = %q, want %q", string(gi), "*\n")
	}
}

func TestPathsIsDisabled(t *testing.T) {
	root := t.TempDir()
	paths := NewPaths(root)

	if paths.IsDisabled(map[string]string{}) {
		t.Fatal("expected enabled by default")
	}
	if !paths.IsDisabled(map[string]string{DisableEnvVar: "1"}) {
		t.Fatal("expected disabled when env var is 1")
	}
	if paths.IsDisabled(map[string]string{DisableEnvVar: "0"}) {
		t.Fatal("expected enabled when env var is 0")
	}

	if err := paths.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout: %v", err)
	}
	if err := os.WriteFile(paths.DisabledMarkerFile(), nil, 0o644); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	if !paths.IsDisabled(map[string]string{}) {
		t.Fatal("expected disabled when marker file exists")
	}
}

func TestSanitizeSessionIDPreventsTraversal(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "manual"},
		{"   ", "manual"},
		{"abc-123_XYZ", "abc-123_XYZ"},
		{"../../etc/passwd", "______etc_passwd"},
		{"a.b/c\\d", "a_b_c_d"},
	}
	for _, tc := range cases {
		if got := SanitizeSessionID(tc.in); got != tc.want {
			t.Errorf("SanitizeSessionID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	root := t.TempDir()
	paths := NewPaths(root)
	sessionDir := paths.SessionDir("../../escape")
	rel, err := filepath.Rel(paths.SessionsDir(), sessionDir)
	if err != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("session dir escaped sessions root: %s (rel=%s, err=%v)", sessionDir, rel, err)
	}
}

func TestOpenLoggerWritesToFile(t *testing.T) {
	root := t.TempDir()
	paths := NewPaths(root)
	if err := paths.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout: %v", err)
	}
	logger, err := OpenLogger(paths, true)
	if err != nil {
		t.Fatalf("OpenLogger: %v", err)
	}
	logger.Info("hello hook", "agent", "claude")
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	data, err := os.ReadFile(paths.LogFile())
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(data), "hello hook") {
		t.Errorf("expected log file to contain message, got %q", string(data))
	}
}
