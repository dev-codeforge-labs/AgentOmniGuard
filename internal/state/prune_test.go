package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneDeletesOnlyWhatIsOlderThanTheRetention(t *testing.T) {
	paths := NewPaths(t.TempDir())
	if err := paths.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	add := func(age time.Duration, file string) string {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		when := now.Add(-age)
		if err := os.Chtimes(file, when, when); err != nil {
			t.Fatal(err)
		}
		if dir := filepath.Dir(file); filepath.Dir(dir) == paths.SessionsDir() {
			_ = os.Chtimes(dir, when, when)
		}
		return file
	}
	const day = 24 * time.Hour
	old := []string{
		add(10*day, filepath.Join(paths.SessionDir("old"), "history.jsonl")),
		add(10*day, filepath.Join(paths.ReportsDir(), "2020-end-of-turn.md")),
		add(10*day, filepath.Join(paths.HandoffDir(), "HANDOFF-old.md")),
	}
	kept := []string{
		add(10*day, filepath.Join(paths.SessionDir("current"), "history.jsonl")),
		add(2*day, filepath.Join(paths.SessionDir("recent"), "history.jsonl")),
		add(10*day, filepath.Join(paths.ReportsDir(), "last-report.md")),
		add(2*day, filepath.Join(paths.ReportsDir(), "2021-end-of-turn.md")),
	}
	Prune(paths, "current", 7, now)
	for _, f := range old {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s was not deleted", f)
		}
	}
	for _, f := range kept {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s was deleted", f)
		}
	}

	again := add(10*day, filepath.Join(paths.SessionDir("old"), "history.jsonl"))
	Prune(paths, "current", 7, now.Add(time.Hour))
	if _, err := os.Stat(again); err != nil {
		t.Error("it should look for old files only once a day")
	}
}
