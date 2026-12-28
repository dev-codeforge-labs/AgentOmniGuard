package consult

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

type answering struct{}

func (answering) Run(context.Context, proc.Request) (proc.Result, error) {
	return proc.Result{Output: "### Solution"}, nil
}

func TestOnlyALiveConsultationBlocksAnother(t *testing.T) {
	paths := state.NewPaths(t.TempDir())
	lock := filepath.Join(paths.SessionDir("s"), "consult.lock")
	if err := os.MkdirAll(filepath.Dir(lock), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	run := func() error {
		_, err := RunSync(context.Background(), answering{}, paths, "s", Candidate{Command: []string{"x"}}, "help", time.Minute)
		return err
	}
	if err := run(); !errors.Is(err, ErrInFlight) {
		t.Fatalf("a second consultation started: %v", err)
	}
	// The process that held it was killed long ago.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatalf("an abandoned lock still blocks: %v", err)
	}
}
