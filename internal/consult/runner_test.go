package consult

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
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

// "antigravity" on the PATH is the editor: starting it would open a window instead of answering.
func TestAntigravityIsNotConsultedByDefault(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"antigravity", "antigravity.exe"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.ConsultConfig{Enabled: true, Order: []string{"antigravity"}}
	env := map[string]string{"PATH": dir, "PATHEXT": ".EXE"}
	if c, ok := SelectAgent(model.AgentClaude, cfg, env, IsWindows()); ok {
		t.Errorf("selected %+v", c)
	}
	cfg.Commands = map[string]string{"antigravity": "my-wrapper --ask"}
	if c, ok := SelectAgent(model.AgentClaude, cfg, env, IsWindows()); !ok || c.Command[0] != "my-wrapper" {
		t.Errorf("the configured command was not used: %+v", c)
	}
}
