package handoff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func TestBuildHandoffRedactsSecretsAndPicksUpSolutionOnce(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	cfg := config.Default()

	src := filepath.Join(root, "service.go")
	_ = os.WriteFile(src, []byte("package svc\nconst key = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644)

	transcript := filepath.Join(root, "transcript.jsonl")
	_ = os.WriteFile(transcript, []byte(`{"role":"assistant","content":"Tried using token ghp_123456789012345678901234567890123456"}`+"\n"), 0o644)

	now := time.Now().UTC()
	outPath, err := BuildAndWrite(Request{
		Paths:          paths,
		Config:         &cfg,
		SessionID:      "sess-123456789",
		AgentName:      "Claude Code",
		Gate:           model.GateEndOfTurn,
		Detector:       "repeat",
		Attempts:       4,
		TouchedFiles:   map[string]string{"service.go": src},
		TranscriptPath: transcript,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("BuildAndWrite: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(text, "ghp_123456") {
		t.Fatalf("secrets were not redacted in handoff:\n%s", text)
	}
	if !strings.Contains(text, "<redacted:") || !strings.Contains(text, "### Diagnosis") {
		t.Errorf("handoff missing redaction tag or Request section:\n%s", text)
	}

	// Solution pickup injects exactly once
	solFile := filepath.Join(root, "AI_SOLUTION.md")
	_ = os.WriteFile(solFile, []byte("### Diagnosis\nUse prepared statement.\n"), 0o644)
	sol, ok := PickupSolution(paths, "sess-123456789", now.Add(-time.Second))
	if !ok || !strings.Contains(sol, "prepared statement") {
		t.Fatalf("expected solution pickup, got ok=%v sol=%q", ok, sol)
	}
	if _, ok2 := PickupSolution(paths, "sess-123456789", now.Add(-time.Second)); ok2 {
		t.Fatal("solution must be consumed only once")
	}
}
