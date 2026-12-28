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

func TestHandoffDoesNotLeakConfiguredPasswords(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	cfg := config.Default()
	cfg.Handoff.MaxFileLines = 3

	touched := map[string]string{}
	for rel, content := range map[string]string{
		".env":            "DB_PASSWORD=Sup3rS3cretPw99\r\nPORT=8080\r\n",
		"application.yml": "spring:\n  datasource:\n    password: hunter\n    username: app\n",
		"key.txt":         "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQEF\nAASCBKcwggSjAg\n-----END PRIVATE KEY-----\n",
	} {
		abs := filepath.Join(root, rel)
		if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		touched[rel] = abs
	}
	transcript := filepath.Join(root, "transcript.jsonl")
	_ = os.WriteFile(transcript, []byte(`{"role":"assistant","content":"I exported DB_PASSWORD=Sup3rS3cretPw99 and retried"}`+"\n"), 0o644)

	if _, err := BuildAndWrite(Request{
		Paths: paths, Config: &cfg, SessionID: "s", Gate: model.GateEndOfTurn, TouchedFiles: touched, TranscriptPath: transcript,
		Blocking: []model.Finding{{RuleID: "X", Title: "t", File: ".env", Message: `password: "hunter"`}},
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "AI_HANDOFF_CONTEXT.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"Sup3rS3cretPw99", "hunter", "MIIEvQ", "kqhkiG9w"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("%q leaked into the handoff:\n%s", secret, data)
		}
	}
	for _, kept := range []string{"DB_PASSWORD=", "PORT=8080", "### Diagnosis"} {
		if !strings.Contains(string(data), kept) {
			t.Errorf("handoff lost %q:\n%s", kept, data)
		}
	}
}

func TestAntigravityTranscript(t *testing.T) {
	file := filepath.Join(t.TempDir(), "transcript_full.jsonl")
	lines := `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>do it</USER_REQUEST>"}
{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","tool_calls":[{"name":"edit_file"}]}
{"step_index":2,"source":"MODEL","type":"GENERIC","content":"Made 1 replacement"}
{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","content":"I replaced it."}
`
	if err := os.WriteFile(file, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := extractTranscriptExcerpts(file, 6); len(got) != 1 || got[0] != "I replaced it." {
		t.Errorf("got %q", got)
	}
}
