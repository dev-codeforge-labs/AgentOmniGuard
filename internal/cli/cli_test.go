package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISmokeHelpAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"--version"}, IO{Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || !strings.Contains(stdout.String(), "AgentOmniGuard") {
		t.Fatalf("--version code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	commands := []string{
		"hook", "check", "install", "uninstall", "doctor",
		"warmup", "capture", "handoff", "rules", "state", "baseline",
	}
	for _, cmd := range commands {
		stdout.Reset()
		stderr.Reset()
		code = Run([]string{cmd, "--help"}, IO{Stdout: &stdout, Stderr: &stderr})
		if code != ExitOK {
			t.Errorf("%s --help exited %d (stderr=%q)", cmd, code, stderr.String())
		}
	}
}

func TestFailOpenCatchesPanics(t *testing.T) {
	got := FailOpen(nil, func() int {
		panic("boom")
	}, func() int {
		return 0
	})
	if got != 0 {
		t.Fatalf("FailOpen returned %d, want 0", got)
	}
}

func TestHookRecursionGuardAndGeminiPass(t *testing.T) {
	root := t.TempDir()

	// Recursion guard: AGENTOMNIGUARD_DISABLED=1 exits 0 with empty stdout and creates nothing.
	var stdout, stderr bytes.Buffer
	code := Run([]string{"hook", "--agent", "gemini"}, IO{
		Stdin:  strings.NewReader(`{"hook_event_name":"AfterTool"}`),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{"AGENTOMNIGUARD_DISABLED": "1"},
		Cwd:    root,
	})
	if code != 0 || stdout.String() != "" {
		t.Fatalf("disabled hook: code=%d stdout=%q", code, stdout.String())
	}
	if _, err := os.Stat(filepath.Join(root, ".agentomniguard")); !os.IsNotExist(err) {
		t.Fatal("disabled hook should not create .agentomniguard/")
	}

	// Normal Gemini hook: returns "{}\n" and exit 0.
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "gemini"}, IO{
		Stdin:  strings.NewReader(`{"hook_event_name":"AfterTool","session_id":"s1","tool_name":"write_file","tool_input":{"file_path":"a.go"}}`),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{},
		Cwd:    root,
	})
	if code != 0 || stdout.String() != "{}\n" || stderr.String() != "" {
		t.Fatalf("gemini hook: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Malformed payload with known agent fails open with exit 0 + systemMessage.
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "claude"}, IO{
		Stdin:  strings.NewReader("not json"),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{},
		Cwd:    root,
	})
	if code != 0 || !strings.Contains(stdout.String(), "AgentOmniGuard internal error") {
		t.Fatalf("malformed payload fail-open: code=%d stdout=%q", code, stdout.String())
	}
}

func TestCaptureRedactsSecretsAndEmitsGeminiJSON(t *testing.T) {
	outDir := t.TempDir()
	raw := `{"hook_event_name":"AfterTool","tool_name":"replace"}`
	var stdout, stderr bytes.Buffer
	code := Run([]string{"capture", "--out", outDir}, IO{
		Stdin:  strings.NewReader(raw),
		Stdout: &stdout,
		Stderr: &stderr,
		Env: map[string]string{
			"GEMINI_PROJECT_DIR": "/proj",
			"GEMINI_API_KEY":     "super-secret-value",
			"UNRELATED_VAR":      "ignored",
		},
		Cwd: "/proj",
	})
	if code != ExitOK {
		t.Fatalf("capture exited %d (stderr=%q)", code, stderr.String())
	}
	if stdout.String() != "{}\n" {
		t.Errorf("capture Gemini stdout = %q, want {}\\n", stdout.String())
	}

	entries, err := os.ReadDir(outDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 capture files, got %d (err=%v)", len(entries), err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(outDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(e.Name(), ".payload.json") {
			if string(data) != raw {
				t.Errorf("payload mismatch: got %q, want %q", string(data), raw)
			}
		} else if strings.HasSuffix(e.Name(), ".meta.json") {
			var meta captureMeta
			if err := json.Unmarshal(data, &meta); err != nil {
				t.Fatalf("unmarshal meta: %v", err)
			}
			if meta.Env["GEMINI_API_KEY"] != "<redacted>" {
				t.Errorf("GEMINI_API_KEY not redacted: %+v", meta.Env)
			}
			if meta.Env["GEMINI_PROJECT_DIR"] != "/proj" {
				t.Errorf("GEMINI_PROJECT_DIR = %q, want /proj", meta.Env["GEMINI_PROJECT_DIR"])
			}
			if _, exists := meta.Env["UNRELATED_VAR"]; exists {
				t.Error("UNRELATED_VAR should not be captured")
			}
		}
	}
}
