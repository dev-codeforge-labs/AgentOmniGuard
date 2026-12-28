package proc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBatchFileWithSpacesAndSpecialCharacters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my project (x86) & co")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "tool.cmd")
	body := "@echo off\r\n:next\r\nif \"%~1\"==\"\" exit /b 3\r\necho \"%~1\"\r\nshift\r\ngoto next\r\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	args := []string{"-p", "my dir/tsconfig app.json", "a&echo injected", "plain", "x (1)"}
	res, err := NewRunner().Run(context.Background(), Request{Command: append([]string{script}, args...), Dir: dir, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	want := `"` + strings.Join(args, "\"\n\"") + `"`
	if got := strings.TrimSpace(strings.ReplaceAll(res.Output, "\r", "")); got != want || res.ExitCode != 3 {
		t.Errorf("exit %d, output:\n%s\nwant exit 3 and:\n%s", res.ExitCode, got, want)
	}
}
