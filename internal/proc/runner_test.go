package proc

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// TestHelperProcess is invoked as a child subprocess by runner tests (standard Go idiom).
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("AOG_PROC_TEST_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "utf8_and_env":
		fmt.Printf("utf8=áéíóúñ-日本語 disabled=%s\n", os.Getenv(state.DisableEnvVar))
		os.Exit(0)
	case "exit_code":
		fmt.Fprintln(os.Stderr, "failing on stderr")
		os.Exit(7)
	case "big_output":
		// Emit 2000 bytes of A followed by TAIL_MARKER.
		fmt.Print(strings.Repeat("A", 2000))
		fmt.Print("TAIL_MARKER")
		os.Exit(0)
	case "spawn_grandchild":
		pidFile := os.Getenv("AOG_GRANDCHILD_PID_FILE")
		child := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		child.Env = append(os.Environ(), "AOG_PROC_TEST_MODE=sleep_forever")
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0o644)
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "leave_daemon":
		child := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		child.Env = append(os.Environ(), "AOG_PROC_TEST_MODE=sleep_forever")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Println("build finished")
		code, _ := strconv.Atoi(os.Getenv("AOG_PROC_TEST_EXIT"))
		os.Exit(code)
	case "sleep_forever":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

func TestOSRunnerUTF8AndRecursionGuard(t *testing.T) {
	runner := NewRunner()
	logPath := filepath.Join(t.TempDir(), "build.log")

	res, err := runner.Run(context.Background(), Request{
		Command: []string{os.Args[0], "-test.run=^TestHelperProcess$"},
		Env:     map[string]string{"AOG_PROC_TEST_MODE": "utf8_and_env"},
		Timeout: 10 * time.Second,
		LogFile: logPath,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0 (output=%q)", res.ExitCode, res.Output)
	}
	if !strings.Contains(res.Output, "utf8=áéíóúñ-日本語") {
		t.Errorf("UTF-8 output corrupted: %q", res.Output)
	}
	if !strings.Contains(res.Output, "disabled=1") {
		t.Errorf("expected AGENTOMNIGUARD_DISABLED=1 in child env, got %q", res.Output)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(logBytes), "disabled=1") {
		t.Errorf("expected log file mirrored, err=%v content=%q", err, string(logBytes))
	}
}

func TestOSRunnerExitCodeAndTailTruncation(t *testing.T) {
	runner := NewRunner()

	res, err := runner.Run(context.Background(), Request{
		Command: []string{os.Args[0], "-test.run=^TestHelperProcess$"},
		Env:     map[string]string{"AOG_PROC_TEST_MODE": "exit_code"},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 7 || !strings.Contains(res.Output, "failing on stderr") {
		t.Errorf("got exit=%d output=%q, want 7 + stderr text", res.ExitCode, res.Output)
	}

	res2, err := runner.Run(context.Background(), Request{
		Command:        []string{os.Args[0], "-test.run=^TestHelperProcess$"},
		Env:            map[string]string{"AOG_PROC_TEST_MODE": "big_output"},
		Timeout:        10 * time.Second,
		MaxOutputBytes: 128,
	})
	if err != nil {
		t.Fatalf("Run big_output: %v", err)
	}
	if !res2.Truncated {
		t.Error("expected Truncated=true")
	}
	if len(res2.Output) > 128 || !strings.Contains(res2.Output, "TAIL_MARKER") {
		t.Errorf("expected tail preserved within 128 bytes, got len=%d output=%q", len(res2.Output), res2.Output)
	}
}

func TestOSRunnerTimeoutKillsProcessTree(t *testing.T) {
	runner := NewRunner()
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")

	res, err := runner.Run(context.Background(), Request{
		Command: []string{os.Args[0], "-test.run=^TestHelperProcess$"},
		Env: map[string]string{
			"AOG_PROC_TEST_MODE":      "spawn_grandchild",
			"AOG_GRANDCHILD_PID_FILE": pidFile,
		},
		Timeout: 1200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Skipf("grandchild did not finish writing pid file before timeout: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("invalid grandchild pid %q: %v", string(raw), err)
	}

	// Give OS a brief moment to reap the killed grandchild, then verify it is no longer alive.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && isProcessAlive(pid) {
		time.Sleep(50 * time.Millisecond)
	}
	if isProcessAlive(pid) {
		t.Fatalf("grandchild process %d survived process-tree kill", pid)
	}
}

// TestDaemonHoldingTheOutputDoesNotBlock: a build tool may leave a daemon that inherited its output.
func TestDaemonHoldingTheOutputDoesNotBlock(t *testing.T) {
	for _, code := range []int{0, 3} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()
			res, err := NewRunner().Run(context.Background(), Request{
				Command: []string{os.Args[0], "-test.run=^TestHelperProcess$"},
				Env:     map[string]string{"AOG_PROC_TEST_MODE": "leave_daemon", "AOG_PROC_TEST_EXIT": strconv.Itoa(code)},
				Timeout: 20 * time.Second,
			})
			if err != nil || res.TimedOut || res.ExitCode != code || !strings.Contains(res.Output, "build finished") {
				t.Errorf("got %+v, %v", res, err)
			}
		})
	}
}

func TestSplitStderrKeepsOutputClean(t *testing.T) {
	res, err := NewRunner().Run(context.Background(), Request{Command: []string{"go", "tool", "no-such-tool"}, SplitStderr: true})
	if err != nil || res.Output != "" || !strings.Contains(res.Stderr, "no-such-tool") {
		t.Errorf("got %+v, %v", res, err)
	}
}
