package proc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/safe"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// DefaultMaxOutputBytes caps captured stdout+stderr (tail preserved on overflow).
const DefaultMaxOutputBytes = 4 * 1024 * 1024

// outputGrace is how long the output is still read once the command itself has ended. A daemon it
// left running (Gradle, MSBuild) may have inherited the output and would keep it open for hours.
const outputGrace = 3 * time.Second

// Request configures one child process invocation.
type Request struct {
	Command        []string          // executable followed by arguments; never passed through a shell string
	Dir            string            // explicit working directory
	Env            map[string]string // extra or overriding env vars (AGENTOMNIGUARD_DISABLED=1 is always set)
	Stdin          io.Reader         // optional stdin
	Timeout        time.Duration     // hard timeout; <= 0 uses ctx deadline only
	MaxOutputBytes int               // <= 0 defaults to DefaultMaxOutputBytes
	LogFile        string            // optional path to mirror full raw output for humans
	SplitStderr    bool              // keep stderr out of Output, for output that is parsed or used as content
}

// Result captures the outcome of running a child process.
type Result struct {
	ExitCode  int
	Output    string // merged stdout+stderr in emission order (UTF-8); only stdout with SplitStderr
	Stderr    string // only with SplitStderr
	Truncated bool   // true when output exceeded MaxOutputBytes and the head was dropped
	TimedOut  bool
	Elapsed   time.Duration
}

// Runner executes external commands safely across OSes.
type Runner interface {
	Run(ctx context.Context, req Request) (Result, error)
}

// OSRunner is the real OS-backed Runner implementation.
type OSRunner struct{}

// NewRunner returns the default OSRunner.
func NewRunner() OSRunner { return OSRunner{} }

// Run executes req.Command with merged UTF-8 output, bounded tail buffer,
// AGENTOMNIGUARD_DISABLED=1 recursion guard, and full process-tree kill on timeout/cancel.
func (OSRunner) Run(ctx context.Context, req Request) (Result, error) {
	if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
		return Result{}, errors.New("proc: empty command")
	}
	maxBytes := req.MaxOutputBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxOutputBytes
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	cmd := newCommand(req.Command)
	if req.Dir != "" {
		cmd.Dir = req.Dir
	}
	cmd.Env = buildEnv(req.Env)
	cmd.Stdin = req.Stdin
	cmd.WaitDelay = outputGrace

	buf := newTailBuffer(maxBytes)
	var writers []io.Writer
	writers = append(writers, buf)

	var logFile *os.File
	if req.LogFile != "" {
		if f, err := os.OpenFile(req.LogFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644); err == nil {
			logFile = f
			defer func() { _ = logFile.Close() }()
			writers = append(writers, logFile)
		}
	}

	merged := &syncWriter{w: io.MultiWriter(writers...)}
	cmd.Stdout = merged
	cmd.Stderr = merged
	errBuf := newTailBuffer(maxBytes)
	if req.SplitStderr {
		cmd.Stderr = errBuf
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return Result{Elapsed: time.Since(start)}, fmt.Errorf("start %q: %w", req.Command[0], err)
	}
	tree := attachProcessTree(cmd)
	defer tree.close()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- safe.Do(cmd.Wait)
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded) || req.Timeout > 0
		tree.kill(cmd)
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
		}
	}

	elapsed := time.Since(start)
	exitCode := 0
	if waitErr != nil && !errors.Is(waitErr, exec.ErrWaitDelay) { // ErrWaitDelay: it ended well, see outputGrace
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	if timedOut && exitCode == 0 {
		exitCode = -1
	}

	return Result{
		ExitCode:  exitCode,
		Output:    buf.String(),
		Stderr:    errBuf.String(),
		Truncated: buf.Truncated(),
		TimedOut:  timedOut,
		Elapsed:   elapsed,
	}, nil
}

func buildEnv(overrides map[string]string) []string {
	merged := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			merged[k] = v
		}
	}
	for k, v := range overrides {
		merged[k] = v
	}
	// Always prevent child builds or consultations from re-entering AgentOmniGuard.
	merged[state.DisableEnvVar] = "1"

	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	return out
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// tailBuffer keeps at most maxBytes of the most recent written bytes.
type tailBuffer struct {
	mu        sync.Mutex
	maxBytes  int
	data      []byte
	truncated bool
}

func newTailBuffer(maxBytes int) *tailBuffer {
	return &tailBuffer{maxBytes: maxBytes}
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if n >= b.maxBytes {
		b.data = append(b.data[:0], p[n-b.maxBytes:]...)
		b.truncated = true
		return n, nil
	}
	b.data = append(b.data, p...)
	if len(b.data) > b.maxBytes {
		excess := len(b.data) - b.maxBytes
		copy(b.data, b.data[excess:])
		b.data = b.data[:b.maxBytes]
		b.truncated = true
	}
	return n, nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data)
}

func (b *tailBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
