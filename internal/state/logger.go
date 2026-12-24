package state

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
)

const (
	maxLogBytes = 2 * 1024 * 1024 // 2 MB per file
	maxBackups  = 5
)

// Logger is a rotating file-only logger. In hook mode nothing may ever be
// written to stdout/stderr by diagnostics.
type Logger struct {
	*slog.Logger
	closer io.Closer
}

// Close flushes and closes the underlying log file, if any.
func (l *Logger) Close() error {
	if l == nil || l.closer == nil {
		return nil
	}
	return l.closer.Close()
}

// DiscardLogger returns a logger that drops all output (used before a project
// root is known or when file logging cannot be initialized).
func DiscardLogger() *Logger {
	return &Logger{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// OpenLogger opens the rotating log file at paths.LogFile(). Never writes to
// stdout or stderr; on I/O failure returns a discard logger alongside the error.
func OpenLogger(paths Paths, verbose bool) (*Logger, error) {
	rw, err := newRotatingWriter(paths.LogFile(), maxLogBytes, maxBackups)
	if err != nil {
		return DiscardLogger(), err
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	handler := slog.NewTextHandler(rw, &slog.HandlerOptions{Level: level})
	return &Logger{
		Logger: slog.New(handler),
		closer: rw,
	}, nil
}

type rotatingWriter struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	backups int
	file    *os.File
	size    int64
}

func newRotatingWriter(path string, maxSize int64, backups int) (*rotatingWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	return &rotatingWriter{
		path:    path,
		maxSize: maxSize,
		backups: backups,
		file:    f,
		size:    size,
	}, nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size+int64(len(p)) > w.maxSize {
		_ = w.rotate()
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) rotate() error {
	if w.file != nil {
		_ = w.file.Close()
	}
	for i := w.backups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		dst := fmt.Sprintf("%s.%d", w.path, i+1)
		_ = os.Rename(src, dst)
	}
	_ = os.Rename(w.path, w.path+".1")
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	return nil
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
