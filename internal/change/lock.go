package change

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultLockTimeout matches spec §19 (2 s).
const DefaultLockTimeout = 2 * time.Second

var (
	inProcessLocksMu sync.Mutex
	inProcessLocks   = make(map[string]*sync.Mutex)
)

func getInProcessMutex(path string) *sync.Mutex {
	clean := filepath.Clean(path)
	inProcessLocksMu.Lock()
	defer inProcessLocksMu.Unlock()
	m, ok := inProcessLocks[clean]
	if !ok {
		m = &sync.Mutex{}
		inProcessLocks[clean] = m
	}
	return m
}

// SessionLock holds both an in-process mutex and an OS-level advisory file lock.
type SessionLock struct {
	mu   *sync.Mutex
	file *os.File
}

// AcquireLock locks lockPath (creating parent directories if needed) across both
// goroutines in the same process and parallel OS hook processes, up to timeout.
func AcquireLock(lockPath string, timeout time.Duration) (*SessionLock, error) {
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, fmt.Errorf("create lock dir: %w", err)
	}

	deadline := time.Now().Add(timeout)
	mu := getInProcessMutex(lockPath)
	if !tryLockMutexUntil(mu, deadline) {
		return nil, fmt.Errorf("timed out waiting for in-process lock %s", lockPath)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		mu.Unlock()
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}

	for {
		if tryOSLock(f) {
			return &SessionLock{mu: mu, file: f}, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			mu.Unlock()
			return nil, fmt.Errorf("timed out acquiring OS file lock %s after %s", lockPath, timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Release frees the OS file lock and in-process mutex.
func (l *SessionLock) Release() {
	if l == nil {
		return
	}
	if l.file != nil {
		_ = osUnlock(l.file)
		_ = l.file.Close()
		l.file = nil
	}
	if l.mu != nil {
		l.mu.Unlock()
		l.mu = nil
	}
}

func tryLockMutexUntil(mu *sync.Mutex, deadline time.Time) bool {
	for {
		if mu.TryLock() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}
