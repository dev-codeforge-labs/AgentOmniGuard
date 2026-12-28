package gate

import (
	"context"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/safe"
)

const (
	// maxCheckTime bounds one check of one file, so that a check that hangs does not use up the
	// minutes of the end-of-turn budget. Real files need well under a second.
	maxCheckTime = 20 * time.Second

	// processGrace lets a step that runs external programs stop them after its time is over:
	// leaving it earlier would orphan a Maven or a dotnet that is still being killed.
	processGrace = 10 * time.Second
)

// bounded returns what fn returns, or an error when fn panics or is still running once ctx has ended
// and grace has passed. Analyzers cannot be interrupted, so an abandoned fn ends on its own or with
// the process; it must not write to anything that its caller reads.
func bounded[T any](ctx context.Context, grace time.Duration, fn func() (T, error)) (T, error) {
	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		var out outcome
		out.err = safe.Do(func() (err error) {
			out.value, err = fn()
			return err
		})
		done <- out
	}()
	select {
	case out := <-done:
		return out.value, out.err
	case <-ctx.Done():
	}
	var late <-chan time.Time
	if grace > 0 {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		late = timer.C
	} else {
		ready := make(chan time.Time)
		close(ready)
		late = ready
	}
	select {
	case out := <-done:
		return out.value, out.err
	case <-late:
		var none T
		return none, ctx.Err()
	}
}
