// Package safe keeps a panic inside the work that caused it. A panic in a goroutine is out of reach
// of cli.FailOpen: it would end the process with exit code 2, which Claude Code reads as BLOCK.
package safe

import (
	"errors"
	"fmt"
)

// ErrPanic is wrapped by the error that Do returns for a panic.
var ErrPanic = errors.New("internal error")

// Do runs fn and returns its error, or one that describes its panic.
func Do(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrPanic, r)
		}
	}()
	return fn()
}
