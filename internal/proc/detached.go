package proc

import (
	"errors"
	"strings"
)

// StartDetached starts command in dir and returns without waiting for it. The child outlives this
// process and gets none of its streams, so an agent waiting for a hook to close them is not held up.
func StartDetached(command []string, dir string) error {
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return errors.New("proc: empty command")
	}
	return startDetached(command, dir)
}
