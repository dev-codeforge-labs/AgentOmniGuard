//go:build windows

package proc

import (
	"os/exec"
	"syscall"
)

const (
	createNoWindow         = 0x08000000 // its own invisible console, which the CLIs it runs inherit
	createBreakawayFromJob = 0x01000000 // agents may run hooks in a job that is killed when they end
)

func startDetached(command []string, dir string) error {
	var err error
	for _, extra := range []uint32{createBreakawayFromJob, 0} { // not every job allows leaving it
		cmd := exec.Command(command[0], command[1:]...)
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow | extra,
		}
		if err = cmd.Start(); err == nil {
			return cmd.Process.Release()
		}
	}
	return err
}
