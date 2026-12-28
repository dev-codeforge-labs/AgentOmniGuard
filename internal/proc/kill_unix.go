//go:build !windows

package proc

import (
	"os"
	"os/exec"
	"syscall"
)

type processTreeHandle struct{}

// newCommand prepares command to run in its own process group.
func newCommand(command []string) *exec.Cmd {
	cmd := exec.Command(command[0], command[1:]...)
	configureProcessTree(cmd)
	return cmd
}

func configureProcessTree(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func attachProcessTree(_ *exec.Cmd) *processTreeHandle {
	return &processTreeHandle{}
}

func (*processTreeHandle) kill(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Negative PID targets the entire process group created by Setpgid.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}

func (*processTreeHandle) close() {}

func isProcessAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
