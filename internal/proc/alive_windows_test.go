package proc

import (
	"syscall"
	"unsafe"
)

const (
	processQueryLimitedInformation = 0x1000
	stillActiveExitCode            = 259
)

var procGetExitCodeProcess = kernel32.NewProc("GetExitCodeProcess")

// isProcessAlive checks whether pid is currently running using Win32 kernel32 APIs.
func isProcessAlive(pid int) bool {
	h, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInformation), 0, uintptr(uint32(pid)))
	if h == 0 {
		return false
	}
	defer func() { _ = syscall.CloseHandle(syscall.Handle(h)) }()
	var code uint32
	r, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&code)))
	return r != 0 && code == stillActiveExitCode
}
