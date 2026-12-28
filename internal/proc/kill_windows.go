//go:build windows

package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	processTerminate                  = 0x0001
	processSetQuota                   = 0x0100
	processQueryLimitedInformation    = 0x1000
	stillActiveExitCode               = 259
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW     = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObj = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJob   = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject   = kernel32.NewProc("TerminateJobObject")
	procOpenProcess          = kernel32.NewProc("OpenProcess")
	procGetExitCodeProcess   = kernel32.NewProc("GetExitCodeProcess")
)

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type processTreeHandle struct {
	job syscall.Handle
}

// newCommand prepares command to run in its own process group. Batch files go through cmd.exe with a
// command line built here: "cmd /c" drops the first and the last quote of what it gets, which breaks
// any call with spaces in both the path and an argument, and a bare & in a file name would split it.
func newCommand(command []string) *exec.Cmd {
	cmd := exec.Command(command[0], command[1:]...)
	if ext := strings.ToLower(filepath.Ext(command[0])); ext == ".cmd" || ext == ".bat" {
		comspec := os.Getenv("ComSpec")
		if comspec == "" {
			comspec = "cmd.exe"
		}
		cmd = exec.Command(comspec)
		configureProcessTree(cmd)
		cmd.SysProcAttr.CmdLine = batchCommandLine(command)
		return cmd
	}
	configureProcessTree(cmd)
	return cmd
}

// batchCommandLine relies on /s: cmd.exe then removes exactly the outer pair of quotes.
func batchCommandLine(command []string) string {
	quoted := make([]string, len(command))
	for i, arg := range command {
		if i == 0 || arg == "" || strings.ContainsAny(arg, " \t\"&|<>^()") {
			arg = `"` + strings.ReplaceAll(arg, `"`, `""`) + `"`
		}
		quoted[i] = arg
	}
	return `cmd.exe /d /s /c "` + strings.Join(quoted, " ") + `"`
}

func configureProcessTree(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
}

func attachProcessTree(cmd *exec.Cmd) *processTreeHandle {
	if cmd == nil || cmd.Process == nil {
		return &processTreeHandle{}
	}
	jobHandle, _, _ := procCreateJobObjectW.Call(0, 0)
	if jobHandle == 0 {
		return &processTreeHandle{}
	}
	job := syscall.Handle(jobHandle)

	var info jobObjectExtendedLimitInfo
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	_, _, _ = procSetInformationJobObj.Call(
		uintptr(job),
		uintptr(jobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)

	procHandle, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = syscall.CloseHandle(job)
		return &processTreeHandle{}
	}
	defer func() { _ = syscall.CloseHandle(procHandle) }()

	r, _, _ := procAssignProcessToJob.Call(uintptr(job), uintptr(procHandle))
	if r == 0 {
		_ = syscall.CloseHandle(job)
		return &processTreeHandle{}
	}
	return &processTreeHandle{job: job}
}

func (h *processTreeHandle) kill(cmd *exec.Cmd) {
	if h != nil && h.job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(h.job), 1)
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (h *processTreeHandle) close() {
	if h != nil && h.job != 0 {
		_ = syscall.CloseHandle(h.job)
		h.job = 0
	}
}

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
