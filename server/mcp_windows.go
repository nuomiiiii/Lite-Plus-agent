//go:build windows

package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func setMCPSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
}

func windowsPowerShellPath() string {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		candidate := filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate
		}
	}
	return "powershell.exe"
}

func windowsTaskkillPath() string {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		candidate := filepath.Join(sysDir, "taskkill.exe")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate
		}
	}
	return "taskkill.exe"
}

func startMCPProcessJob(cmd *exec.Cmd) (killTree func(), closeJob func()) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return func() { killMCPProcess(cmd) }, func() {}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return func() { killMCPProcess(cmd) }, func() {}
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, setErr := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if setErr != nil {
		_ = windows.CloseHandle(job)
		return func() { killMCPProcess(cmd) }, func() {}
	}
	procHandle, openErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if openErr != nil {
		_ = windows.CloseHandle(job)
		return func() { killMCPProcess(cmd) }, func() {}
	}
	assignErr := windows.AssignProcessToJobObject(job, procHandle)
	_ = windows.CloseHandle(procHandle)
	if assignErr != nil {
		_ = windows.CloseHandle(job)
		return func() { killMCPProcess(cmd) }, func() {}
	}
	var jobMu sync.Mutex
	closed := false
	closeFn := func() {
		jobMu.Lock()
		if !closed {
			closed = true
			_ = windows.CloseHandle(job)
		}
		jobMu.Unlock()
	}
	killFn := func() {
		jobMu.Lock()
		var termErr error
		terminated := false
		if !closed {
			termErr = windows.TerminateJobObject(job, 1)
			terminated = termErr == nil
		}
		jobMu.Unlock()
		if terminated {
			return
		}
		killMCPProcess(cmd)
	}
	return killFn, closeFn
}

func killMCPProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		// Fallback tree termination via System32\taskkill.exe bounded by context.
		killCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		killTree := exec.CommandContext(killCtx, windowsTaskkillPath(), "/T", "/F", "/PID", strconv.Itoa(pid))
		killTree.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = killTree.Run()
		cancel()
	}
	_ = cmd.Process.Kill()
}
