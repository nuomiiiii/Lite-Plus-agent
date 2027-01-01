//go:build unix

package server

import (
	"os/exec"
	"syscall"
)

func setMCPSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func windowsPowerShellPath() string {
	return "powershell"
}

func startMCPProcessJob(cmd *exec.Cmd) (killTree func(), closeJob func()) {
	return func() { killMCPProcess(cmd) }, func() {}
}

func killMCPProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pgid := cmd.Process.Pid
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.Setpgid {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		return
	}
	_ = cmd.Process.Kill()
}
