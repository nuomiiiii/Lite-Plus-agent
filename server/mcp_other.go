//go:build !unix && !windows

package server

import "os/exec"

func setMCPSysProcAttr(*exec.Cmd) {}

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
	_ = cmd.Process.Kill()
}
