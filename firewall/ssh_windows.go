//go:build windows

package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func windowsSSHConfigPath() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "ssh", "sshd_config")
}

func detectedSSHPort() string {
	return pickDetectedSSHPort(nil, windowsSSHConfigPorts(), windowsSSHDPresent())
}

func windowsSSHDPresent() bool {
	if lookPath("sshd") {
		return true
	}
	if _, err := os.Stat(windowsSSHConfigPath()); err == nil {
		return true
	}
	if _, err := runCmd(cmdTimeout, "sc", "query", "sshd"); err == nil {
		return true
	}
	return false
}

func windowsSSHConfigPorts() []string {
	raw, err := os.ReadFile(windowsSSHConfigPath())
	if err != nil {
		return nil
	}
	return parseSSHConfigPorts(string(raw))
}

func snapshotSSHConfigs() sshConfigSnap {
	path := windowsSSHConfigPath()
	snap := sshFileSnap{path: path}
	if _, err := os.Stat(path); err == nil || !os.IsNotExist(err) {
		snap.existed = true
	}
	if raw, err := os.ReadFile(path); err == nil {
		snap.existed = true
		snap.readable = true
		snap.data = raw
	}
	return sshConfigSnap{files: []sshFileSnap{snap}}
}

func restoreSSHConfigs(snap sshConfigSnap) {
	if len(snap.files) == 0 {
		return
	}
	for _, f := range snap.files {
		if !f.existed {
			_ = os.Remove(f.path)
			continue
		}
		if !f.readable {
			continue
		}
		_ = os.WriteFile(f.path, f.data, 0o644)
	}
	_ = reloadSSH()
}

func syncSSHListenPort(raw string) (bool, error) {
	port := keepPort(raw)
	if port == "" {
		return false, nil
	}
	if detectedSSHPort() == port {
		return false, nil
	}
	if !windowsSSHDPresent() {
		return false, fmt.Errorf("本机没有 OpenSSH，无法改 SSH 监听端口")
	}
	path := windowsSSHConfigPath()
	current, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("读取 sshd_config: %w", err)
	}
	if err := os.WriteFile(path, []byte(rewriteSSHConfigPort(string(current), port)), 0o644); err != nil {
		return true, err
	}
	if err := testWindowsSSHConfig(path); err != nil {
		return true, fmt.Errorf("sshd 配置检查失败: %w", err)
	}
	if err := reloadSSH(); err != nil {
		return true, err
	}
	return true, nil
}

func testWindowsSSHConfig(path string) error {
	bin := "sshd"
	if !lookPath(bin) {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		progFiles := os.Getenv("ProgramFiles")
		if progFiles == "" {
			progFiles = `C:\Program Files`
		}
		found := ""
		for _, candidate := range []string{
			filepath.Join(sysRoot, "System32", "OpenSSH", "sshd.exe"),
			filepath.Join(progFiles, "OpenSSH", "sshd.exe"),
		} {
			if _, err := os.Stat(candidate); err == nil {
				found = candidate
				break
			}
		}
		if found == "" {
			return nil
		}
		bin = found
	}
	_, err := runCmd(cmdTimeout, bin, "-t", "-f", path)
	return err
}

func reloadSSH() error {
	if _, err := runCmd(15*time.Second, "powershell", "-NoProfile", "-Command", "Restart-Service -Name sshd -Force"); err == nil {
		return nil
	}
	if _, err := runCmd(15*time.Second, "net", "stop", "sshd"); err == nil {
		if _, startErr := runCmd(15*time.Second, "net", "start", "sshd"); startErr == nil {
			return nil
		}
	}
	return fmt.Errorf("无法重载 OpenSSH")
}
