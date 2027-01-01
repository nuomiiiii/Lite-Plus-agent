//go:build linux

package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	linuxSSHConfig        = "/etc/ssh/sshd_config"
	linuxSSHDropinDir     = "/etc/ssh/sshd_config.d"
	linuxSystemdUnitDir   = "/etc/systemd/system"
	plusSSHSocketDropin   = "zz-lite-plus-port.conf"
	legacySSHSocketDropin = "99-lite-plus-port.conf"
)

func systemdRunning() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil && lookPath("systemctl")
}

func detectedSSHPort() string {
	return pickDetectedSSHPort(linuxSSHListenPorts(), linuxSSHConfigPorts(), linuxSSHDPresent())
}

func linuxSSHDPresent() bool {
	if lookPath("sshd") {
		return true
	}
	if _, err := os.Stat("/usr/sbin/sshd"); err == nil {
		return true
	}
	return false
}

func linuxSSHListenPorts() []string {
	if lookPath("ss") {
		if out, err := runCmd(cmdTimeout, "ss", "-ltnp"); err == nil {
			if ports := parseSSHListenPorts(out); len(ports) > 0 {
				return ports
			}
		}
	}
	if lookPath("netstat") {
		if out, err := runCmd(cmdTimeout, "netstat", "-ltnp"); err == nil {
			if ports := parseSSHListenPorts(out); len(ports) > 0 {
				return ports
			}
		}
	}
	if unit := activeSSHSocketUnit(); unit != "" {
		if show, err := runCmd(cmdTimeout, "systemctl", "show", "-p", "Listen", "--value", unit); err == nil {
			return parseSystemdSocketShowPorts(show)
		}
	}
	return nil
}

func linuxSSHConfigPorts() []string {
	var ports []string
	for _, path := range linuxSSHConfigFiles() {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		ports = append(ports, parseSSHConfigPorts(string(raw))...)
	}
	return ports
}

func linuxSSHConfigFiles() []string {
	seen := map[string]struct{}{}
	var files []string
	add := func(path string) {
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			return
		}
		seen[path] = struct{}{}
		files = append(files, path)
	}
	add(linuxSSHConfig)
	raw, err := os.ReadFile(linuxSSHConfig)
	if err == nil {
		for _, pattern := range parseSSHConfigIncludes(string(raw), filepath.Dir(linuxSSHConfig)) {
			matches, _ := filepath.Glob(pattern)
			for _, match := range matches {
				add(match)
			}
		}
	}
	if matches, err := filepath.Glob(filepath.Join(linuxSSHDropinDir, "*.conf")); err == nil {
		for _, match := range matches {
			add(match)
		}
	}
	return files
}

func snapshotSSHFile(path string) sshFileSnap {
	snap := sshFileSnap{path: path}
	if st, err := os.Stat(path); err == nil {
		snap.existed = true
		snap.mode = st.Mode().Perm()
	} else if !os.IsNotExist(err) {
		snap.existed = true
	}
	if raw, err := os.ReadFile(path); err == nil {
		snap.existed = true
		snap.readable = true
		snap.data = raw
	}
	return snap
}

func snapshotSSHConfigs() sshConfigSnap {
	paths := linuxSSHConfigFiles()
	plus := filepath.Join(linuxSSHDropinDir, plusSSHDropin)
	foundPlus := false
	out := make([]sshFileSnap, 0, len(paths)+5)
	for _, path := range paths {
		if filepath.Clean(path) == filepath.Clean(plus) {
			foundPlus = true
		}
		out = append(out, snapshotSSHFile(path))
	}
	if !foundPlus {
		out = append(out, snapshotSSHFile(plus))
	}
	socketUnit := activeSSHSocketUnit()
	for _, unit := range []string{"ssh.socket", "sshd.socket"} {
		for _, name := range []string{plusSSHSocketDropin, legacySSHSocketDropin} {
			dropin := filepath.Join(linuxSystemdUnitDir, unit+".d", name)
			out = append(out, snapshotSSHFile(dropin))
		}
	}
	return sshConfigSnap{files: out, socketUnit: socketUnit}
}

func restoreSSHConfigs(snap sshConfigSnap) {
	if len(snap.files) == 0 && snap.socketUnit == "" {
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
		_ = os.MkdirAll(filepath.Dir(f.path), 0o755)
		mode := f.mode
		if mode == 0 {
			mode = 0o600
		}
		_ = os.WriteFile(f.path, f.data, mode)
	}
	if snap.socketUnit != "" {
		_ = restartSSHSocketUnit(snap.socketUnit)
		return
	}
	if err := reloadSSH(); err != nil {
		_ = restartSSH()
	}
}

func activeSSHSocketUnit() string {
	if !systemdRunning() {
		return ""
	}
	for _, unit := range []string{"ssh.socket", "sshd.socket"} {
		out, err := runCmd(cmdTimeout, "systemctl", "is-active", unit)
		if err == nil && strings.TrimSpace(out) == "active" {
			return unit
		}
	}
	return ""
}

func linuxSSHListenAddresses() []string {
	var addrs []string
	for _, path := range linuxSSHConfigFiles() {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		addrs = append(addrs, parseSSHListenAddresses(string(raw))...)
	}
	return addrs
}

func syncSSHSocketPort(unit, port string) error {
	if unit == "" {
		return nil
	}
	dir := filepath.Join(linuxSystemdUnitDir, unit+".d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	addrs := linuxSSHListenAddresses()
	if len(addrs) == 0 {
		if show, err := runCmd(cmdTimeout, "systemctl", "show", "-p", "Listen", "--value", unit); err == nil {
			addrs = parseSystemdSocketShowListenAddrs(show)
		}
	}
	streams, explicit := systemdListenStreams(addrs, port)
	var b strings.Builder
	b.WriteString("# Managed by Lite Plus.\n[Socket]\nListenStream=\n")
	if explicit {
		b.WriteString("BindIPv6Only=ipv6-only\n")
	}
	for _, stream := range streams {
		b.WriteString("ListenStream=" + stream + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, plusSSHSocketDropin), []byte(b.String()), 0o644); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, legacySSHSocketDropin))
	return restartSSHSocketUnit(unit)
}

func restartSSHSocketUnit(unit string) error {
	if unit == "" || !systemdRunning() {
		return nil
	}
	if _, err := runCmd(15*time.Second, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	_, _ = runCmd(cmdTimeout, "systemctl", "reset-failed", unit)
	if _, err := runCmd(15*time.Second, "systemctl", "restart", unit); err != nil {
		return err
	}
	return nil
}

func sshPortListeningNow(port, socketUnit string) bool {
	if socketUnit != "" {
		out, err := runCmd(cmdTimeout, "systemctl", "is-active", socketUnit)
		if err != nil || strings.TrimSpace(out) != "active" {
			return false
		}
		if show, err := runCmd(cmdTimeout, "systemctl", "show", "-p", "Listen", "--value", socketUnit); err == nil {
			for _, p := range parseSystemdSocketShowPorts(show) {
				if p == port {
					return true
				}
			}
		}
		return false
	}
	for _, p := range linuxSSHListenPorts() {
		if p == port {
			return true
		}
	}
	return false
}

func syncSSHListenPort(raw string) (bool, error) {
	port := keepPort(raw)
	if port == "" {
		return false, nil
	}
	socketUnit := activeSSHSocketUnit()
	if sshPortListeningNow(port, socketUnit) {
		return false, nil
	}
	if socketUnit == "" && detectedSSHPort() == port && preferSSHPort(linuxSSHConfigPorts()) == port {
		return false, nil
	}
	if !linuxSSHDPresent() {
		return false, fmt.Errorf("本机没有 sshd，无法改 SSH 监听端口")
	}
	changed, err := writeLinuxSSHPort(port)
	if err != nil {
		return changed, err
	}
	if err := testSSHConfig(); err != nil {
		return true, fmt.Errorf("sshd 配置检查失败: %w", err)
	}
	if socketUnit != "" {
		if err := syncSSHSocketPort(socketUnit, port); err != nil {
			return true, fmt.Errorf("重载 %s 失败: %w", socketUnit, err)
		}
	} else if err := reloadSSH(); err != nil {
		return true, err
	}
	if socketUnit != "" || lookPath("ss") || lookPath("netstat") {
		deadline := time.Now().Add(1200 * time.Millisecond)
		for {
			if sshPortListeningNow(port, socketUnit) {
				break
			}
			if time.Now().After(deadline) {
				return true, fmt.Errorf("sshd 重载后未在端口 %s 上监听，已中止切换以防锁死", port)
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	return true, nil
}

func fileModeOr(path string, fallback os.FileMode) os.FileMode {
	if st, err := os.Stat(path); err == nil && st.Mode().Perm() != 0 {
		return st.Mode().Perm()
	}
	return fallback
}

func writeLinuxSSHPort(port string) (bool, error) {
	files := linuxSSHConfigFiles()
	mainRaw, err := os.ReadFile(linuxSSHConfig)
	if err != nil {
		return false, fmt.Errorf("读取 sshd_config: %w", err)
	}
	useDropin := sshConfigIncludesDropins(string(mainRaw))
	if st, err := os.Stat(linuxSSHDropinDir); err != nil || !st.IsDir() {
		useDropin = false
	}
	changed := false
	for _, path := range files {
		if !useDropin && filepath.Clean(path) == filepath.Clean(linuxSSHConfig) {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		next := commentSSHPortLines(string(raw))
		if next == string(raw) {
			continue
		}
		changed = true
		if err := os.WriteFile(path, []byte(next), fileModeOr(path, 0o600)); err != nil {
			return changed, err
		}
	}
	if useDropin {
		if err := os.MkdirAll(linuxSSHDropinDir, 0o755); err != nil {
			return changed, err
		}
		changed = true
		dropin := filepath.Join(linuxSSHDropinDir, plusSSHDropin)
		return changed, os.WriteFile(dropin, []byte(plusSSHDropinBody(port)), fileModeOr(dropin, 0o600))
	}
	changed = true
	return changed, os.WriteFile(linuxSSHConfig, []byte(rewriteSSHConfigPort(string(mainRaw), port)), fileModeOr(linuxSSHConfig, 0o600))
}

func testSSHConfig() error {
	if lookPath("sshd") {
		_, err := runCmd(cmdTimeout, "sshd", "-t")
		return err
	}
	_, err := runCmd(cmdTimeout, "/usr/sbin/sshd", "-t")
	return err
}

func signalMasterSSHDPid() bool {
	for _, pidFile := range []string{"/run/sshd.pid", "/var/run/sshd.pid"} {
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || pid <= 1 {
			continue
		}
		comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil || strings.TrimSpace(string(comm)) != "sshd" {
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGHUP); err == nil {
			return true
		}
	}
	return false
}

func reloadSSH() error {
	if systemdRunning() {
		if _, err := runCmd(15*time.Second, "systemctl", "reload", "ssh"); err == nil {
			return nil
		}
		if _, err := runCmd(15*time.Second, "systemctl", "reload", "sshd"); err == nil {
			return nil
		}
		return fmt.Errorf("无法重载 sshd")
	}
	if lookPath("rc-service") {
		if _, err := runCmd(15*time.Second, "rc-service", "sshd", "reload"); err == nil {
			return nil
		}
	}
	if lookPath("service") {
		if _, err := runCmd(15*time.Second, "service", "ssh", "reload"); err == nil {
			return nil
		}
		if _, err := runCmd(15*time.Second, "service", "sshd", "reload"); err == nil {
			return nil
		}
	}
	if signalMasterSSHDPid() {
		return nil
	}
	if lookPath("pkill") {
		if _, err := runCmd(cmdTimeout, "pkill", "-HUP", "-x", "sshd"); err == nil {
			return nil
		}
	}
	return fmt.Errorf("无法重载 sshd")
}

func restartSSH() error {
	if systemdRunning() {
		if _, err := runCmd(15*time.Second, "systemctl", "restart", "ssh"); err == nil {
			return nil
		}
		if _, err := runCmd(15*time.Second, "systemctl", "restart", "sshd"); err == nil {
			return nil
		}
		return fmt.Errorf("无法重启 sshd")
	}
	if lookPath("rc-service") {
		if _, err := runCmd(15*time.Second, "rc-service", "sshd", "restart"); err == nil {
			return nil
		}
	}
	if lookPath("service") {
		if _, err := runCmd(15*time.Second, "service", "ssh", "restart"); err == nil {
			return nil
		}
		if _, err := runCmd(15*time.Second, "service", "sshd", "restart"); err == nil {
			return nil
		}
	}
	return fmt.Errorf("无法重启 sshd")
}
