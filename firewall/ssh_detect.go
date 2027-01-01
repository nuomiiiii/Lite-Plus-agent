package firewall

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const plusSSHDropin = "99-lite-plus-port.conf"

type sshFileSnap struct {
	path     string
	data     []byte
	mode     os.FileMode
	existed  bool
	readable bool
}

type sshConfigSnap struct {
	files      []sshFileSnap
	socketUnit string
}

func splitSSHDirective(line string) (key, val string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = strings.TrimSpace(line[:i])
		if line == "" {
			return "", "", false
		}
	}
	sep := strings.IndexAny(line, " \t=")
	if sep <= 0 {
		return strings.ToLower(line), "", true
	}
	key = strings.ToLower(line[:sep])
	rest := strings.TrimLeft(line[sep:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	return key, strings.TrimSpace(rest), true
}

func parseSSHConfigPorts(text string) []string {
	var ports []string
	inMatch := false
	for _, raw := range strings.Split(text, "\n") {
		key, val, ok := splitSSHDirective(raw)
		if !ok {
			continue
		}
		if key == "match" {
			inMatch = true
			continue
		}
		if inMatch || key != "port" {
			continue
		}
		fields := strings.Fields(val)
		if len(fields) == 0 {
			continue
		}
		if port := keepPort(fields[0]); port != "" {
			ports = append(ports, port)
		}
	}
	return ports
}

func parseSSHListenAddresses(text string) []string {
	var addrs []string
	inMatch := false
	for _, raw := range strings.Split(text, "\n") {
		key, val, ok := splitSSHDirective(raw)
		if !ok {
			continue
		}
		if key == "match" {
			inMatch = true
			continue
		}
		if inMatch || key != "listenaddress" {
			continue
		}
		fields := strings.Fields(val)
		if len(fields) == 0 {
			continue
		}
		addrs = append(addrs, fields[0])
	}
	return addrs
}

func parseSystemdSocketShowListenAddrs(text string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, raw := range strings.Split(text, "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) == 0 {
			continue
		}
		target := fields[0]
		if keepPort(target) != "" {
			continue
		}
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			continue
		}
		host = strings.TrimSpace(strings.Trim(host, "[]"))
		if host == "" || host == "*" || host == "0.0.0.0" || host == "::" {
			continue
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.IsUnspecified() {
				continue
			}
			host = addr.String()
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

func systemdListenStreams(addrs []string, port string) (streams []string, explicit bool) {
	if len(addrs) == 0 {
		return []string{port}, false
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(addrs))
	for _, raw := range addrs {
		host := strings.TrimSpace(raw)
		if host == "" {
			continue
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		} else {
			host = strings.Trim(host, "[]")
		}
		if host == "" || host == "*" {
			stream := port
			if _, ok := seen[stream]; !ok {
				seen[stream] = struct{}{}
				out = append(out, stream)
			}
			continue
		}
		stream := net.JoinHostPort(host, port)
		if addr, err := netip.ParseAddr(host); err == nil {
			stream = net.JoinHostPort(addr.String(), port)
		}
		explicit = true
		if _, ok := seen[stream]; ok {
			continue
		}
		seen[stream] = struct{}{}
		out = append(out, stream)
	}
	if len(out) == 0 {
		return []string{port}, false
	}
	return out, explicit
}

func parseSSHConfigIncludes(text, dir string) []string {
	return parseSSHConfigIncludesScoped(text, dir, false)
}

func parseSSHConfigIncludesScoped(text, dir string, globalOnly bool) []string {
	var paths []string
	inMatch := false
	for _, raw := range strings.Split(text, "\n") {
		key, val, ok := splitSSHDirective(raw)
		if !ok {
			continue
		}
		if key == "match" {
			inMatch = true
			continue
		}
		if globalOnly && inMatch {
			continue
		}
		if key != "include" {
			continue
		}
		for _, pattern := range strings.Fields(val) {
			if !sshIncludeAbs(pattern) {
				pattern = filepath.ToSlash(filepath.Join(dir, pattern))
			}
			paths = append(paths, pattern)
		}
	}
	return paths
}

func sshIncludeAbs(pattern string) bool {
	pattern = strings.ReplaceAll(pattern, "\\", "/")
	return strings.HasPrefix(pattern, "/") || filepath.IsAbs(pattern)
}

func sshConfigIncludesDropins(text string) bool {
	target := "/etc/ssh/sshd_config.d/" + plusSSHDropin
	for _, pattern := range parseSSHConfigIncludesScoped(text, "/etc/ssh", true) {
		norm := strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/")
		if ok, err := filepath.Match(norm, target); err == nil && ok {
			return true
		}
	}
	return false
}

func parseSSHListenPorts(text string) []string {
	var ports []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !sshListenLine(line) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr := fields[3]
		if strings.Contains(addr, "Local") {
			continue
		}
		if port := listenAddrPort(addr); port != "" {
			ports = append(ports, port)
		}
	}
	return uniqueSSHPorts(ports)
}

func sshListenLine(line string) bool {
	lower := strings.ToLower(line)
	if !strings.Contains(lower, "sshd") {
		return false
	}
	if strings.Contains(lower, "ssh-agent") || strings.Contains(lower, "sshd-session") {
		return false
	}
	return strings.Contains(lower, "listen") || strings.HasPrefix(lower, "tcp")
}

func parseSystemdSocketShowPorts(text string) []string {
	var ports []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		// Format from `systemctl show -p Listen --value ssh.socket`:
		// `[::]:2222 (Stream)` or `0.0.0.0:2222 (Stream)` or `2222 (Stream)`
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		target := fields[0]
		if port := keepPort(target); port != "" {
			ports = append(ports, port)
			continue
		}
		if port := listenAddrPort(target); port != "" {
			ports = append(ports, port)
		}
	}
	return uniqueSSHPorts(ports)
}

func listenAddrPort(addr string) string {
	addr = strings.TrimSpace(addr)
	addr = strings.Trim(addr, "[]")
	if i := strings.LastIndex(addr, ":"); i >= 0 && i+1 < len(addr) {
		return keepPort(addr[i+1:])
	}
	return ""
}

func uniqueSSHPorts(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		port := keepPort(raw)
		if port == "" {
			continue
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		out = append(out, port)
	}
	return out
}

func preferSSHPort(ports []string) string {
	ports = uniqueSSHPorts(ports)
	if len(ports) == 0 {
		return ""
	}
	for _, port := range ports {
		if port != "22" {
			return port
		}
	}
	return ports[0]
}

func pickDetectedSSHPort(listening, configured []string, sshdPresent bool) string {
	if port := preferSSHPort(listening); port != "" {
		return port
	}
	if port := preferSSHPort(configured); port != "" {
		return port
	}
	if sshdPresent {
		return "22"
	}
	return ""
}

func commentSSHPortLines(text string) string {
	lines := strings.Split(text, "\n")
	inMatch := false
	for i, raw := range lines {
		trim := strings.TrimSpace(raw)
		key, _, ok := splitSSHDirective(trim)
		if !ok {
			continue
		}
		if key == "match" {
			inMatch = true
			continue
		}
		if inMatch || key != "port" {
			continue
		}
		indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
		lines[i] = indent + "# " + trim
	}
	return strings.Join(lines, "\n")
}

func rewriteSSHConfigPort(text, port string) string {
	port = keepPort(port)
	if port == "" {
		return text
	}
	lines := strings.Split(commentSSHPortLines(text), "\n")
	insertAt := len(lines)
	for i, raw := range lines {
		key, _, ok := splitSSHDirective(raw)
		if ok && key == "match" {
			insertAt = i
			break
		}
	}
	if insertAt < len(lines) {
		out := make([]string, 0, len(lines)+1)
		out = append(out, lines[:insertAt]...)
		out = append(out, "Port "+port)
		out = append(out, lines[insertAt:]...)
		return strings.TrimRight(strings.Join(out, "\n"), "\r\n") + "\n"
	}
	out := strings.TrimRight(strings.Join(lines, "\n"), "\r\n")
	if out != "" {
		out += "\n"
	}
	return out + "Port " + port + "\n"
}

func plusSSHDropinBody(port string) string {
	return "# Managed by Lite Plus.\nPort " + port + "\n"
}
