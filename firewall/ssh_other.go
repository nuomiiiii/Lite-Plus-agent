//go:build !linux && !windows

package firewall

func detectedSSHPort() string { return "" }

func snapshotSSHConfigs() sshConfigSnap { return sshConfigSnap{} }

func restoreSSHConfigs(sshConfigSnap) {}

func syncSSHListenPort(string) (bool, error) {
	return false, nil
}
