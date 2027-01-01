package firewall

import (
	"strings"
	"testing"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func TestParseSSHConfigPortsReadsDropinsAndSkipsComments(t *testing.T) {
	main := parseSSHConfigPorts(`#Port 22
Port 2222
Include /etc/ssh/sshd_config.d/*.conf
Match User joe
Port 9
`)
	if preferSSHPort(main) != "2222" {
		t.Fatalf("main: %v", main)
	}
	drop := parseSSHConfigPorts("Port 2200 # custom\n")
	if preferSSHPort(drop) != "2200" {
		t.Fatalf("drop: %v", drop)
	}
	if !sshConfigIncludesDropins("Include /etc/ssh/sshd_config.d/*.conf\n") {
		t.Fatal("include dropins")
	}
	if sshConfigIncludesDropins("# Include /etc/ssh/sshd_config.d/*.conf\nPort 2222\n") {
		t.Fatal("commented include must not count as drop-in")
	}
	includes := parseSSHConfigIncludes("Include /etc/ssh/sshd_config.d/*.conf\n", "/etc/ssh")
	if len(includes) != 1 || includes[0] != "/etc/ssh/sshd_config.d/*.conf" {
		t.Fatalf("includes: %v", includes)
	}
}

func TestParseSSHListenPortsUsesSshdSocketNotHardcoded22(t *testing.T) {
	ss := `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=12,fd=3))
LISTEN 0 128 [::]:2222 [::]:* users:(("sshd",pid=12,fd=4))
LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("ssh-agent",pid=9,fd=3))
`
	got := parseSSHListenPorts(ss)
	if preferSSHPort(got) != "2222" {
		t.Fatalf("ss: %v", got)
	}
	netstat := `tcp 0 0 0.0.0.0:2201 0.0.0.0:* LISTEN 88/sshd
tcp 0 0 :::2201 :::* LISTEN 88/sshd
`
	got = parseSSHListenPorts(netstat)
	if preferSSHPort(got) != "2201" {
		t.Fatalf("netstat: %v", got)
	}
}

func TestPickDetectedSSHPortPrefersListenThenConfig(t *testing.T) {
	if got := pickDetectedSSHPort([]string{"2222"}, []string{"22"}, true); got != "2222" {
		t.Fatalf("listen wins: %q", got)
	}
	if got := pickDetectedSSHPort(nil, []string{"2200"}, true); got != "2200" {
		t.Fatalf("config: %q", got)
	}
	if got := pickDetectedSSHPort(nil, nil, true); got != "22" {
		t.Fatalf("sshd default: %q", got)
	}
	if got := pickDetectedSSHPort(nil, nil, false); got != "" {
		t.Fatalf("no sshd: %q", got)
	}
}

func TestRewriteSSHConfigPortCommentsOldListen(t *testing.T) {
	got := rewriteSSHConfigPort("Port 22\nPermitRootLogin no\n", "2222")
	if !containsLine(got, "# Port 22") || !containsLine(got, "Port 2222") {
		t.Fatalf("%q", got)
	}
	body := plusSSHDropinBody("2200")
	if body != "# Managed by Lite Plus.\nPort 2200\n" {
		t.Fatalf("%q", body)
	}
}

func TestRewriteSSHConfigPortInsertsBeforeMatch(t *testing.T) {
	raw := "#Port 22\nPermitRootLogin no\nMatch Group administrators\n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\n"
	got := rewriteSSHConfigPort(raw, "2222")
	portIdx := strings.Index(got, "Port 2222")
	matchIdx := strings.Index(got, "Match Group administrators")
	if portIdx < 0 || matchIdx < 0 || portIdx > matchIdx {
		t.Fatalf("Port 2222 must be placed before Match block, got:\n%s", got)
	}
	if ports := parseSSHConfigPorts(got); preferSSHPort(ports) != "2222" {
		t.Fatalf("parseSSHConfigPorts must see rewritten global Port 2222, got: %v", ports)
	}
}

func TestParseSystemdSocketShowPorts(t *testing.T) {
	show := "[::]:2222 (Stream)\n0.0.0.0:2222 (Stream)\n"
	if got := parseSystemdSocketShowPorts(show); preferSSHPort(got) != "2222" {
		t.Fatalf("systemd show ports: %v", got)
	}
}

func TestParseUFWRuleCounts(t *testing.T) {
	out := `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 80/tcp                     ALLOW IN    Anywhere                   # proxy (v6)
[ 3] 1000:2000,3000:4000/tcp    ALLOW IN    Anywhere
[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
[ 5] 2001:db8::2 443/tcp        ALLOW IN    2001:db8::1
`
	v4, v6 := parseUFWRuleCounts(out)
	if v4 != 3 || v6 != 2 {
		t.Fatalf("ufw counts: got v4=%d v6=%d want 3, 2", v4, v6)
	}
	if canonicalUFWSource("1.2.3.4/32", "v4") != "1.2.3.4" ||
		canonicalUFWSource("1.2.3.5/24", "v4") != "1.2.3.0/24" ||
		canonicalUFWSource("2001:0db8::1/128", "v6") != "2001:db8::1" ||
		canonicalUFWSource("2001:DB8::1/32", "v6") != "2001:db8::/32" ||
		canonicalUFWSource("::ffff:1.2.3.4/128", "v6") != "1.2.3.4" ||
		canonicalUFWPort("80-80") != "80" {
		t.Fatal("canonicalUFWSource/canonicalUFWPort normalization failed")
	}
	if ufwFromField("Anywhere (v6) (log)") != "" || ufwFromField("Anywhere (log-all)") != "" {
		t.Fatal("ufwFromField must strip (v6)/(log)/(log-all) in any order")
	}
}

func TestPlanUFWFamilyCollisionAndDefaultDenySafety(t *testing.T) {
	sshAllow := ufwQueuedRule{
		rule: v2.FirewallRule{Action: v2.FirewallActionAllow, Protocol: "tcp", Port: "22", Stack: v2.FirewallStackV4},
	}
	// 1. Host LIMIT or DENY or (log) or proto-less 22 must reject before running ufw insert.
	for _, status := range []string{
		"[ 1] 22/tcp                     LIMIT IN    Anywhere\n",
		"[ 1] 22/tcp                     DENY IN     Anywhere\n",
		"[ 1] 22/tcp                     ALLOW IN    Anywhere (log)\n",
		"[ 1] 22                         ALLOW IN    Anywhere\n",
	} {
		if _, _, err := planUFWFamily(status, v2.FirewallStackV4, []ufwQueuedRule{sshAllow}, false); err == nil {
			t.Fatalf("expected pre-flight conflict for host status:\n%s", status)
		}
	}
	// 2. Host DENY preceding host ALLOW must reject to prevent priority inversion.
	shadowed := "[ 1] 22/tcp                     DENY IN     1.2.3.4\n[ 2] 22/tcp                     ALLOW IN    Anywhere\n"
	if _, _, err := planUFWFamily(shadowed, v2.FirewallStackV4, []ufwQueuedRule{sshAllow}, false); err == nil {
		t.Fatal("expected conflict when earlier host DENY shadows matching host ALLOW")
	}
	// 3. DefaultDeny + colliding SSH allow + unadopted host allow (3306) must reject rather than fail-open.
	unadopted := "[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] 3306/tcp                   ALLOW IN    Anywhere\n"
	if _, _, err := planUFWFamily(unadopted, v2.FirewallStackV4, []ufwQueuedRule{sshAllow}, true); err == nil {
		t.Fatal("expected conflict when DefaultDeny + allow collision leaves unadopted host allow")
	}
	// 4. DefaultDeny + colliding SSH allow when ALL host rules are covered appends drop cleanly.
	onlySSH := "[ 1] 22/tcp                     ALLOW IN    Anywhere\n"
	toInsert, appendDrop, err := planUFWFamily(onlySSH, v2.FirewallStackV4, []ufwQueuedRule{sshAllow}, true)
	if err != nil || len(toInsert) != 0 || !appendDrop {
		t.Fatalf("expected safe appendDrop when all host allows covered: insert=%d append=%v err=%v", len(toInsert), appendDrop, err)
	}
	// 5. Existing host catch-all DENY must reject under DefaultDeny so comment is not hijacked.
	hostCatchAll := "[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] Anywhere                   DENY IN     Anywhere\n"
	if _, _, err := planUFWFamily(hostCatchAll, v2.FirewallStackV4, []ufwQueuedRule{sshAllow}, true); err == nil {
		t.Fatal("expected conflict when host already owns a catch-all DENY rule")
	}
}

func TestSSHDirectivesEqualsMatchAndListenAddress(t *testing.T) {
	if got := parseSSHConfigPorts("Port=2222\nMatch User bob\nPort=9999\n"); preferSSHPort(got) != "2222" {
		t.Fatalf("Port=2222 parse failed: %v", got)
	}
	if commented := commentSSHPortLines("Port=2222\nPermitRootLogin no\n"); !containsLine(commented, "# Port=2222") {
		t.Fatalf("commentSSHPortLines missed Port=2222: %q", commented)
	}
	if rewritten := rewriteSSHConfigPort("Port=22\nMatch=User bob\nPermitRootLogin no\n", "2222"); strings.Index(rewritten, "Port 2222") > strings.Index(rewritten, "Match=User bob") {
		t.Fatalf("rewriteSSHConfigPort must place Port before Match= block: %q", rewritten)
	}
	if sshConfigIncludesDropins("Match User bob\nInclude /etc/ssh/sshd_config.d/*.conf\n") {
		t.Fatal("Include inside Match block must not count as global drop-in support")
	}
	if sshConfigIncludesDropins("Include /etc/ssh/sshd_config.d/00-auth.conf\n") {
		t.Fatal("single-file drop-in include must not match 99-lite-plus-port.conf")
	}
	addrs := parseSSHListenAddresses("ListenAddress 10.0.0.5\nListenAddress=[fd00::1]:22\nMatch User bob\nListenAddress 0.0.0.0\n")
	streams, explicit := systemdListenStreams(addrs, "2222")
	if !explicit || len(streams) != 2 || streams[0] != "10.0.0.5:2222" || streams[1] != "[fd00::1]:2222" {
		t.Fatalf("unexpected systemdListenStreams: explicit=%v streams=%v", explicit, streams)
	}
	sockAddrs := parseSystemdSocketShowListenAddrs("10.0.0.5:22 (Stream)\n[::]:22 (Stream)\n0.0.0.0:22 (Stream)\n")
	if len(sockAddrs) != 1 || sockAddrs[0] != "10.0.0.5" {
		t.Fatalf("unexpected parseSystemdSocketShowListenAddrs: %v", sockAddrs)
	}
}

func containsLine(text, want string) bool {
	for _, line := range strings.Split(text, "\n") {
		if line == want {
			return true
		}
	}
	return false
}
