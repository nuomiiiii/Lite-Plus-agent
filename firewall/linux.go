//go:build linux

package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

const (
	nftTable      = "liteplus"
	iptablesChain = "LITE_PLUS"
)

type linuxBackend struct {
	kind string
}

func currentBackend() backend {
	return linuxBackend{kind: detectLinuxBackend()}
}

func detectLinuxBackend() string {
	if ufwActive() {
		return v2.FirewallBackendUFW
	}
	if firewalldActive() {
		return v2.FirewallBackendFirewalld
	}
	if lookPath("iptables") && hostOwnsIptablesFilter() {
		// Another manager already occupies iptables-nft INPUT (any panel or
		// custom chain, not a named product). Apply in that table so Plus
		// ACCEPT skips later jumps; a separate inet table cannot.
		return v2.FirewallBackendIptables
	}
	if lookPath("nft") {
		return v2.FirewallBackendNFT
	}
	if lookPath("iptables") {
		return v2.FirewallBackendIptables
	}
	return v2.FirewallBackendNone
}

func watchReady() bool { return privileged() }

func hostOwnsIptablesFilter() bool {
	nftFilter, nft6 := "", ""
	if lookPath("nft") {
		nftFilter, _ = runCmd(cmdTimeout, "nft", "list", "chain", "ip", "filter", "INPUT")
		nft6, _ = runCmd(cmdTimeout, "nft", "list", "chain", "ip6", "filter", "INPUT")
	}
	save := ""
	if lookPath("iptables") {
		save, _ = runCmd(cmdTimeout, "iptables", "-S", "INPUT")
	}
	save6 := ""
	if lookPath("ip6tables") {
		save6, _ = runCmd(cmdTimeout, "ip6tables", "-S", "INPUT")
	}
	return iptablesFilterOwnedByHost(nftFilter+"\n"+nft6, save+"\n"+save6)
}

func ufwActive() bool {
	if !lookPath("ufw") || ufwInactiveByConf() {
		return false
	}
	out, err := runCmd(cmdTimeout, "ufw", "status")
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(out), "status: active")
}

func ufwInactiveByConf() bool {
	raw, err := os.ReadFile("/etc/ufw/ufw.conf")
	if err != nil {
		return false
	}
	return !ufwConfEnabled(string(raw))
}

func firewalldActive() bool {
	if !lookPath("firewall-cmd") || !firewalldRuntimePresent() {
		return false
	}
	out, err := runCmd(cmdTimeout, "firewall-cmd", "--state")
	return err == nil && strings.Contains(strings.ToLower(out), "running")
}

func firewalldRuntimePresent() bool {
	if _, err := os.Stat("/run/firewalld/firewalld.pid"); err == nil {
		return true
	}
	info, err := os.Stat("/run/firewalld")
	return err == nil && info.IsDir()
}

func privileged() bool {
	if os.Geteuid() == 0 {
		return true
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	return capEffectiveHasNetAdmin(string(raw))
}

func (b linuxBackend) name() string { return b.kind }

func (b linuxBackend) snapshot() v2.FirewallResultParams {
	outer := outerManagers(b.kind)
	result := v2.FirewallResultParams{
		Kind:               v2.FirewallKindSnapshot,
		Status:             v2.FirewallStatusOK,
		Backend:            b.kind,
		Privileged:         privileged(),
		Supported:          b.kind != v2.FirewallBackendNone && privileged(),
		OuterManagers:      outer,
		OuterFilter:        len(outer) > 0,
		BlockPing4:         pingBlocked(4),
		BlockPing6:         pingBlocked(6),
		DefaultDenyBlocked: defaultDenyBlocked(b.kind, outer),
		KeepRules:          keepRules(v2.FirewallIntent{}),
		SshPort:            detectedSSHPort(),
		CanInstallNftables: canInstallNftables(),
	}
	if result.DefaultDenyBlocked {
		result.DefaultDenyBlockReason = "default deny conflicts with ufw or firewalld"
	}
	if b.kind == v2.FirewallBackendNone {
		result.Status = v2.FirewallStatusUnsupported
		result.Error = "未找到 nft / iptables / ufw / firewalld"
		return result
	}
	if !result.Privileged {
		result.Status = v2.FirewallStatusUnsupported
		result.Error = "Agent 需要 root 或 CAP_NET_ADMIN 才能改防火墙"
	}
	if len(outer) > 0 {
		result.OuterHint = "本机还有另一层过滤：" + strings.Join(outer, ", ")
	}
	result.HostRules = append(result.HostRules, scanLinux(b.kind)...)
	return result
}

func outerManagers(backend string) []string {
	var out []string
	if backend != v2.FirewallBackendUFW && ufwActive() {
		out = append(out, v2.FirewallBackendUFW)
	}
	if backend != v2.FirewallBackendFirewalld && firewalldActive() {
		out = append(out, v2.FirewallBackendFirewalld)
	}
	if dockerPresent() {
		out = append(out, "docker")
	}
	if (backend == v2.FirewallBackendIptables || backend == v2.FirewallBackendUFW || backend == v2.FirewallBackendFirewalld) && len(liveForeignInetInputHooks()) > 0 {
		out = append(out, "nftables")
	}
	return out
}

func clearOtherBackend(kind string) {
	if kind != v2.FirewallBackendNFT {
		deleteInetPlusTable()
	}
	if kind != v2.FirewallBackendIptables && kind != v2.FirewallBackendFirewalld {
		removeIptablesChain("iptables")
		removeIptablesChain("ip6tables")
	}
}

func deleteInetPlusTable() {
	for i := 0; i < 3; i++ {
		_, _ = runCmd(cmdTimeout, "nft", "flush", "table", "inet", nftTable)
		_, err := runCmd(cmdTimeout, "nft", "delete", "table", "inet", nftTable)
		if err == nil || !leftoverInetPlusTable() {
			return
		}
	}
}

func iptablesPlusInputLive(bin string) bool {
	input, err := runCmd(cmdTimeout, bin, "-S", "INPUT")
	if err != nil || !iptablesInputJumpsToPlus(input) {
		return false
	}
	return iptablesPlusChainMarked(bin)
}

func iptablesPlusChainMarked(bin string) bool {
	out, err := runCmd(cmdTimeout, bin, "-S", iptablesChain)
	if err != nil {
		return false
	}
	stack := v2.FirewallStackV4
	if bin == "ip6tables" {
		stack = v2.FirewallStackV6
	}
	if persistWantsMarkedAllows(stack) && !strings.Contains(out, plusCommentMark) {
		return false
	}
	return true
}

func iptablesPlusLive() bool {
	if stackAllowed(v2.FirewallStackV4) && !iptablesPlusInputLive("iptables") {
		return false
	}
	if stackAllowed(v2.FirewallStackV6) && lookPath("ip6tables") && !iptablesPlusInputLive("ip6tables") {
		return false
	}
	return true
}

func dockerPresent() bool {
	out, err := runCmd(cmdTimeout, "iptables", "-S")
	if err != nil {
		return lookPath("docker")
	}
	upper := strings.ToUpper(out)
	return strings.Contains(upper, "DOCKER") || strings.Contains(upper, "BR-")
}

func (b linuxBackend) apply(intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	if !privileged() {
		return errUnsupported
	}
	holes = liveHoles(intent, holes)
	if err := applyPing(intent.BlockPing4, intent.BlockPing6); err != nil {
		return err
	}
	clearOtherBackend(b.kind)
	switch b.kind {
	case v2.FirewallBackendUFW:
		if err := applyUFW(intent, holes); err != nil {
			return err
		}
		return attachPlusToForeignInet(intent, holes)
	case v2.FirewallBackendFirewalld:
		if err := applyFirewalld(intent, holes); err != nil {
			return err
		}
		return attachPlusToForeignInet(intent, holes)
	case v2.FirewallBackendNFT:
		return applyNFT(intent, holes)
	case v2.FirewallBackendIptables:
		if err := applyIptables(intent, holes); err != nil {
			return err
		}
		return attachPlusToForeignInet(intent, holes)
	default:
		return errUnsupported
	}
}

const firewalldDirectXML = "/etc/firewalld/direct.xml"

func (b linuxBackend) snapshotCommit() ([]byte, bool) {
	if b.kind != v2.FirewallBackendFirewalld {
		return nil, false
	}
	raw, err := os.ReadFile(firewalldDirectXML)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func (b linuxBackend) commitApplied(intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	if b.kind != v2.FirewallBackendFirewalld {
		return nil
	}
	return applyFirewalldScope(intent, holes, true)
}

func (b linuxBackend) restoreCommit(raw []byte, existed bool) {
	if b.kind != v2.FirewallBackendFirewalld {
		return
	}
	if !existed {
		_ = os.Remove(firewalldDirectXML)
		return
	}
	dir := filepath.Dir(firewalldDirectXML)
	_ = os.MkdirAll(dir, 0o755)
	tmp, err := os.CreateTemp(dir, ".direct.xml-*")
	if err != nil {
		_ = os.WriteFile(firewalldDirectXML, raw, 0o644)
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	_ = tmp.Chmod(0o644)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	if err := os.Rename(tmpPath, firewalldDirectXML); err != nil {
		_ = os.Remove(tmpPath)
	}
}

func (b linuxBackend) adopt(keys []string) error {
	wanted := map[string]struct{}{}
	for _, key := range keys {
		wanted[key] = struct{}{}
	}
	var matched []v2.FirewallHostRule
	for _, rule := range scanLinux(b.kind) {
		if _, ok := wanted[rule.Key]; !ok || !rule.Adoptable {
			continue
		}
		matched = append(matched, rule)
	}
	if b.kind == v2.FirewallBackendUFW && len(matched) > 1 {
		// UFW renumbers rules after every deletion, so multi-rule adopt must
		// delete from highest index to lowest to avoid shifting later indices.
		sort.Slice(matched, func(i, j int) bool {
			return ufwRuleIndex(matched[i].Comment) > ufwRuleIndex(matched[j].Comment)
		})
	}
	var removed []v2.FirewallHostRule
	for _, rule := range matched {
		if err := deleteHostRule(b.kind, rule); err != nil {
			return err
		}
		removed = append(removed, rule)
	}
	if b.kind != v2.FirewallBackendFirewalld {
		return nil
	}
	var permDone []v2.FirewallHostRule
	for _, rule := range removed {
		if err := deleteFirewalldPermanent(rule); err != nil {
			for i := len(permDone) - 1; i >= 0; i-- {
				_ = addFirewalldPermanent(permDone[i])
			}
			return err
		}
		permDone = append(permDone, rule)
	}
	return nil
}

const iptDumpSep = "#####LITEPLUS_IP6#####"

func (b linuxBackend) dump() ([]byte, error) {
	switch b.kind {
	case v2.FirewallBackendNFT:
		out, err := runCmd(dumpTimeout, "nft", "list", "table", "inet", nftTable)
		if err != nil {
			return nil, nil
		}
		return []byte(out), nil
	case v2.FirewallBackendFirewalld:
		return []byte("firewalld-runtime"), nil
	default:
		return b.dumpHost()
	}
}

func (b linuxBackend) dumpHost() ([]byte, error) {
	switch b.kind {
	case v2.FirewallBackendNFT:
		out, err := runCmd(dumpTimeout, "nft", "list", "ruleset")
		if err != nil {
			return nil, nil
		}
		return append([]byte(nftHostMark), out...), nil
	case v2.FirewallBackendIptables:
		return iptablesDump()
	case v2.FirewallBackendFirewalld:
		return firewalldDump()
	case v2.FirewallBackendUFW:
		return ufwDump()
	default:
		return nil, nil
	}
}

func (b linuxBackend) resetOwned() error {
	detachPlusFromForeignInet()
	switch b.kind {
	case v2.FirewallBackendNFT:
		_, _ = runCmd(cmdTimeout, "nft", "delete", "table", "inet", nftTable)
	case v2.FirewallBackendIptables:
		removeIptablesChain("iptables")
		removeIptablesChain("ip6tables")
	case v2.FirewallBackendUFW:
		clearUfwPlusRules()
	case v2.FirewallBackendFirewalld:
		removeFirewalldChain("ipv4", true)
		removeFirewalldChain("ipv6", true)
		_, _ = runCmd(cmdTimeout, "firewall-cmd", "--reload")
	}
	return nil
}

func (b linuxBackend) restore(raw []byte) error {
	if b.kind == v2.FirewallBackendNFT && len(strings.TrimSpace(string(raw))) == 0 {
		_, _ = runCmd(cmdTimeout, "nft", "delete", "table", "inet", nftTable)
		return nil
	}
	if len(raw) == 0 {
		return nil
	}
	switch b.kind {
	case v2.FirewallBackendNFT:
		tmp, err := os.CreateTemp("", "liteplus-nft-*.nft")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		body := raw
		if rest, ok := strings.CutPrefix(string(raw), nftHostMark); ok {
			body = []byte(rest)
			if !strings.Contains(rest, "flush ruleset") {
				body = append([]byte("flush ruleset\n"), body...)
			}
		} else {
			_, _ = runCmd(cmdTimeout, "nft", "delete", "table", "inet", nftTable)
		}
		if _, err := tmp.Write(body); err != nil {
			tmp.Close()
			return err
		}
		tmp.Close()
		_, err = runCmd(dumpTimeout, "nft", "-f", tmp.Name())
		return err
	case v2.FirewallBackendIptables:
		return iptablesRestore(raw)
	case v2.FirewallBackendFirewalld:
		return firewalldRestore(raw)
	case v2.FirewallBackendUFW:
		return ufwRestore(raw)
	default:
		return nil
	}
}

func iptablesDump() ([]byte, error) {
	v4, _ := runCmd(cmdTimeout, "iptables-save")
	v6 := ""
	if lookPath("ip6tables-save") {
		v6, _ = runCmd(cmdTimeout, "ip6tables-save")
	}
	return []byte(v4 + "\n" + iptDumpSep + "\n" + v6), nil
}

func iptablesRestore(raw []byte) error {
	parts := strings.SplitN(string(raw), iptDumpSep, 2)
	restore := func(bin, table string) error {
		if strings.TrimSpace(table) == "" || !lookPath(bin) {
			return nil
		}
		_, err := runCmdStdin(cmdTimeout, strings.TrimSpace(table)+"\n", bin)
		return err
	}
	if err := restore("iptables-restore", parts[0]); err != nil {
		return err
	}
	if len(parts) > 1 {
		return restore("ip6tables-restore", parts[1])
	}
	return nil
}

const (
	nftHostMark   = "NFT_HOST_V1\n"
	ufwDumpMark   = "UFW_FILES_V1\n"
	ufwUserRules  = "/etc/ufw/user.rules"
	ufwUser6Rules = "/etc/ufw/user6.rules"
)

func ufwDump() ([]byte, error) {
	var b strings.Builder
	b.WriteString(ufwDumpMark)
	b.WriteString("INCOMING " + ufwIncomingPolicy() + "\n")
	b.WriteString("----- user.rules -----\n")
	if raw, err := os.ReadFile(ufwUserRules); err == nil {
		b.Write(raw)
		if !strings.HasSuffix(string(raw), "\n") {
			b.WriteByte('\n')
		}
	}
	b.WriteString("----- user6.rules -----\n")
	if raw, err := os.ReadFile(ufwUser6Rules); err == nil {
		b.Write(raw)
	}
	return []byte(b.String()), nil
}

func ufwRestore(raw []byte) error {
	text := string(raw)
	if strings.HasPrefix(text, ufwDumpMark) {
		rest := strings.TrimPrefix(text, ufwDumpMark)
		first, rest, _ := strings.Cut(rest, "\n")
		userPart, user6, has6 := strings.Cut(rest, "\n----- user6.rules -----\n")
		userPart = strings.TrimPrefix(userPart, "----- user.rules -----\n")
		if has6 {
			_ = os.WriteFile(ufwUserRules, []byte(userPart), 0o644)
			_ = os.WriteFile(ufwUser6Rules, []byte(user6), 0o644)
			_, _ = runCmd(dumpTimeout, "ufw", "reload")
		}
		return restoreUfwIncomingPolicy(strings.TrimSpace(strings.TrimPrefix(first, "INCOMING ")))
	}
	first, _, _ := strings.Cut(text, "\n")
	return restoreUfwIncomingPolicy(strings.TrimSpace(strings.TrimPrefix(first, "INCOMING ")))
}

func restoreUfwIncomingPolicy(policy string) error {
	switch policy {
	case "deny", "reject", "allow":
	default:
		return nil
	}
	_, err := runCmd(cmdTimeout, "ufw", "default", policy, "incoming")
	return err
}

func ufwIncomingPolicy() string {
	out, err := runCmd(cmdTimeout, "ufw", "status", "verbose")
	if err != nil {
		return ""
	}
	lower := strings.ToLower(out)
	idx := strings.Index(lower, "(incoming)")
	if idx < 0 {
		return ""
	}
	head := strings.TrimSpace(lower[:idx])
	fields := strings.Fields(head)
	if len(fields) == 0 {
		return ""
	}
	switch fields[len(fields)-1] {
	case "deny", "reject", "allow":
		return fields[len(fields)-1]
	default:
		return ""
	}
}

func scanLinux(kind string) []v2.FirewallHostRule {
	var rules []v2.FirewallHostRule
	switch kind {
	case v2.FirewallBackendUFW:
		out, _ := runCmd(cmdTimeout, "ufw", "status", "numbered")
		apps := ufwAppPorts(out)
		rules = append(rules, parseUFWStatusApps(out, v2.FirewallStackV4, apps)...)
		rules = append(rules, parseUFWStatusApps(out, v2.FirewallStackV6, apps)...)
	case v2.FirewallBackendNFT:
		out, _ := runCmd(cmdTimeout, "nft", "-a", "list", "ruleset")
		rules = append(rules, parseNftRuleset(out)...)
	case v2.FirewallBackendFirewalld:
		v4, _ := runCmd(cmdTimeout, "iptables-save", "-t", "filter")
		v6, _ := runCmd(cmdTimeout, "ip6tables-save", "-t", "filter")
		rules = append(rules, parseIptablesSave(v4, v2.FirewallStackV4, "INPUT")...)
		rules = append(rules, parseIptablesSave(v6, v2.FirewallStackV6, "INPUT")...)
		rules = append(rules, scanFirewalldZone()...)
	default:
		v4, _ := runCmd(cmdTimeout, "iptables-save", "-t", "filter")
		v6, _ := runCmd(cmdTimeout, "ip6tables-save", "-t", "filter")
		rules = append(rules, parseIptablesSave(v4, v2.FirewallStackV4, "INPUT")...)
		rules = append(rules, parseIptablesSave(v6, v2.FirewallStackV6, "INPUT")...)
	}
	return rules
}

func ufwAppPorts(numbered string) map[string]string {
	apps := map[string]string{}
	for _, line := range strings.Split(numbered, "\n") {
		match := ufwLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		name := ufwAppName(match[2])
		if name == "" || apps[name] != "" {
			continue
		}
		if proto, _ := splitPortProto(name); proto != "" {
			continue
		}
		info, err := runCmd(cmdTimeout, "ufw", "app", "info", name)
		if err != nil {
			continue
		}
		if spec := parseUfwAppInfo(info); spec != "" {
			apps[name] = spec
		}
	}
	return apps
}

func scanFirewalldZone() []v2.FirewallHostRule {
	var rules []v2.FirewallHostRule
	seen := map[string]struct{}{}
	add := func(list []v2.FirewallHostRule) {
		for _, rule := range list {
			if rule.Adoptable {
				key := rule.Stack + "|" + rule.Protocol + "|" + rule.Port
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
			}
			rules = append(rules, rule)
		}
	}
	services, _ := runCmd(cmdTimeout, "firewall-cmd", "--list-services")
	for _, name := range strings.Fields(services) {
		info, err := runCmd(cmdTimeout, "firewall-cmd", "--info-service="+name)
		if err != nil {
			continue
		}
		add(parseFirewalldService(name, info))
	}
	ports, _ := runCmd(cmdTimeout, "firewall-cmd", "--list-ports")
	add(parseFirewalldPorts(ports))
	return rules
}

func deleteHostRule(kind string, rule v2.FirewallHostRule) error {
	switch kind {
	case v2.FirewallBackendUFW:
		if idx := strings.TrimPrefix(rule.Comment, "ufw #"); idx != rule.Comment {
			_, err := runCmd(cmdTimeout, "ufw", "--force", "delete", idx)
			return err
		}
	case v2.FirewallBackendNFT:
		fields := strings.Fields(rule.Comment)
		if len(fields) == 5 && fields[0] == "nft" {
			_, err := runCmd(cmdTimeout, "nft", "delete", "rule", fields[1], fields[2], fields[3], "handle", fields[4])
			return err
		}
	case v2.FirewallBackendIptables, v2.FirewallBackendFirewalld:
		if name := strings.TrimPrefix(rule.Comment, "firewalld-service "); name != rule.Comment && name != "" {
			_, err := runCmd(cmdTimeout, "firewall-cmd", "--remove-service="+name)
			return err
		}
		if strings.HasPrefix(rule.Comment, "firewalld-port ") {
			spec := rule.Port + "/" + rule.Protocol
			_, err := runCmd(cmdTimeout, "firewall-cmd", "--remove-port="+spec)
			return err
		}
		args := splitShellArgs(strings.TrimPrefix(rule.Raw, "-A "))
		if len(args) == 0 {
			return nil
		}
		bin := "iptables"
		if rule.Stack == v2.FirewallStackV6 {
			bin = "ip6tables"
		}
		del := append([]string{"-D"}, args...)
		_, err := runCmd(cmdTimeout, bin, del...)
		return err
	}
	return nil
}

func firewalldPortSpec(rule v2.FirewallHostRule) string {
	return rule.Port + "/" + rule.Protocol
}

func deleteFirewalldPermanent(rule v2.FirewallHostRule) error {
	if name := strings.TrimPrefix(rule.Comment, "firewalld-service "); name != rule.Comment && name != "" {
		_, err := runCmd(cmdTimeout, "firewall-cmd", "--permanent", "--remove-service="+name)
		return err
	}
	if strings.HasPrefix(rule.Comment, "firewalld-port ") {
		_, err := runCmd(cmdTimeout, "firewall-cmd", "--permanent", "--remove-port="+firewalldPortSpec(rule))
		return err
	}
	return nil
}

func firewalldDump() ([]byte, error) {
	services, _ := runCmd(cmdTimeout, "firewall-cmd", "--permanent", "--list-services")
	ports, _ := runCmd(cmdTimeout, "firewall-cmd", "--permanent", "--list-ports")
	return []byte(firewalldHostMark + "SERVICES " + strings.TrimSpace(services) + "\nPORTS " + strings.TrimSpace(ports) + "\n"), nil
}

func firewalldRestore(raw []byte) error {
	_, reloadErr := runCmd(cmdTimeout, "firewall-cmd", "--reload")
	services, ports := parseFirewalldHostDump(string(raw))
	var first error
	first = reloadErr
	for _, name := range services {
		if err := firewalldAdd("service", name, true); err != nil && first == nil {
			first = err
		}
		_ = firewalldAdd("service", name, false)
	}
	for _, spec := range ports {
		if err := firewalldAdd("port", spec, true); err != nil && first == nil {
			first = err
		}
		_ = firewalldAdd("port", spec, false)
	}
	return first
}

func firewalldAdd(kind, value string, permanent bool) error {
	if value == "" {
		return nil
	}
	args := []string{}
	if permanent {
		args = append(args, "--permanent")
	}
	switch kind {
	case "service":
		args = append(args, "--add-service="+value)
	default:
		args = append(args, "--add-port="+value)
	}
	_, err := runCmd(cmdTimeout, "firewall-cmd", args...)
	return err
}

func addFirewalldPermanent(rule v2.FirewallHostRule) error {
	if name := strings.TrimPrefix(rule.Comment, "firewalld-service "); name != rule.Comment && name != "" {
		_, err := runCmd(cmdTimeout, "firewall-cmd", "--permanent", "--add-service="+name)
		return err
	}
	if strings.HasPrefix(rule.Comment, "firewalld-port ") {
		_, err := runCmd(cmdTimeout, "firewall-cmd", "--permanent", "--add-port="+firewalldPortSpec(rule))
		return err
	}
	return nil
}

func applyPing(v4, v6 bool) error {
	if stackAllowed(v2.FirewallStackV4) {
		if err := writeSysctl("/proc/sys/net/ipv4/icmp_echo_ignore_all", bool01(v4)); err != nil {
			return err
		}
	}
	if stackAllowed(v2.FirewallStackV6) {
		if err := writeSysctl("/proc/sys/net/ipv6/icmp/echo_ignore_all", bool01(v6)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func pingBlocked(family int) bool {
	path := "/proc/sys/net/ipv4/icmp_echo_ignore_all"
	if family == 6 {
		path = "/proc/sys/net/ipv6/icmp/echo_ignore_all"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "1"
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func writeSysctl(path, value string) error {
	return os.WriteFile(path, []byte(value+"\n"), 0o644)
}

func applyNFT(intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	deleteInetPlusTable()
	if intentIdle(intent) {
		detachPlusFromForeignInet()
		return nil
	}
	if hooks := liveForeignInetInputHooks(); len(hooks) > 0 {
		return attachPlusToForeignInet(intent, holes)
	}
	tmp, err := os.CreateTemp("", "liteplus-nft-*.nft")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(nftTableScript(intent, holes)); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	_, err = runCmd(cmdTimeout, "nft", "-f", tmp.Name())
	return err
}

func nftPlusChainBody(intent v2.FirewallIntent, holes []v2.FirewallHole) string {
	var b strings.Builder
	b.WriteString("    iif lo accept\n")
	b.WriteString("    ct state established,related accept\n")
	if stackAllowed(v2.FirewallStackV4) {
		b.WriteString("    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n")
	}
	if stackAllowed(v2.FirewallStackV6) {
		b.WriteString("    ip6 nexthdr ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	}
	if intent.BlockPing4 && stackAllowed(v2.FirewallStackV4) {
		b.WriteString("    ip protocol icmp icmp type echo-request drop\n")
	}
	if intent.BlockPing6 && stackAllowed(v2.FirewallStackV6) {
		b.WriteString("    ip6 nexthdr ipv6-icmp icmpv6 type echo-request drop\n")
	}
	for _, rule := range enabledRules(intent) {
		eachStackedRule(rule, func(next v2.FirewallRule) {
			b.WriteString("    " + nftRule(next) + "\n")
		})
	}
	if intent.DefaultDeny4 || intent.DefaultDeny6 {
		for _, hole := range liveHoles(intent, holes) {
			eachStackedRule(v2.FirewallRule{Action: v2.FirewallActionAllow, Protocol: hole.Protocol, Port: hole.Port, Stack: hole.Stack, Comment: hole.Comment}, func(next v2.FirewallRule) {
				b.WriteString("    " + nftRule(next) + "\n")
			})
		}
		eachKeepRule(intent, func(rule v2.FirewallRule) {
			b.WriteString("    " + nftRule(rule) + "\n")
		})
		if intent.DefaultDeny4 && stackAllowed(v2.FirewallStackV4) {
			b.WriteString("    meta nfproto ipv4 drop\n")
		}
		if intent.DefaultDeny6 && stackAllowed(v2.FirewallStackV6) {
			b.WriteString("    meta nfproto ipv6 drop\n")
		}
	}
	return b.String()
}

func nftTableScript(intent v2.FirewallIntent, holes []v2.FirewallHole) string {
	var b strings.Builder
	// nft -f appends to an existing chain. Flush first so a previous default-deny
	// drop cannot sit in front of newly allowed ports.
	b.WriteString("table inet " + nftTable + " {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority -150; policy accept;\n")
	b.WriteString("  }\n}\n")
	b.WriteString("flush chain inet " + nftTable + " input\n")
	b.WriteString("table inet " + nftTable + " {\n")
	b.WriteString("  chain input {\n")
	b.WriteString(nftPlusChainBody(intent, holes))
	b.WriteString("  }\n}\n")
	return b.String()
}

func nftAttachScript(hooks []nftInputHook, intent v2.FirewallIntent, holes []v2.FirewallHole) string {
	body := nftPlusChainBody(intent, holes)
	seen := map[string]struct{}{}
	var b strings.Builder
	for _, hook := range hooks {
		key := hook.Family + " " + hook.Table
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		// nft -f appends to an existing chain. A previous default-deny drop
		// would sit in front of newly allowed ports unless we replace the chain.
		b.WriteString("table " + hook.Family + " " + hook.Table + " {\n")
		b.WriteString("  chain " + plusIptablesChain + " {\n")
		b.WriteString("  }\n}\n")
		b.WriteString("flush chain " + hook.Family + " " + hook.Table + " " + plusIptablesChain + "\n")
		b.WriteString("table " + hook.Family + " " + hook.Table + " {\n")
		b.WriteString("  chain " + plusIptablesChain + " {\n")
		b.WriteString(body)
		b.WriteString("  }\n}\n")
	}
	return b.String()
}

func nftRuleTokens(rule v2.FirewallRule) []string {
	tokens := []string{"meta", "nfproto", "ipv4"}
	if rule.Stack == v2.FirewallStackV6 {
		tokens = []string{"meta", "nfproto", "ipv6"}
		if rule.Source != "" {
			tokens = append(tokens, "ip6", "saddr", rule.Source)
		}
	} else if rule.Source != "" {
		tokens = append(tokens, "ip", "saddr", rule.Source)
	}
	tokens = append(tokens, rule.Protocol)
	if !allPorts(rule.Port) {
		port := rule.Port
		if strings.Contains(port, "-") {
			from, to := matchPort(port)
			port = from + "-" + to
		}
		tokens = append(tokens, "dport", port)
	}
	if rule.Action == v2.FirewallActionDeny {
		tokens = append(tokens, "drop")
	} else {
		tokens = append(tokens, "accept")
	}
	if mark := plusRuleMark(rule); mark != "" {
		tokens = append(tokens, "comment", mark)
	}
	return tokens
}

func nftRule(rule v2.FirewallRule) string {
	return strings.Join(nftQuotedTokens(nftRuleTokens(rule)), " ")
}

func plusRuleMark(rule v2.FirewallRule) string {
	for _, candidate := range []string{
		strings.TrimSpace(rule.ID),
		strings.TrimSpace(rule.Comment),
		strings.TrimSpace(rule.Protocol + "-" + rule.Port),
	} {
		id := safeNftCommentMark(candidate)
		if id == "" {
			continue
		}
		if len(id) > 64 {
			id = id[:64]
		}
		return plusComment(id)
	}
	return ""
}

func applyIptables(intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	defer deleteInetPlusTable()
	if stackAllowed(v2.FirewallStackV4) {
		if err := applyIptablesFamily("iptables", v2.FirewallStackV4, intent, holes); err != nil {
			return err
		}
	}
	if stackAllowed(v2.FirewallStackV6) && lookPath("ip6tables") {
		return applyIptablesFamily("ip6tables", v2.FirewallStackV6, intent, holes)
	}
	return nil
}

func removeIptablesChain(bin string) {
	if !lookPath(bin) {
		return
	}
	for i := 0; i < 8; i++ {
		if _, err := runCmd(cmdTimeout, bin, "-D", "INPUT", "-j", iptablesChain); err != nil {
			break
		}
	}
	_, _ = runCmd(cmdTimeout, bin, "-F", iptablesChain)
	_, _ = runCmd(cmdTimeout, bin, "-X", iptablesChain)
}

func applyIptablesFamily(bin, stack string, intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	chain := iptablesChain
	removeIptablesChain(bin)
	if intentIdle(intent) {
		return nil
	}
	if _, err := runCmd(cmdTimeout, bin, "-N", chain); err != nil {
		if _, flushErr := runCmd(cmdTimeout, bin, "-F", chain); flushErr != nil {
			return err
		}
	}
	if _, err := runCmd(cmdTimeout, bin, "-I", "INPUT", "1", "-j", chain); err != nil {
		return err
	}
	add := func(args ...string) error {
		_, err := runCmd(cmdTimeout, bin, append([]string{"-A", chain}, args...)...)
		return err
	}
	if err := add("-i", "lo", "-j", "ACCEPT"); err != nil {
		return err
	}
	if err := add("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
		if err := add("-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
			return err
		}
	}
	if stack == v2.FirewallStackV4 {
		_ = add("-p", "icmp", "--icmp-type", "destination-unreachable", "-j", "ACCEPT")
		_ = add("-p", "icmp", "--icmp-type", "time-exceeded", "-j", "ACCEPT")
		if intent.BlockPing4 {
			_ = add("-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP")
		}
	} else {
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "neighbour-solicitation", "-j", "ACCEPT")
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "neighbour-advertisement", "-j", "ACCEPT")
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "router-solicitation", "-j", "ACCEPT")
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "router-advertisement", "-j", "ACCEPT")
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "packet-too-big", "-j", "ACCEPT")
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "destination-unreachable", "-j", "ACCEPT")
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "time-exceeded", "-j", "ACCEPT")
		_ = add("-p", "ipv6-icmp", "--icmpv6-type", "parameter-problem", "-j", "ACCEPT")
		if intent.BlockPing6 {
			_ = add("-p", "ipv6-icmp", "--icmpv6-type", "echo-request", "-j", "DROP")
		}
	}
	for _, rule := range enabledRules(intent) {
		if !ruleAppliesToStack(rule, stack) {
			continue
		}
		next := rule
		next.Stack = stack
		if err := add(iptablesArgs(next)...); err != nil {
			return err
		}
	}
	deny := (stack == v2.FirewallStackV4 && intent.DefaultDeny4) || (stack == v2.FirewallStackV6 && intent.DefaultDeny6)
	if deny {
		for _, hole := range holes {
			if !holeSafe(hole) || !holeAppliesToStack(hole, stack) {
				continue
			}
			if err := add(iptablesArgs(v2.FirewallRule{Action: v2.FirewallActionAllow, Protocol: hole.Protocol, Port: hole.Port, Stack: stack})...); err != nil {
				return err
			}
		}
		var keepErr error
		eachKeepRule(intent, func(rule v2.FirewallRule) {
			if keepErr != nil || rule.Stack != stack {
				return
			}
			keepErr = add(iptablesArgs(rule)...)
		})
		if keepErr != nil {
			return keepErr
		}
		if err := add("-j", "DROP"); err != nil {
			return err
		}
	}
	return nil
}

func iptablesArgs(rule v2.FirewallRule) []string {
	args := []string{}
	if rule.Source != "" {
		args = append(args, "-s", rule.Source)
	}
	args = append(args, "-p", rule.Protocol)
	if !allPorts(rule.Port) {
		from, to := matchPort(rule.Port)
		if from == to {
			args = append(args, "--dport", from)
		} else {
			args = append(args, "-m", "multiport", "--dports", from+":"+to)
		}
	}
	if mark := plusRuleMark(rule); mark != "" {
		args = append(args, "-m", "comment", "--comment", mark)
	}
	if rule.Action == v2.FirewallActionDeny {
		args = append(args, "-j", "DROP")
	} else {
		args = append(args, "-j", "ACCEPT")
	}
	return args
}

func clearUfwPlusRules() {
	out, _ := runCmd(cmdTimeout, "ufw", "status", "numbered")
	var indexes []int
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "lite-plus:") {
			continue
		}
		if match := ufwLineRe.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			if n, err := strconv.Atoi(match[1]); err == nil {
				indexes = append(indexes, n)
			}
		}
	}
	for i := len(indexes) - 1; i >= 0; i-- {
		_, _ = runCmd(cmdTimeout, "ufw", "--force", "delete", strconv.Itoa(indexes[i]))
	}
}

func applyUFWFamily(stack string, items []ufwQueuedRule, defaultDeny bool) error {
	if len(items) == 0 && !defaultDeny {
		return nil
	}
	statusOut, err := runCmd(cmdTimeout, "ufw", "status", "numbered")
	if err != nil {
		return err
	}
	toInsert, appendDrop, err := planUFWFamily(statusOut, stack, items, defaultDeny)
	if err != nil {
		return err
	}
	n4, n6 := parseUFWRuleCounts(statusOut)
	existingCount := n4
	pos := 1
	if stack == v2.FirewallStackV6 {
		existingCount = n6
		pos = n4 + 1
	}
	for _, item := range toInsert {
		if existingCount == 0 {
			out, err := runCmd(cmdTimeout, "ufw", item.args...)
			if err != nil {
				return err
			}
			if !ufwOutputAdded(out) {
				return fmt.Errorf("ufw 规则 %s/%s 与宿主机已有规则冲突，请先接管或清理宿主机规则", item.rule.Port, item.rule.Protocol)
			}
			continue
		}
		insertArgs := append([]string{"insert", strconv.Itoa(pos)}, item.args...)
		out, err := runCmd(cmdTimeout, "ufw", insertArgs...)
		if err != nil {
			return err
		}
		if ufwOutputInserted(out) {
			pos++
			continue
		}
		return fmt.Errorf("ufw 规则 %s/%s 与宿主机已有规则冲突，请先接管或清理宿主机规则", item.rule.Port, item.rule.Protocol)
	}
	if !defaultDeny {
		return nil
	}
	dropArgs := ufwDropAll(stack)
	if existingCount == 0 || appendDrop {
		out, err := runCmd(cmdTimeout, "ufw", dropArgs...)
		if err != nil {
			return err
		}
		if !ufwOutputAdded(out) {
			return fmt.Errorf("ufw 默认拒绝规则与宿主机已有规则冲突，请先接管或清理宿主机规则")
		}
		return nil
	}
	insertArgs := append([]string{"insert", strconv.Itoa(pos)}, dropArgs...)
	out, err := runCmd(cmdTimeout, "ufw", insertArgs...)
	if err != nil {
		return err
	}
	if !ufwOutputInserted(out) {
		return fmt.Errorf("ufw 默认拒绝规则与宿主机已有规则冲突，请先接管或清理宿主机规则")
	}
	return nil
}

func applyUFW(intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	clearUfwPlusRules()
	if intentIdle(intent) {
		return nil
	}
	var v4Items, v6Items []ufwQueuedRule
	seen := map[string]struct{}{}
	enqueue := func(rule v2.FirewallRule) {
		eachStackedRule(rule, func(next v2.FirewallRule) {
			key := ufwRuleMatchKey(next)
			if _, dup := seen[key]; dup {
				return
			}
			seen[key] = struct{}{}
			item := ufwQueuedRule{
				args:   ufwArgs(next),
				isDeny: next.Action == v2.FirewallActionDeny,
				rule:   next,
			}
			if next.Stack == v2.FirewallStackV6 {
				v6Items = append(v6Items, item)
			} else {
				v4Items = append(v4Items, item)
			}
		})
	}
	for _, rule := range enabledRules(intent) {
		enqueue(rule)
	}
	if intent.DefaultDeny4 || intent.DefaultDeny6 {
		for _, hole := range holes {
			if !holeSafe(hole) {
				continue
			}
			enqueue(v2.FirewallRule{
				Action:   v2.FirewallActionAllow,
				Protocol: hole.Protocol,
				Port:     hole.Port,
				Stack:    hole.Stack,
				Comment:  hole.Comment,
				ID:       "hole",
			})
		}
		eachKeepRule(intent, func(rule v2.FirewallRule) {
			enqueue(rule)
		})
	}
	deny4 := intent.DefaultDeny4 && stackAllowed(v2.FirewallStackV4)
	deny6 := intent.DefaultDeny6 && stackAllowed(v2.FirewallStackV6)
	if err := applyUFWFamily(v2.FirewallStackV4, v4Items, deny4); err != nil {
		return err
	}
	return applyUFWFamily(v2.FirewallStackV6, v6Items, deny6)
}

func ufwDropAll(stack string) []string {
	from := "0.0.0.0/0"
	id := "drop-v4"
	if stack == v2.FirewallStackV6 {
		from = "::/0"
		id = "drop-v6"
	}
	return []string{"deny", "in", "from", from, "to", "any", "comment", plusComment(id)}
}

func ufwArgs(rule v2.FirewallRule) []string {
	action := "allow"
	if rule.Action == v2.FirewallActionDeny {
		action = "deny"
	}
	args := []string{action, "proto", rule.Protocol}
	if rule.Source != "" {
		args = append(args, "from", rule.Source)
	} else if rule.Stack == v2.FirewallStackV4 {
		args = append(args, "from", "0.0.0.0/0")
	} else {
		args = append(args, "from", "::/0")
	}
	args = append(args, "to", "any")
	if !allPorts(rule.Port) {
		args = append(args, "port", canonicalUFWPort(rule.Port))
	}
	args = append(args, "comment", plusComment(rule.ID))
	return args
}

func applyFirewalld(intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	// Apply runtime rules only before watchdogOK(); permanent direct rules are
	// committed in commitApplied() after watchdog succeeds so firewall-cmd
	// --reload truly rolls back to the last known-good state on failure.
	return applyFirewalldScope(intent, holes, false)
}

func applyFirewalldScope(intent v2.FirewallIntent, holes []v2.FirewallHole, permanent bool) error {
	removeFirewalldChain("ipv4", permanent)
	removeFirewalldChain("ipv6", permanent)
	if intentIdle(intent) {
		return nil
	}
	prio := 1
	add := func(family string, args []string) error {
		cmd := append([]string{"--add-rule", family, "filter", iptablesChain, strconv.Itoa(prio)}, args...)
		prio++
		return firewalldDirect(permanent, cmd...)
	}
	if stackAllowed(v2.FirewallStackV4) {
		if err := firewalldDirect(permanent, "--add-chain", "ipv4", "filter", iptablesChain); err != nil {
			return err
		}
		if err := firewalldDirect(permanent, "--add-rule", "ipv4", "filter", "INPUT", "0", "-j", iptablesChain); err != nil {
			return err
		}
		if err := add("ipv4", []string{"-i", "lo", "-j", "ACCEPT"}); err != nil {
			return err
		}
		if err := add("ipv4", []string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}); err != nil {
			if err := add("ipv4", []string{"-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"}); err != nil {
				return err
			}
		}
		_ = add("ipv4", []string{"-p", "icmp", "--icmp-type", "destination-unreachable", "-j", "ACCEPT"})
		_ = add("ipv4", []string{"-p", "icmp", "--icmp-type", "time-exceeded", "-j", "ACCEPT"})
		if intent.BlockPing4 {
			_ = add("ipv4", []string{"-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"})
		}
	}
	if stackAllowed(v2.FirewallStackV6) {
		if err := firewalldDirect(permanent, "--add-chain", "ipv6", "filter", iptablesChain); err != nil {
			return err
		}
		if err := firewalldDirect(permanent, "--add-rule", "ipv6", "filter", "INPUT", "0", "-j", iptablesChain); err != nil {
			return err
		}
		if err := add("ipv6", []string{"-i", "lo", "-j", "ACCEPT"}); err != nil {
			return err
		}
		if err := add("ipv6", []string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}); err != nil {
			if err := add("ipv6", []string{"-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"}); err != nil {
				return err
			}
		}
		_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "neighbour-solicitation", "-j", "ACCEPT"})
		_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "neighbour-advertisement", "-j", "ACCEPT"})
		_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "router-solicitation", "-j", "ACCEPT"})
		_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "router-advertisement", "-j", "ACCEPT"})
		_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "packet-too-big", "-j", "ACCEPT"})
		_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "destination-unreachable", "-j", "ACCEPT"})
		_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "time-exceeded", "-j", "ACCEPT"})
		if intent.BlockPing6 {
			_ = add("ipv6", []string{"-p", "ipv6-icmp", "--icmpv6-type", "echo-request", "-j", "DROP"})
		}
	}
	for _, rule := range enabledRules(intent) {
		var addErr error
		eachStackedRule(rule, func(next v2.FirewallRule) {
			if addErr != nil {
				return
			}
			family := "ipv4"
			if next.Stack == v2.FirewallStackV6 {
				family = "ipv6"
			}
			addErr = add(family, iptablesArgs(next))
		})
		if addErr != nil {
			return addErr
		}
	}
	if intent.DefaultDeny4 || intent.DefaultDeny6 {
		for _, hole := range holes {
			if !holeSafe(hole) {
				continue
			}
			var holeErr error
			eachStackedRule(v2.FirewallRule{Action: v2.FirewallActionAllow, Protocol: hole.Protocol, Port: hole.Port, Stack: hole.Stack}, func(next v2.FirewallRule) {
				if holeErr != nil {
					return
				}
				family := "ipv4"
				if next.Stack == v2.FirewallStackV6 {
					family = "ipv6"
				}
				holeErr = add(family, iptablesArgs(next))
			})
			if holeErr != nil {
				return holeErr
			}
		}
		var keepErr error
		eachKeepRule(intent, func(rule v2.FirewallRule) {
			if keepErr != nil {
				return
			}
			family := "ipv4"
			if rule.Stack == v2.FirewallStackV6 {
				family = "ipv6"
			}
			keepErr = add(family, iptablesArgs(rule))
		})
		if keepErr != nil {
			return keepErr
		}
		if intent.DefaultDeny4 && stackAllowed(v2.FirewallStackV4) {
			if err := add("ipv4", []string{"-j", "DROP"}); err != nil {
				return err
			}
		}
		if intent.DefaultDeny6 && stackAllowed(v2.FirewallStackV6) {
			if err := add("ipv6", []string{"-j", "DROP"}); err != nil {
				return err
			}
		}
	}
	return nil
}

func removeFirewalldChain(family string, permanent bool) {
	_ = firewalldDirect(permanent, "--remove-rules", family, "filter", iptablesChain)
	_ = firewalldDirect(permanent, "--remove-rule", family, "filter", "INPUT", "0", "-j", iptablesChain)
	_ = firewalldDirect(permanent, "--remove-chain", family, "filter", iptablesChain)
}

func firewalldDirect(permanent bool, args ...string) error {
	cmd := append([]string{"--direct"}, args...)
	if permanent {
		cmd = append([]string{"--permanent"}, cmd...)
	}
	_, err := runCmd(cmdTimeout, "firewall-cmd", cmd...)
	return err
}

func ufwRuleIndex(comment string) int {
	raw := strings.TrimSpace(strings.TrimPrefix(comment, "ufw #"))
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0
	}
	return n
}

func splitShellArgs(raw string) []string {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}
		if quote != 0 {
			if c == '\\' && quote == '"' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			inToken = true
			continue
		}
		switch c {
		case '\\':
			escaped = true
			inToken = true
		case '"', '\'':
			quote = c
			inToken = true
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}
