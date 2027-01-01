package firewall

import (
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

var (
	opMu         sync.Mutex
	pkgInstallMu sync.Mutex
)

const stateFileName = "firewall-state.json"

type backend interface {
	name() string
	snapshot() v2.FirewallResultParams
	apply(intent v2.FirewallIntent, holes []v2.FirewallHole) error
	adopt(keys []string) error
	dump() ([]byte, error)
	dumpHost() ([]byte, error)
	restore([]byte) error
	resetOwned() error
}

type commitBackend interface {
	snapshotCommit() ([]byte, bool)
	commitApplied(intent v2.FirewallIntent, holes []v2.FirewallHole) error
	restoreCommit(raw []byte, existed bool)
}

func Snapshot() v2.FirewallResultParams {
	opMu.Lock()
	defer opMu.Unlock()
	if stacksChangedSincePersist() {
		if err := restorePersistedLocked(); err != nil {
			log.Printf("firewall restore after stack change: %v", err)
		}
	}
	return withStacks(currentBackend().snapshot())
}

func InstallNftables() v2.FirewallResultParams {
	opMu.Lock()
	defer opMu.Unlock()
	return withStacks(installNftables())
}

func Apply(intent v2.FirewallIntent, holes []v2.FirewallHole) v2.FirewallResultParams {
	opMu.Lock()
	defer opMu.Unlock()
	unifyPairedPolicy(&intent)
	eng := currentBackend()
	result := withStacks(eng.snapshot())
	result.Kind = v2.FirewallKindApply
	result.Revision = intent.Revision
	if !result.Supported || !result.Privileged {
		result.Status = v2.FirewallStatusUnsupported
		if result.Error == "" {
			result.Error = "当前环境无法应用防火墙规则"
		}
		return result
	}
	if (intent.DefaultDeny4 || intent.DefaultDeny6) && defaultDenyConflict(result) {
		result.Status = v2.FirewallStatusError
		result.Error = "default deny conflicts with ufw or firewalld"
		result.DefaultDenyBlocked = true
		result.DefaultDenyBlockReason = result.Error
		return result
	}
	if len(holes) == 0 {
		holes = holesFromIntent(intent)
	}
	holes = liveHoles(intent, holes)
	prev, _ := eng.dump()
	ping4, ping6 := captureAux()
	needSSH := keepPort(intent.SshPort) != ""
	sshChanged := false
	var sshSnap sshConfigSnap
	if needSSH {
		sshSnap = snapshotSSHConfigs()
	}
	if err := eng.apply(intent, holes); err != nil {
		rollbackApply(prev, ping4, ping6)
		result.Status = v2.FirewallStatusError
		result.Error = err.Error()
		return result
	}
	if needSSH {
		var err error
		sshChanged, err = syncSSHListenPort(intent.SshPort)
		if err != nil {
			if sshChanged {
				restoreSSHConfigs(sshSnap)
			}
			rollbackApply(prev, ping4, ping6)
			result.Status = v2.FirewallStatusError
			result.Error = err.Error()
			return result
		}
	}
	if !watchdogOK() {
		if sshChanged {
			restoreSSHConfigs(sshSnap)
		}
		rollbackApply(prev, ping4, ping6)
		result.Status = v2.FirewallStatusRolledBack
		result.Error = "agent lost the control plane after apply; previous rules restored"
		return result
	}
	cb, hasCommit := eng.(commitBackend)
	var commitSnap []byte
	var commitExisted bool
	if hasCommit {
		commitSnap, commitExisted = cb.snapshotCommit()
		if err := cb.commitApplied(intent, holes); err != nil {
			cb.restoreCommit(commitSnap, commitExisted)
			if sshChanged {
				restoreSSHConfigs(sshSnap)
			}
			rollbackApply(prev, ping4, ping6)
			result.Status = v2.FirewallStatusError
			result.Error = err.Error()
			return result
		}
	}
	if port := sshPortOf(intent); port != "" {
		intent.SshPort = port
	}
	if err := persistApplied(intent, holes, eng.name()); err != nil {
		if hasCommit {
			cb.restoreCommit(commitSnap, commitExisted)
		}
		if sshChanged {
			restoreSSHConfigs(sshSnap)
		}
		rollbackApply(prev, ping4, ping6)
		result.Status = v2.FirewallStatusError
		result.Error = err.Error()
		return result
	}
	_ = persistBootLocked(eng, intent, holes)
	_ = RestoreProtectionLocked()
	live := withStacks(eng.snapshot())
	live.Kind = v2.FirewallKindApply
	live.Status = v2.FirewallStatusOK
	live.Revision = intent.Revision
	live.AppliedRules = enabledRules(intent)
	live.BlockPing4 = intent.BlockPing4
	live.BlockPing6 = intent.BlockPing6
	live.DefaultDeny4 = intent.DefaultDeny4
	live.DefaultDeny6 = intent.DefaultDeny6
	live.SshPort = sshPortOf(intent)
	live.KeepRules = keepRules(intent)
	return live
}

func Adopt(keys []string) v2.FirewallResultParams {
	opMu.Lock()
	defer opMu.Unlock()
	eng := currentBackend()
	result := withStacks(eng.snapshot())
	result.Kind = v2.FirewallKindAdopt
	if !result.Supported || !result.Privileged {
		result.Status = v2.FirewallStatusUnsupported
		return result
	}
	prev, _ := eng.dumpHost()
	if err := eng.adopt(keys); err != nil {
		rollbackAdopt(prev)
		result.Status = v2.FirewallStatusError
		result.Error = err.Error()
		return result
	}
	if !watchdogOK() {
		rollbackAdopt(prev)
		result.Status = v2.FirewallStatusRolledBack
		result.Error = "agent lost the control plane after adopt; previous rules restored"
		return result
	}
	live := withStacks(eng.snapshot())
	live.Kind = v2.FirewallKindAdopt
	live.Status = v2.FirewallStatusOK
	return live
}

func defaultDenyBlocked(backend string, outer []string) bool {
	if backend == v2.FirewallBackendUFW || backend == v2.FirewallBackendFirewalld {
		return false
	}
	for _, name := range outer {
		if name == v2.FirewallBackendUFW || name == v2.FirewallBackendFirewalld {
			return true
		}
	}
	return false
}

func defaultDenyConflict(snapshot v2.FirewallResultParams) bool {
	return defaultDenyBlocked(snapshot.Backend, snapshot.OuterManagers)
}

func withStacks(result v2.FirewallResultParams) v2.FirewallResultParams {
	v4, v6 := stackPresent()
	result.HasStacks = true
	result.StackV4 = v4
	result.StackV6 = v6
	return result
}

func stackPresent() (v4, v6 bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		if known4, known6, ok := lastKnownStacks(); ok {
			return known4, known6
		}
		return false, false
	}
	return stacksFromAddrs(addrs)
}

func lastKnownStacks() (v4, v6 bool, ok bool) {
	state := loadPersist()
	if state == nil || !state.AppliedStacks {
		return false, false, false
	}
	return state.AppliedV4, state.AppliedV6, true
}

func stacksFromAddrs(addrs []net.Addr) (v4, v6 bool) {
	for _, addr := range addrs {
		ip := addrIP(addr)
		if !usableFirewallIP(ip) {
			continue
		}
		if ip.To4() != nil {
			v4 = true
			continue
		}
		v6 = true
	}
	return v4, v6
}

func addrIP(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

func usableFirewallIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified()
}

func stackAllowed(stack string) bool {
	v4, v6 := stackPresent()
	if stack == v2.FirewallStackV6 {
		return v6
	}
	return v4
}

func enabledRules(intent v2.FirewallIntent) []v2.FirewallRule {
	rules := append([]v2.FirewallRule(nil), intent.Rules...)
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Priority == rules[j].Priority {
			return rules[i].ID < rules[j].ID
		}
		return rules[i].Priority < rules[j].Priority
	})
	out := make([]v2.FirewallRule, 0, len(rules))
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
		rule.Protocol = strings.ToLower(strings.TrimSpace(rule.Protocol))
		rule.Stack = strings.ToLower(strings.TrimSpace(rule.Stack))
		rule.Port = strings.TrimSpace(rule.Port)
		rule.Source = strings.TrimSpace(rule.Source)
		if ruleSafe(rule) {
			out = append(out, rule)
		}
	}
	return out
}

type persistedFirewall struct {
	Intent         v2.FirewallIntent `json:"intent"`
	ListenHoles    []v2.FirewallHole `json:"listen_holes,omitempty"`
	UfwIncoming    string            `json:"ufw_incoming,omitempty"`
	WindowsPolicy  string            `json:"windows_policy,omitempty"`
	AppliedStacks  bool              `json:"applied_stacks,omitempty"`
	AppliedV4      bool              `json:"applied_v4,omitempty"`
	AppliedV6      bool              `json:"applied_v6,omitempty"`
	AppliedBackend string            `json:"applied_backend,omitempty"`
}

var lastWindowsPolicy string

func rollbackApply(prev []byte, ping4, ping6 bool) {
	if len(prev) > 0 {
		_ = currentBackend().restore(prev)
	}
	restoreAux(ping4, ping6)
	if loadPersist() != nil {
		_ = restorePersistedLocked()
		return
	}
	_ = currentBackend().resetOwned()
	_ = persistBootLocked(currentBackend(), v2.FirewallIntent{}, nil)
}

func rollbackAdopt(prev []byte) {
	if len(prev) > 0 {
		_ = currentBackend().restore(prev)
	}
	_ = restorePersistedLocked()
}

func RestorePersisted() error {
	opMu.Lock()
	defer opMu.Unlock()
	return restorePersistedLocked()
}

func restorePersistedLocked() error {
	state := loadPersist()
	if state == nil {
		return RestoreProtectionLocked()
	}
	v2.UnifyPairedPolicy(&state.Intent)
	lastWindowsPolicy = state.WindowsPolicy
	if !watchReady() {
		return nil
	}
	eng := currentBackend()
	if eng.name() == v2.FirewallBackendNone {
		return nil
	}
	if port := sshPortOf(state.Intent); port != "" {
		state.Intent.SshPort = port
	}
	holes := liveHoles(state.Intent, mergeHoles(state.ListenHoles, holesFromIntent(state.Intent)))
	prev, _ := eng.dump()
	ping4, ping6 := captureAux()
	if err := eng.apply(state.Intent, holes); err != nil {
		if len(prev) > 0 {
			_ = eng.restore(prev)
		}
		restoreAux(ping4, ping6)
		return err
	}
	if cb, ok := eng.(commitBackend); ok {
		commitSnap, commitExisted := cb.snapshotCommit()
		if err := cb.commitApplied(state.Intent, holes); err != nil {
			cb.restoreCommit(commitSnap, commitExisted)
			if len(prev) > 0 {
				_ = eng.restore(prev)
			}
			restoreAux(ping4, ping6)
			return err
		}
	}
	_ = persistApplied(state.Intent, holes, eng.name())
	if err := persistBootLocked(eng, state.Intent, holes); err != nil {
		return err
	}
	return RestoreProtectionLocked()
}

func holesFromIntent(intent v2.FirewallIntent) []v2.FirewallHole {
	if !intent.DefaultDeny4 && !intent.DefaultDeny6 {
		return nil
	}
	// Inbound-linked allows are already in intent.Rules. Copying them into
	// listen holes made Plus write the same ACCEPT twice when 同时放行 is on.
	return nil
}

func allowCoversHole(intent v2.FirewallIntent, hole v2.FirewallHole) bool {
	for _, rule := range enabledRules(intent) {
		if strings.EqualFold(strings.TrimSpace(rule.Action), v2.FirewallActionDeny) {
			continue
		}
		if strings.TrimSpace(rule.Source) != "" {
			continue
		}
		if hole.Stack != "" && !ruleAppliesToStack(rule, hole.Stack) {
			continue
		}
		if !strings.EqualFold(rule.Protocol, hole.Protocol) {
			continue
		}
		if !allPorts(rule.Port) && rule.Port != hole.Port {
			continue
		}
		return true
	}
	return false
}

func canonicalHole(hole v2.FirewallHole) v2.FirewallHole {
	hole.Protocol = strings.ToLower(strings.TrimSpace(hole.Protocol))
	hole.Stack = strings.ToLower(strings.TrimSpace(hole.Stack))
	hole.Port = strings.TrimSpace(hole.Port)
	return hole
}

func liveHoles(intent v2.FirewallIntent, holes []v2.FirewallHole) []v2.FirewallHole {
	if len(holes) == 0 {
		return nil
	}
	out := make([]v2.FirewallHole, 0, len(holes))
	for _, hole := range holes {
		hole = canonicalHole(hole)
		if !holeSafe(hole) || allowCoversHole(intent, hole) {
			continue
		}
		out = append(out, hole)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeHoles(groups ...[]v2.FirewallHole) []v2.FirewallHole {
	seen := map[string]struct{}{}
	out := make([]v2.FirewallHole, 0)
	for _, group := range groups {
		for _, hole := range group {
			hole = canonicalHole(hole)
			if !holeSafe(hole) {
				continue
			}
			key := hole.Stack + "|" + hole.Protocol + "|" + hole.Port
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, hole)
		}
	}
	return out
}

func intentIdle(intent v2.FirewallIntent) bool {
	if intent.BlockPing4 || intent.BlockPing6 || intent.DefaultDeny4 || intent.DefaultDeny6 {
		return false
	}
	for _, rule := range intent.Rules {
		if rule.Enabled {
			return false
		}
	}
	return true
}

func unifyPairedPolicy(intent *v2.FirewallIntent) {
	v2.UnifyPairedPolicy(intent)
}

func stacksChangedSincePersist() bool {
	state := loadPersist()
	if state == nil {
		return false
	}
	v4, v6 := stackPresent()
	if !state.AppliedStacks {
		return true
	}
	return v4 != state.AppliedV4 || v6 != state.AppliedV6
}

func persistState(intent v2.FirewallIntent, holes []v2.FirewallHole) error {
	return persistApplied(intent, holes, currentBackend().name())
}

func persistApplied(intent v2.FirewallIntent, holes []v2.FirewallHole, backend string) error {
	unifyPairedPolicy(&intent)
	v4, v6 := stackPresent()
	state := persistedFirewall{
		Intent:         intent,
		ListenHoles:    holes,
		WindowsPolicy:  lastWindowsPolicy,
		AppliedStacks:  true,
		AppliedV4:      v4,
		AppliedV6:      v6,
		AppliedBackend: backend,
	}
	if prev := loadPersist(); prev != nil {
		if state.WindowsPolicy == "" {
			state.WindowsPolicy = prev.WindowsPolicy
		}
		if (state.AppliedBackend == "" || state.AppliedBackend == v2.FirewallBackendNone) && prev.AppliedBackend != "" {
			state.AppliedBackend = prev.AppliedBackend
		}
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	path := statePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func loadPersist() *persistedFirewall {
	raw, err := os.ReadFile(statePath())
	if err != nil {
		return nil
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) != nil {
		return nil
	}
	if _, ok := probe["intent"]; ok {
		var state persistedFirewall
		if json.Unmarshal(raw, &state) != nil {
			return nil
		}
		return &state
	}
	var intent v2.FirewallIntent
	if json.Unmarshal(raw, &intent) != nil {
		return nil
	}
	return &persistedFirewall{Intent: intent}
}

func statePath() string {
	dir := strings.TrimSpace(os.Getenv("AGENT_DATA_DIR"))
	if dir == "" {
		if home, err := os.UserConfigDir(); err == nil && home != "" {
			dir = filepath.Join(home, "lite-plus-agent")
		} else {
			dir = os.TempDir()
		}
	}
	return filepath.Join(dir, stateFileName)
}

func matchPort(value string) (string, string) {
	from, to, ok := strings.Cut(value, "-")
	if !ok {
		return value, value
	}
	return from, to
}
