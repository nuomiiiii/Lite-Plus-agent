//go:build linux

package firewall

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func probeOwnedWatch() (stale, live bool) {
	prev := persistedBackend()
	kind := watchBackendKind()
	plusTable, plusErr := listPlusInetTable()
	leftover := plusErr == nil && nftTableLooksPresent(plusTable)
	hooks := liveForeignInetInputHooks()
	inetJumpLive := inetPlusJumpLive(hooks)
	iptablesLive := false
	if kind == v2.FirewallBackendIptables || kind == v2.FirewallBackendFirewalld {
		iptablesLive = iptablesPlusLive()
	}
	hostOwns := watchHostOwns(kind, leftover)
	if plusRulesStaleDecision(kind, leftover, hostOwns, iptablesLive, len(hooks) > 0, inetJumpLive) {
		return true, false
	}
	if prev != "" && prev != kind {
		return false, false
	}
	switch kind {
	case v2.FirewallBackendUFW:
		return false, ufwPlusLive()
	case v2.FirewallBackendFirewalld:
		if iptablesLive {
			return false, true
		}
		return false, firewalldDirectLive()
	case v2.FirewallBackendIptables:
		return false, iptablesLive
	case v2.FirewallBackendNFT:
		if len(hooks) == 0 {
			return false, plusErr == nil && nftTableLooksLive(plusTable, nftPersistWantsBaseAllows())
		}
		return false, inetJumpLive
	default:
		return false, true
	}
}

func watchBackendKind() string {
	persisted := persistedBackend()
	if persisted != v2.FirewallBackendUFW && ufwActive() {
		rememberAppliedBackend(v2.FirewallBackendUFW)
		return v2.FirewallBackendUFW
	}
	if persisted == v2.FirewallBackendUFW {
		if ufwInactiveByConf() {
			persisted = ""
		} else {
			return v2.FirewallBackendUFW
		}
	}
	if persisted != v2.FirewallBackendFirewalld && firewalldActive() {
		rememberAppliedBackend(v2.FirewallBackendFirewalld)
		return v2.FirewallBackendFirewalld
	}
	if persisted == v2.FirewallBackendFirewalld {
		if !firewalldRuntimePresent() {
			persisted = ""
		} else {
			return v2.FirewallBackendFirewalld
		}
	}
	if persisted != "" && persisted != v2.FirewallBackendNone {
		return persisted
	}
	kind := detectLinuxBackend()
	rememberAppliedBackend(kind)
	return kind
}

func persistedBackend() string {
	state := loadPersist()
	if state == nil {
		return ""
	}
	return state.AppliedBackend
}

func rememberAppliedBackend(kind string) {
	if kind == "" || kind == v2.FirewallBackendNone {
		return
	}
	state := loadPersist()
	if state == nil || state.AppliedBackend == kind {
		return
	}
	state.AppliedBackend = kind
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	_ = os.WriteFile(statePath(), raw, 0o600)
}

func watchHostOwns(kind string, leftover bool) bool {
	switch kind {
	case v2.FirewallBackendUFW:
		return false
	case v2.FirewallBackendIptables:
		return true
	case v2.FirewallBackendFirewalld:
		return leftover
	case v2.FirewallBackendNFT:
		return leftover && hostOwnsIptablesFilter()
	default:
		return false
	}
}

func ufwFileHasMark(raw []byte, mark string) bool {
	if len(raw) == 0 {
		return false
	}
	text := string(raw)
	if strings.Contains(text, mark) {
		return true
	}
	// UFW stores rule comments hex-encoded in /etc/ufw/user*.rules.
	return strings.Contains(strings.ToLower(text), hex.EncodeToString([]byte(mark)))
}

func ufwPlusLive() bool {
	rawV4, _ := os.ReadFile(ufwUserRules)
	rawV6, _ := os.ReadFile(ufwUser6Rules)
	state := loadPersist()
	if state == nil {
		if ufwFileHasMark(rawV4, plusCommentMark) || ufwFileHasMark(rawV6, plusCommentMark) {
			return true
		}
		out, err := runCmd(cmdTimeout, "ufw", "status", "numbered")
		return err == nil && strings.Contains(out, plusCommentMark)
	}
	deny4 := state.Intent.DefaultDeny4 && stackAllowed(v2.FirewallStackV4)
	deny6 := state.Intent.DefaultDeny6 && stackAllowed(v2.FirewallStackV6)
	var v4Rules, v6Rules []v2.FirewallRule
	for _, rule := range enabledRules(state.Intent) {
		eachStackedRule(rule, func(next v2.FirewallRule) {
			if next.Stack == v2.FirewallStackV6 {
				v6Rules = append(v6Rules, next)
			} else {
				v4Rules = append(v4Rules, next)
			}
		})
	}
	wantV4 := deny4 || len(v4Rules) > 0
	wantV6 := deny6 || len(v6Rules) > 0
	if !wantV4 && !wantV6 {
		// Intent only toggles sysctl ping or targets absent IP stacks; UFW holds 0 rules.
		return true
	}
	if deny4 && !ufwFileHasMark(rawV4, plusComment("drop-v4")) {
		return false
	}
	if deny6 && !ufwFileHasMark(rawV6, plusComment("drop-v6")) {
		return false
	}
	v4Marked := !wantV4 || ufwFileHasMark(rawV4, plusCommentMark)
	v6Marked := !wantV6 || ufwFileHasMark(rawV6, plusCommentMark)
	if v4Marked && v6Marked {
		return true
	}
	// Fallback when DefaultDeny is off and all enabled Plus allows on a family
	// were intentionally preserved as pre-existing host UFW allow rules.
	out, err := runCmd(cmdTimeout, "ufw", "status", "numbered")
	if err != nil {
		return false
	}
	familyOK := func(stack string, want bool, marked bool, rules []v2.FirewallRule) bool {
		if !want || marked {
			return true
		}
		if strings.Contains(out, plusCommentMark) {
			for _, line := range strings.Split(out, "\n") {
				if !strings.Contains(line, plusCommentMark) {
					continue
				}
				if (stack == v2.FirewallStackV6) == ufwLineIsV6(line) {
					return true
				}
			}
		}
		if len(rules) == 0 {
			return false
		}
		for _, r := range rules {
			if r.Action == v2.FirewallActionDeny || !ufwHostAllowMatches(out, stack, r) {
				return false
			}
		}
		return true
	}
	return familyOK(v2.FirewallStackV4, wantV4, v4Marked, v4Rules) &&
		familyOK(v2.FirewallStackV6, wantV6, v6Marked, v6Rules)
}
