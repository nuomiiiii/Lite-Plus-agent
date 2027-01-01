package firewall

import (
	"strings"
	"testing"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func TestKeepRulesAreVisibleAllows(t *testing.T) {
	rules := keepRules(v2.FirewallIntent{})
	if len(rules) == 0 {
		t.Skip("no keep holes on this OS")
	}
	for _, rule := range rules {
		if rule.Origin != v2.FirewallOriginKeep || rule.Action != v2.FirewallActionAllow || rule.Protocol != v2.FirewallProtoTCP || rule.Port == "" || rule.Comment == "" {
			t.Fatalf("%+v", rule)
		}
	}
}

func TestEachKeepRuleFollowsDefaultDeny(t *testing.T) {
	var off int
	eachKeepRule(v2.FirewallIntent{}, func(v2.FirewallRule) { off++ })
	if off != 0 {
		t.Fatalf("deny off must not emit keep: %d", off)
	}
	if len(keepRules(v2.FirewallIntent{})) == 0 {
		return
	}
	var on int
	eachKeepRule(v2.FirewallIntent{DefaultDeny4: true, DefaultDeny6: true}, func(v2.FirewallRule) { on++ })
	if on == 0 {
		t.Fatal("deny on must emit keep holes")
	}
}

func TestKeepRulesUseIntentSSHPort(t *testing.T) {
	rules := keepRules(v2.FirewallIntent{SshPort: "2222"})
	var ssh int
	for _, rule := range rules {
		if rule.Comment != "SSH" {
			continue
		}
		ssh++
		if rule.Port != "2222" || rule.Origin != v2.FirewallOriginKeep || rule.Action != v2.FirewallActionAllow {
			t.Fatalf("%+v", rule)
		}
	}
	if ssh == 0 {
		t.Fatal("configured ssh port must emit a keep allow")
	}
	eachKeepRule(v2.FirewallIntent{DefaultDeny4: true, DefaultDeny6: true, SshPort: "2222"}, func(rule v2.FirewallRule) {
		if rule.Comment == "SSH" && rule.Port != "2222" {
			t.Fatalf("deny keep must follow ssh port: %+v", rule)
		}
	})
}

func TestKeepRulesOmitSSH(t *testing.T) {
	rules := keepRules(v2.FirewallIntent{OmitKeep: []string{"ssh"}, SshPort: "2222"})
	for _, rule := range rules {
		if strings.EqualFold(rule.Comment, "SSH") {
			t.Fatalf("omitted ssh keep still present: %+v", rule)
		}
	}
	eachKeepRule(v2.FirewallIntent{DefaultDeny4: true, DefaultDeny6: true, OmitKeep: []string{"ssh"}, SshPort: "2222"}, func(rule v2.FirewallRule) {
		if strings.EqualFold(rule.Comment, "SSH") {
			t.Fatalf("omitted ssh keep still applied: %+v", rule)
		}
	})
}

func TestRuleSafeRejectsInjection(t *testing.T) {
	ok := v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v4"}
	if !ruleSafe(ok) {
		t.Fatal("plain ssh keep must be safe")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22; drop", Stack: "v4"}) {
		t.Fatal("port injection")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp; nft", Port: "22", Stack: "v4"}) {
		t.Fatal("protocol injection")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v4", Source: "1.1.1.1; nft"}) {
		t.Fatal("source injection")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v4", Source: "fe80::1%eth0"}) {
		t.Fatal("source zone injection")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v4", Source: "1.2.3.4/24; drop"}) {
		t.Fatal("malformed cidr suffix injection")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v4", Source: "1.2.3.4/99"}) {
		t.Fatal("out-of-range cidr prefix")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v6", Source: "::ffff:1.2.3.4"}) {
		t.Fatal("4-in-6 source must be rejected")
	}
	if !ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v4", Source: "1.2.3.4/24"}) {
		t.Fatal("valid v4 cidr must be accepted")
	}
	if !ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v6", Source: "2001:db8::/32"}) {
		t.Fatal("valid v6 cidr must be accepted")
	}
	if ruleSafe(v2.FirewallRule{Action: "DENY", Protocol: "tcp", Port: "22", Stack: "v4"}) {
		t.Fatal("unnormalized uppercase action must fail ruleSafe")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "+80", Stack: "v4"}) {
		t.Fatal("signed port must fail ruleSafe")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "022", Stack: "v4"}) ||
		ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "080", Stack: "v4"}) {
		t.Fatal("leading-zero port must fail ruleSafe (octal in nftables)")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "80\n", Stack: "v4"}) {
		t.Fatal("padded port must fail ruleSafe")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "80", Stack: "v4", Source: " 1.2.3.4 "}) {
		t.Fatal("padded source must fail ruleSafe")
	}
	if ruleSafe(v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "80", Stack: "v4", Source: "2001:db8::1"}) {
		t.Fatal("v6 source on v4 stack must fail ruleSafe")
	}
	normalized := enabledRules(v2.FirewallIntent{Rules: []v2.FirewallRule{{
		ID: "r1", Enabled: true, Action: " DENY ", Protocol: " TCP ", Port: " 443 ", Stack: " V4 ", Source: " 1.2.3.4 ",
	}}})
	if len(normalized) != 1 || normalized[0].Action != v2.FirewallActionDeny || normalized[0].Source != "1.2.3.4" {
		t.Fatalf("enabledRules must canonicalize legacy padded/uppercase rules safely: %+v", normalized)
	}
	if !portSpecOK("1000-2000") || portSpecOK("2000-1000") || portSpecOK("22-22-22") {
		t.Fatal("port range")
	}
}

func TestRuleSafeValidatesRuleID(t *testing.T) {
	base := v2.FirewallRule{Action: "allow", Protocol: "tcp", Port: "22", Stack: "v4"}
	for _, validID := range []string{"", "keep-v4-22", "rule_1:a.b-c", strings.Repeat("a", 64)} {
		r := base
		r.ID = validID
		if !ruleSafe(r) {
			t.Fatalf("expected valid rule ID %q to pass ruleSafe", validID)
		}
	}
	for _, badID := range []string{"bad id", "a;drop", "../x", "a/b", "a\\b", "id\nnext", strings.Repeat("a", 65)} {
		r := base
		r.ID = badID
		if ruleSafe(r) {
			t.Fatalf("expected invalid rule ID %q to fail ruleSafe", badID)
		}
	}
}

func TestSSHPortOfRejectsJunk(t *testing.T) {
	if keepPort("0") != "" || keepPort("65536") != "" || keepPort("22;drop") != "" || keepPort("22-22") != "" {
		t.Fatal("keepPort must only accept a single 1-65535 port")
	}
	if keepPort("2222") != "2222" {
		t.Fatal(keepPort("2222"))
	}
	got := sshPortOf(v2.FirewallIntent{SshPort: "nope"})
	want := keepPort(detectedSSHPort())
	if got != want {
		t.Fatalf("invalid ssh_port must fall back to detected: got %q want %q", got, want)
	}
}
