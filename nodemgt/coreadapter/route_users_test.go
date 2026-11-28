package coreadapter

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestXrayRouteRulesCompileUserIdentities(t *testing.T) {
	users := []UserSpec{
		{ID: "ua", UUID: vlessAlice, Username: "alice", Password: "pwa", InboundIDs: []string{"in-vless", "in-socks"}},
		{ID: "ub", UUID: vlessBob, Username: "bob", Password: "pwb", InboundIDs: []string{"in-vless", "in-socks"}},
	}
	inbounds := []InboundSpec{
		{ID: "in-vless", Protocol: "vless"},
		{ID: "in-socks", Protocol: "socks"},
	}
	routes := []RouteSpec{
		{ID: "r-a", Enabled: true, Priority: 10, RuleJSON: `{"inbound_id":"in-vless","outbound_id":"exit-a","user_ids":["ua"]}`},
		{ID: "r-b", Enabled: true, Priority: 20, RuleJSON: `{"inbound_id":"in-socks","outbound_id":"exit-b","user_ids":["ub"]}`},
		{ID: "r-all", Enabled: true, Priority: 100, RuleJSON: `{"inbound_id":"in-vless","outbound_id":"direct"}`},
		{ID: "r-bad", Enabled: true, Priority: 5, RuleJSON: `{"inbound_id":"in-vless","outbound_id":"exit-a","user_ids":"ua"}`},
		{ID: "r-miss", Enabled: true, Priority: 6, RuleJSON: `{"inbound_id":"in-vless","outbound_id":"exit-a","user_ids":["missing"]}`},
	}
	outbounds := []OutboundSpec{
		{ID: "exit-a", Name: "exit-a", Protocol: "socks", Enabled: true},
		{ID: "exit-b", Name: "exit-b", Protocol: "socks", Enabled: true},
	}
	rules := xrayRouteRules(routes, outbounds, map[string][]string{"in-vless": {"in-vless"}, "in-socks": {"in-socks"}}, inbounds, users)
	if len(rules) != 3 {
		t.Fatalf("rules=%d want 3 (skip bad+missing) got %#v", len(rules), rules)
	}
	if got := stringSlice(rules[0]["user"]); len(got) != 1 || got[0] != "ua" {
		t.Fatalf("vless user=%v", rules[0]["user"])
	}
	socksUsers := stringSlice(rules[1]["user"])
	if !containsAll(socksUsers, "bob", vlessBob) {
		t.Fatalf("socks aliases=%v", socksUsers)
	}
	if _, ok := rules[2]["user"]; ok {
		t.Fatalf("catch-all must not set user: %#v", rules[2])
	}
}

func TestSingBoxRouteRulesCompileAuthUserAndGeoAND(t *testing.T) {
	users := []UserSpec{
		{ID: "ua", UUID: vlessAlice, Username: "alice", Password: "pwa", InboundIDs: []string{"in-hy2"}},
	}
	inbounds := []InboundSpec{{ID: "in-hy2", Protocol: "hysteria2"}}
	routes := []RouteSpec{{
		ID: "r-a", Enabled: true, Priority: 10,
		RuleJSON: `{"inbound_id":"in-hy2","outbound_id":"exit-a","user_ids":["ua"],"domain":"geosite:cn"}`,
	}}
	rules := singBoxRouteRules(routes, []OutboundSpec{{ID: "exit-a", Name: "exit-a", Protocol: "socks", Enabled: true}}, map[string][]string{"in-hy2": {"in-hy2"}}, inbounds, users)
	if len(rules) != 1 {
		t.Fatalf("rules=%#v", rules)
	}
	raw, _ := json.Marshal(rules[0])
	if !strings.Contains(string(raw), `"auth_user"`) || !strings.Contains(string(raw), `"ua"`) {
		t.Fatalf("missing auth_user in %s", raw)
	}
	if rules[0]["type"] == "logical" {
		if rules[0]["mode"] != "and" {
			t.Fatalf("geo+user must AND: %s", raw)
		}
	} else if _, ok := rules[0]["auth_user"]; !ok {
		t.Fatalf("flat rule missing auth_user: %s", raw)
	}
}

func TestAttachPolicyExitKeepsUserConstraint(t *testing.T) {
	users := []UserSpec{
		{ID: "ua", UUID: vlessAlice, Password: "pwa"},
		{ID: "ub", UUID: vlessBob, Password: "pwb"},
	}
	obs := []map[string]any{
		{"type": "direct", "tag": "direct"},
		{"type": "socks", "tag": "exit-a", "server": "127.0.0.1", "server_port": 9},
	}
	rules := []map[string]any{
		{"inbound": []string{"anytls"}, "auth_user": []string{"ua"}, "outbound": "exit-a"},
	}
	_, wrapped, _, _, err := attachPolicyExit(obs, rules, users, []string{"anytls"}, false, []OutboundSpec{
		{ID: "exit-a", Name: "exit-a", Protocol: "socks", SettingsJSON: `{"address":"127.0.0.1","port":9}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	var userRules, fallback int
	for _, rule := range wrapped {
		names := ruleStringList(rule["auth_user"])
		out, _ := rule["outbound"].(string)
		if strings.HasPrefix(out, "nodemgt-policy-") {
			if len(names) != 1 {
				t.Fatalf("expanded rule users=%v", names)
			}
			if names[0] == "ub" && strings.Contains(out, "exit-a") {
				t.Fatalf("user B must not inherit A's exit: %#v", rule)
			}
			if names[0] == "ua" {
				userRules++
			}
			continue
		}
		if out == "direct" || strings.Contains(out, "ub") {
			fallback++
		}
	}
	if userRules == 0 {
		t.Fatalf("expected ua policy expansion: %#v", wrapped)
	}
}

func TestRouteAuthUsersSkipSharedLoginNames(t *testing.T) {
	users := []UserSpec{
		{ID: "ua", UUID: "shared", Username: "alice", Password: "pwa", InboundIDs: []string{"in-socks"}},
		{ID: "ub", UUID: "shared", Username: "bob", Password: "pwb", InboundIDs: []string{"in-socks"}},
	}
	got := routeAuthUsers(InboundSpec{ID: "in-socks", Protocol: "socks"}, users, []string{"ua"})
	if containsAll(got, "shared") {
		t.Fatalf("shared login must not route: %v", got)
	}
	if !containsAll(got, "alice") {
		t.Fatalf("unique alias missing: %v", got)
	}
}

func TestAttachPolicyExitLogicalDomainKeepsUserInSubrule(t *testing.T) {
	users := []UserSpec{
		{ID: "ua", UUID: vlessAlice, Password: "pwa", InboundIDs: []string{"in-any"}},
		{ID: "ub", UUID: vlessBob, Password: "pwb", InboundIDs: []string{"in-any"}},
	}
	inbounds := []InboundSpec{{ID: "in-any", Protocol: "anytls"}}
	routes := []RouteSpec{{
		ID: "r-a", Enabled: true, Priority: 10,
		RuleJSON: `{"inbound_id":"in-any","outbound_id":"exit-a","user_ids":["ua"],"domain":"example.com,full:api.example.com"}`,
	}}
	compiled := singBoxRouteRules(routes, []OutboundSpec{{ID: "exit-a", Name: "exit-a", Protocol: "socks", Enabled: true}}, map[string][]string{"in-any": {"anytls"}}, inbounds, users)
	if len(compiled) != 1 {
		t.Fatalf("compiled=%#v", compiled)
	}
	obs := []map[string]any{
		{"type": "direct", "tag": "direct"},
		{"type": "socks", "tag": "exit-a", "server": "127.0.0.1", "server_port": 9},
	}
	_, wrapped, _, _, err := attachPolicyExit(obs, compiled, users, []string{"anytls"}, false, []OutboundSpec{
		{ID: "exit-a", Name: "exit-a", Protocol: "socks", SettingsJSON: `{"address":"127.0.0.1","port":9}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	var uaHits int
	for _, rule := range wrapped {
		raw, _ := json.Marshal(rule)
		text := string(raw)
		if strings.EqualFold(fmt.Sprint(rule["type"]), "logical") {
			if _, ok := rule["auth_user"]; ok {
				t.Fatalf("logical rule must not set top-level auth_user: %s", text)
			}
		}
		names := collectRuleUsers(rule, "auth_user")
		out, _ := rule["outbound"].(string)
		if !strings.Contains(out, "exit-a") {
			continue
		}
		if containsAll(names, "ub") {
			t.Fatalf("user B must not inherit A's exit: %s", text)
		}
		if containsAll(names, "ua") {
			uaHits++
		}
	}
	if uaHits == 0 {
		t.Fatalf("expected ua constraint: %#v", wrapped)
	}
}

func TestXrayRouteRulesEscapeRegexpLogin(t *testing.T) {
	users := []UserSpec{
		{ID: "ua", UUID: vlessAlice, Username: "regexp:alice", Password: "pwa", InboundIDs: []string{"in-socks"}},
		{ID: "ub", UUID: vlessBob, Username: "bob", Password: "pwb", InboundIDs: []string{"in-socks"}},
	}
	rules := xrayRouteRules(
		[]RouteSpec{{ID: "r-a", Enabled: true, Priority: 10, RuleJSON: `{"inbound_id":"in-socks","outbound_id":"exit-a","user_ids":["ua"]}`}},
		[]OutboundSpec{{ID: "exit-a", Name: "exit-a", Protocol: "socks", Enabled: true}},
		map[string][]string{"in-socks": {"in-socks"}},
		[]InboundSpec{{ID: "in-socks", Protocol: "socks"}},
		users,
	)
	if len(rules) != 1 {
		t.Fatalf("rules=%#v", rules)
	}
	got := stringSlice(rules[0]["user"])
	want := "regexp:^" + regexp.QuoteMeta("regexp:alice") + "$"
	if !containsAll(got, want) {
		t.Fatalf("literal login missing: %v want %s", got, want)
	}
	if containsAll(got, "regexp:alice") {
		t.Fatalf("raw regexp: prefix must be escaped: %v", got)
	}
	if containsAll(got, "bob") {
		t.Fatalf("other user leaked: %v", got)
	}
}

func TestInboundUserRouteChangedOnEnable(t *testing.T) {
	in := InboundSpec{ID: "in1", Protocol: "vmess"}
	routes := []RouteSpec{{ID: "ra", Enabled: true, RuleJSON: `{"inbound_id":"in1","outbound_id":"exit-a","user_ids":["ua"]}`}}
	disabled := UserSpec{ID: "ua", UUID: vlessAlice, Password: "pwa", InboundIDs: []string{"in1"}, Disabled: true}
	live := UserSpec{ID: "ua", UUID: vlessAlice, Password: "pwa", InboundIDs: []string{"in1"}}
	if !inboundUserRouteChanged(routes, in, []UserSpec{disabled}, []UserSpec{live}) {
		t.Fatal("re-enable must change compiled user routes")
	}
	if inboundUserRouteChanged(routes, in, []UserSpec{live}, []UserSpec{live}) {
		t.Fatal("unchanged users")
	}
}

func TestInboundHasUserRoutes(t *testing.T) {
	routes := []RouteSpec{
		{Enabled: true, RuleJSON: `{"inbound_id":"in-a","outbound_id":"direct","user_ids":["ua"]}`},
		{Enabled: true, RuleJSON: `{"inbound_id":"in-b","outbound_id":"direct"}`},
	}
	if !inboundHasUserRoutes(routes, "in-a") {
		t.Fatal("in-a")
	}
	if inboundHasUserRoutes(routes, "in-b") {
		t.Fatal("in-b catch-all")
	}
}

func stringSlice(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			s, _ := x.(string)
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func containsAll(have []string, want ...string) bool {
	set := map[string]struct{}{}
	for _, h := range have {
		set[h] = struct{}{}
	}
	for _, w := range want {
		if _, ok := set[w]; !ok {
			return false
		}
	}
	return true
}
