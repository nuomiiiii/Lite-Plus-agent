package coreadapter

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

type compiledRouteRule struct {
	InboundID  string
	OutboundID string
	Domain     string
	IP         string
	Network    string
	Protocol   string
	Port       string
	Source     string
	UserIDs    []string
}

func parseCompiledRouteRule(ruleJSON string) (compiledRouteRule, error) {
	var raw struct {
		InboundID  string          `json:"inbound_id"`
		OutboundID string          `json:"outbound_id"`
		Domain     string          `json:"domain"`
		IP         string          `json:"ip"`
		Network    string          `json:"network"`
		Protocol   string          `json:"protocol"`
		Port       string          `json:"port"`
		Source     string          `json:"source"`
		UserIDs    json.RawMessage `json:"user_ids"`
	}
	if err := json.Unmarshal([]byte(ruleJSON), &raw); err != nil {
		return compiledRouteRule{}, err
	}
	ids, err := parseRouteUserIDs(raw.UserIDs)
	if err != nil {
		return compiledRouteRule{}, err
	}
	return compiledRouteRule{
		InboundID:  strings.TrimSpace(raw.InboundID),
		OutboundID: strings.TrimSpace(raw.OutboundID),
		Domain:     raw.Domain,
		IP:         raw.IP,
		Network:    raw.Network,
		Protocol:   raw.Protocol,
		Port:       raw.Port,
		Source:     raw.Source,
		UserIDs:    ids,
	}, nil
}

func parseRouteUserIDs(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[string]struct{}{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, errEmptyRouteUserID
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

type errString string

func (e errString) Error() string { return string(e) }

const errEmptyRouteUserID errString = "empty user id"

func inboundSpecByID(inbounds []InboundSpec) map[string]InboundSpec {
	out := make(map[string]InboundSpec, len(inbounds))
	for _, in := range inbounds {
		if id := strings.TrimSpace(in.ID); id != "" {
			out[id] = in
		}
	}
	return out
}

func proxyLoginNames(u UserSpec) []string {
	return userLoginNames(u)
}

func kernelAuthIdentities(proto string, u UserSpec) []string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "socks", "http", "mixed", "":
		return proxyLoginNames(u)
	default:
		if id := strings.TrimSpace(u.ID); id != "" {
			return []string{id}
		}
		return nil
	}
}

func routeAuthUsers(in InboundSpec, users []UserSpec, userIDs []string) []string {
	if len(userIDs) == 0 {
		return nil
	}
	want := make(map[string]struct{}, len(userIDs))
	for _, id := range userIDs {
		want[id] = struct{}{}
	}
	claimed := map[string]string{}
	conflict := map[string]struct{}{}
	var selected []UserSpec
	for _, u := range usersForInbound(users, in.ID) {
		for _, name := range kernelAuthIdentities(in.Protocol, u) {
			if prev, ok := claimed[name]; ok && prev != u.ID {
				conflict[name] = struct{}{}
				continue
			}
			claimed[name] = u.ID
		}
		if _, ok := want[u.ID]; ok {
			selected = append(selected, u)
		}
	}
	var out []string
	seen := map[string]struct{}{}
	for _, u := range selected {
		for _, name := range kernelAuthIdentities(in.Protocol, u) {
			if _, bad := conflict[name]; bad {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	return out
}

func identityFrontNeedsCoreUsers(in InboundSpec, routes []RouteSpec, users []UserSpec) bool {
	return identityFront(in, users) && inboundHasUserRoutes(routes, in.ID)
}

func inboundHasUserRoutes(routes []RouteSpec, inboundID string) bool {
	inboundID = strings.TrimSpace(inboundID)
	if inboundID == "" {
		return false
	}
	for _, row := range routes {
		if !row.Enabled {
			continue
		}
		rule, err := parseCompiledRouteRule(row.RuleJSON)
		if err != nil || len(rule.UserIDs) == 0 {
			continue
		}
		if rule.InboundID == inboundID {
			return true
		}
	}
	return false
}

func compileRouteAuthUsers(rule compiledRouteRule, inboundByID map[string]InboundSpec, users []UserSpec) ([]string, bool) {
	if len(rule.UserIDs) == 0 {
		return nil, true
	}
	if rule.InboundID == "" {
		return nil, false
	}
	in, ok := inboundByID[rule.InboundID]
	if !ok {
		in = InboundSpec{ID: rule.InboundID}
	}
	names := routeAuthUsers(in, users, rule.UserIDs)
	if len(names) == 0 {
		return nil, false
	}
	return names, true
}

func xrayUserMatchValues(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(name), "regexp:") {
			out = append(out, "regexp:^"+regexp.QuoteMeta(name)+"$")
			continue
		}
		out = append(out, name)
	}
	return out
}

func inboundUserRouteChanged(routes []RouteSpec, in InboundSpec, prev, next []UserSpec) bool {
	if !inboundHasUserRoutes(routes, in.ID) {
		return false
	}
	return compiledUserRouteKey(routes, in, prev) != compiledUserRouteKey(routes, in, next)
}

func compiledUserRouteKey(routes []RouteSpec, in InboundSpec, users []UserSpec) string {
	inboundByID := map[string]InboundSpec{strings.TrimSpace(in.ID): in}
	var b strings.Builder
	for _, row := range routes {
		if !row.Enabled {
			continue
		}
		rule, err := parseCompiledRouteRule(row.RuleJSON)
		if err != nil || rule.InboundID != in.ID || len(rule.UserIDs) == 0 {
			continue
		}
		b.WriteString(row.ID)
		b.WriteByte('=')
		names, ok := compileRouteAuthUsers(rule, inboundByID, users)
		if !ok {
			b.WriteString("-")
		} else {
			sort.Strings(names)
			b.WriteString(strings.Join(names, ","))
		}
		b.WriteByte(';')
	}
	return b.String()
}

func policyRuleMatchUsers(rule map[string]any, userKey string, live []UserSpec) []UserSpec {
	names := collectRuleUsers(rule, userKey)
	if len(names) == 0 {
		return live
	}
	want := make(map[string]struct{}, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name != "" {
			want[name] = struct{}{}
		}
	}
	var out []UserSpec
	seen := map[string]struct{}{}
	for _, u := range live {
		if _, ok := seen[u.ID]; ok {
			continue
		}
		if _, ok := want[u.ID]; ok {
			seen[u.ID] = struct{}{}
			out = append(out, u)
			continue
		}
		for _, name := range append(userLoginNames(u), kernelAuthIdentities("", u)...) {
			if _, ok := want[name]; ok {
				seen[u.ID] = struct{}{}
				out = append(out, u)
				break
			}
		}
	}
	return out
}

func policyUserMatchNames(u UserSpec, orig []string) []string {
	if len(orig) == 0 {
		if id := strings.TrimSpace(u.ID); id != "" {
			return []string{id}
		}
		return nil
	}
	aliases := map[string]struct{}{}
	if id := strings.TrimSpace(u.ID); id != "" {
		aliases[id] = struct{}{}
	}
	for _, name := range append(userLoginNames(u), kernelAuthIdentities("", u)...) {
		name = strings.TrimSpace(name)
		if name != "" {
			aliases[name] = struct{}{}
		}
	}
	var out []string
	seen := map[string]struct{}{}
	for _, name := range orig {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := aliases[name]; !ok {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		if id := strings.TrimSpace(u.ID); id != "" {
			return []string{id}
		}
	}
	return out
}
