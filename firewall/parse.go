package firewall

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

const (
	plusNftTable      = "liteplus"
	plusIptablesChain = "LITE_PLUS"
	plusCommentMark   = "lite-plus:"
)

var (
	iptablesRuleRe    = regexp.MustCompile(`^-A\s+(\S+)\s+(.*)$`)
	dportRe           = regexp.MustCompile(`--dport(?:s)?\s+(\d+)(?::(\d+))?`)
	protoRe           = regexp.MustCompile(`(?:^|\s)-p\s+(tcp|udp)\b`)
	sourceRe          = regexp.MustCompile(`(?:^|\s)-s\s+(\S+)`)
	jumpRe            = regexp.MustCompile(`(?:^|\s)-j\s+(ACCEPT|DROP|REJECT)\b`)
	jumpAnyRe         = regexp.MustCompile(`(?:^|\s)-j\s+(\S+)`)
	ifaceRe           = regexp.MustCompile(`(?:^|\s)-i\s+(\S+)`)
	complexRe         = regexp.MustCompile(`(?i)\b(DOCKER|FAIL2BAN|BR-|docker0|multiport|connlimit|limit|set\s+--match-set|owner|physdev|policy|helper|recent)\b`)
	iptablesCommentRe = regexp.MustCompile(`--comment\s+(?:"([^"]*)"|'([^']*)'|(\S+))`)
	ufwLineRe         = regexp.MustCompile(`(?i)^\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\s+(\S.*)$`)
	nftHandleRe       = regexp.MustCompile(`(?i)#\s*handle\s+(\d+)\s*$`)
)

func hostKey(parts ...string) string {
	sum := sha1.Sum([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:12])
}

func parseIptablesSave(raw, stack, chain string) []v2.FirewallHostRule {
	byChain := map[string][][2]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "*") || strings.HasPrefix(line, ":") || line == "COMMIT" {
			continue
		}
		if strings.Contains(line, plusCommentMark) || strings.Contains(line, "-j "+plusIptablesChain) {
			continue
		}
		match := iptablesRuleRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		byChain[match[1]] = append(byChain[match[1]], [2]string{line, match[2]})
	}
	return collectIptablesChain(byChain, chain, stack, map[string]struct{}{})
}

func collectIptablesChain(byChain map[string][][2]string, chain, stack string, visited map[string]struct{}) []v2.FirewallHostRule {
	if chain == "" {
		return nil
	}
	if _, seen := visited[chain]; seen {
		return nil
	}
	visited[chain] = struct{}{}
	var out []v2.FirewallHostRule
	for _, item := range byChain[chain] {
		line, body := item[0], item[1]
		rule := classifyIptablesBody(line, body, stack)
		out = append(out, rule)
		if rule.Adoptable {
			continue
		}
		if target := iptablesJumpTarget(body); followIptablesChain(target) {
			out = append(out, collectIptablesChain(byChain, target, stack, visited)...)
		}
	}
	return out
}

func iptablesJumpTarget(body string) string {
	match := jumpAnyRe.FindStringSubmatch(body)
	if match == nil {
		return ""
	}
	return match[1]
}

func followIptablesChain(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, `/\:;|'"`+"\"") {
		return false
	}
	switch strings.ToUpper(name) {
	case "ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "ULOG", "NFLOG", "MASQUERADE", "DNAT", "SNAT", "REDIRECT", "MARK", "CONNMARK", "CHECKSUM", "CT", "NOTRACK", "TPROXY", "TEE", "QUEUE", "NFQUEUE", plusIptablesChain, "INPUT", "FORWARD", "OUTPUT", "PREROUTING", "POSTROUTING":
		return false
	}
	return !complexRe.MatchString(name)
}

func classifyIptablesBody(raw, body, stack string) v2.FirewallHostRule {
	rule := v2.FirewallHostRule{Key: hostKey("iptables", stack, raw), Raw: raw, Stack: stack}
	if comment := iptablesComment(body); comment != "" {
		rule.Comment = comment
	}
	if ifaceRe.MatchString(body) || complexRe.MatchString(body) || strings.Contains(body, "!") {
		rule.Reason = "complex"
		return rule
	}
	jump := jumpRe.FindStringSubmatch(body)
	proto := protoRe.FindStringSubmatch(body)
	if jump == nil || proto == nil {
		rule.Reason = "unsupported match"
		return rule
	}
	action := v2.FirewallActionAllow
	if jump[1] != "ACCEPT" {
		action = v2.FirewallActionDeny
	}
	port := "*"
	if dport := dportRe.FindStringSubmatch(body); dport != nil {
		port = dport[1]
		if dport[2] != "" && dport[2] != dport[1] {
			port = dport[1] + "-" + dport[2]
		}
	}
	source := ""
	if src := sourceRe.FindStringSubmatch(body); len(src) > 1 {
		source = src[1]
	}
	rule.Adoptable = true
	rule.Action = action
	rule.Protocol = strings.ToLower(proto[1])
	rule.Port = port
	rule.Source = source
	return rule
}

func iptablesComment(body string) string {
	match := iptablesCommentRe.FindStringSubmatch(body)
	if match == nil {
		return ""
	}
	for _, group := range match[1:] {
		if group != "" {
			return group
		}
	}
	return ""
}

func allPorts(raw string) bool {
	port := strings.TrimSpace(raw)
	return port == "*" || strings.EqualFold(port, "any")
}

func parseUFWStatus(raw, stack string) []v2.FirewallHostRule {
	return parseUFWStatusApps(raw, stack, nil)
}

func ufwLineIsV6(line string) bool {
	body, _, _ := strings.Cut(line, "#")
	if strings.Contains(body, "(v6)") {
		return true
	}
	for _, field := range strings.Fields(body) {
		tok := strings.Trim(field, "[](),")
		if pfx, err := netip.ParsePrefix(tok); err == nil && pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
			return true
		}
		if addr, err := netip.ParseAddr(tok); err == nil && addr.Is6() && !addr.Is4In6() {
			return true
		}
	}
	return false
}

func parseUFWStatusApps(raw, stack string, appPorts map[string]string) []v2.FirewallHostRule {
	var out []v2.FirewallHostRule
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, plusCommentMark) {
			continue
		}
		v6 := ufwLineIsV6(line)
		if stack == v2.FirewallStackV4 && v6 {
			continue
		}
		if stack == v2.FirewallStackV6 && !v6 {
			continue
		}
		match := ufwLineRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		num, to, action, dir := match[1], match[2], strings.ToUpper(match[3]), strings.ToUpper(match[4])
		from := ufwFromField(match[5])
		rule := v2.FirewallHostRule{Key: hostKey("ufw", stack, num, line), Raw: line, Stack: stack, Comment: "ufw #" + num}
		if dir != "IN" {
			rule.Reason = "not inbound"
			out = append(out, rule)
			continue
		}
		mapped := v2.FirewallActionAllow
		if action == "DENY" || action == "REJECT" {
			mapped = v2.FirewallActionDeny
		} else if action != "ALLOW" {
			rule.Reason = "complex"
			out = append(out, rule)
			continue
		}
		rule.Action = mapped
		rule.Source = from
		proto, port := splitPortProto(to)
		if proto == "" || port == "" {
			if spec := appPorts[ufwAppName(to)]; spec != "" {
				proto, port = splitPortProto(spec)
			}
		}
		if proto == "" || port == "" {
			rule.Reason = "unsupported match"
			out = append(out, rule)
			continue
		}
		rule.Adoptable = true
		rule.Protocol = proto
		rule.Port = port
		out = append(out, rule)
	}
	return out
}

func ufwAppName(to string) string {
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(to), "(v6)"))
}

func parseUfwAppInfo(info string) string {
	for _, line := range strings.Split(info, "\n") {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(trim), "ports:") {
			continue
		}
		rest := strings.TrimSpace(trim[len("ports:"):])
		if rest == "" || strings.ContainsAny(rest, ",|") {
			return ""
		}
		proto, port := splitPortProto(rest)
		if proto == "" || port == "" {
			return ""
		}
		return port + "/" + proto
	}
	return ""
}

func ufwFromField(raw string) string {
	from := strings.TrimSpace(strings.Split(raw, "#")[0])
	for {
		prev := from
		for _, suffix := range []string{"(log-all)", "(log)", "(v6)"} {
			if len(from) >= len(suffix) && strings.EqualFold(from[len(from)-len(suffix):], suffix) {
				from = strings.TrimSpace(from[:len(from)-len(suffix)])
			}
		}
		if from == prev {
			break
		}
	}
	if strings.EqualFold(from, "anywhere") || from == "" {
		return ""
	}
	return from
}

func splitPortProto(to string) (string, string) {
	to = strings.TrimSpace(to)
	to = strings.TrimSpace(strings.TrimSuffix(to, "(v6)"))
	if to == "" {
		return "", ""
	}
	port, proto, ok := strings.Cut(to, "/")
	if ok {
		proto = strings.ToLower(strings.TrimSpace(proto))
		if proto != "tcp" && proto != "udp" {
			return "", ""
		}
		port = strings.ReplaceAll(strings.TrimSpace(port), ":", "-")
		if allPorts(port) || strings.EqualFold(port, "Anywhere") {
			return proto, "*"
		}
		if !validHostPort(port) {
			return "", ""
		}
		return proto, port
	}
	return "", ""
}

func validHostPort(port string) bool {
	if allPorts(port) {
		return true
	}
	return portSpecOK(port)
}

func parseNftRuleset(raw string) []v2.FirewallHostRule {
	var out []v2.FirewallHostRule
	family, table, chain := "", "", ""
	skipTable := false
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "table ") {
			family, table, skipTable = nftTableHeader(trim)
			chain = ""
			continue
		}
		if skipTable {
			continue
		}
		if strings.HasPrefix(trim, "chain ") {
			fields := strings.Fields(trim)
			if len(fields) >= 2 {
				chain = strings.TrimSuffix(fields[1], "{")
			}
			continue
		}
		if nftSkipHostLine(trim, chain) {
			continue
		}
		if strings.Contains(trim, "dnat") || strings.Contains(trim, "snat") || strings.Contains(trim, "masquerade") || strings.Contains(trim, "redirect") {
			continue
		}
		if !nftRuleLine(trim) {
			continue
		}
		out = append(out, nftSimpleLine(trim, family, table, chain))
	}
	return out
}

func nftTableHeader(trim string) (family, table string, skip bool) {
	fields := strings.Fields(strings.TrimSuffix(strings.TrimSpace(trim), "{"))
	if len(fields) < 3 {
		return "", "", true
	}
	family, table = fields[1], fields[2]
	switch {
	case table == plusNftTable, table == protectionNftTable, table == "nat", table == "mangle", table == "raw":
		return family, table, true
	case family == "arp", family == "bridge", family == "netdev":
		return family, table, true
	default:
		return family, table, false
	}
}

func parseFirewalldPorts(raw string) []v2.FirewallHostRule {
	return firewalldPortRules("", raw, "firewalld-port")
}

func parseFirewalldService(name, info string) []v2.FirewallHostRule {
	var ports []string
	for _, line := range strings.Split(info, "\n") {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(trim), "ports:") {
			continue
		}
		ports = append(ports, strings.Fields(strings.TrimSpace(trim[len("ports:"):]))...)
	}
	return firewalldPortRules(name, strings.Join(ports, " "), "firewalld-service")
}

func firewalldPortRules(name, raw, kind string) []v2.FirewallHostRule {
	var out []v2.FirewallHostRule
	for _, field := range strings.Fields(raw) {
		proto, port := splitPortProto(field)
		if proto == "" || port == "" {
			continue
		}
		comment := kind + " " + port + "/" + proto
		if kind == "firewalld-service" {
			comment = kind + " " + name
		}
		for _, stack := range []string{v2.FirewallStackV4, v2.FirewallStackV6} {
			out = append(out, v2.FirewallHostRule{
				Key:       hostKey(kind, name, stack, proto, port),
				Adoptable: true,
				Action:    v2.FirewallActionAllow,
				Protocol:  proto,
				Port:      port,
				Stack:     stack,
				Comment:   comment,
				Raw:       strings.TrimSpace(name + " " + field),
			})
		}
	}
	return out
}

func nftSkipHostLine(trim, chain string) bool {
	if strings.Contains(trim, plusCommentMark) {
		return true
	}
	if strings.HasPrefix(trim, "}") {
		return true
	}
	if strings.EqualFold(chain, plusIptablesChain) {
		return true
	}
	lower := strings.ToLower(trim)
	if strings.Contains(lower, "jump "+strings.ToLower(plusIptablesChain)) || strings.Contains(lower, "goto "+strings.ToLower(plusIptablesChain)) {
		return true
	}
	if strings.HasPrefix(lower, "type ") || strings.HasPrefix(lower, "policy ") || strings.HasPrefix(lower, "hook ") {
		return true
	}
	// Chain declarations such as `priority -1; policy accept` are not host rules.
	if strings.Contains(lower, "hook") && strings.Contains(lower, "priority") {
		return true
	}
	return false
}

func nftRuleLine(trim string) bool {
	lower := strings.ToLower(trim)
	return strings.Contains(lower, "accept") ||
		strings.Contains(lower, "drop") ||
		strings.Contains(lower, "reject") ||
		strings.Contains(lower, "jump") ||
		strings.Contains(lower, "goto") ||
		strings.Contains(lower, "dport")
}

func nftSimpleLine(line, family, table, chain string) v2.FirewallHostRule {
	raw := strings.TrimSpace(line)
	handle := ""
	if match := nftHandleRe.FindStringSubmatch(raw); len(match) > 1 {
		handle = match[1]
		raw = strings.TrimSpace(nftHandleRe.ReplaceAllString(raw, ""))
	}
	stack := v2.FirewallStackV4
	if family == "ip6" || strings.Contains(strings.ToLower(raw), "ip6") {
		stack = v2.FirewallStackV6
	}
	rule := v2.FirewallHostRule{Key: hostKey("nft", family, table, chain, handle, raw), Raw: strings.TrimSpace(line), Stack: stack}
	if handle != "" && family != "" && table != "" && chain != "" {
		rule.Comment = "nft " + family + " " + table + " " + chain + " " + handle
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "iif") || strings.Contains(lower, "oif") || strings.Contains(lower, "goto") || strings.Contains(lower, "jump") || strings.Contains(lower, "limit") || strings.Contains(lower, "set") {
		rule.Reason = "complex"
		return rule
	}
	action := nftAction(lower)
	if action == "" {
		rule.Reason = "unsupported match"
		return rule
	}
	proto := ""
	if strings.Contains(lower, "tcp") {
		proto = v2.FirewallProtoTCP
	} else if strings.Contains(lower, "udp") {
		proto = v2.FirewallProtoUDP
	} else {
		rule.Reason = "unsupported match"
		return rule
	}
	port := ""
	if parts := strings.Fields(lower); len(parts) > 0 {
		for i, part := range parts {
			if part == "dport" && i+1 < len(parts) {
				port = strings.TrimSpace(strings.Trim(parts[i+1], "{}"))
				break
			}
		}
	}
	port = strings.ReplaceAll(port, ":", "-")
	if allPorts(port) || port == "" {
		port = "*"
	} else if strings.Contains(port, ",") || !validHostPort(port) {
		rule.Reason = "unsupported match"
		return rule
	}
	source := ""
	for _, key := range []string{"ip saddr", "ip6 saddr"} {
		if idx := strings.Index(lower, key); idx >= 0 {
			rest := strings.TrimSpace(lower[idx+len(key):])
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				source = fields[0]
			}
		}
	}
	rule.Adoptable = true
	rule.Action = action
	rule.Protocol = proto
	rule.Port = port
	rule.Source = source
	return rule
}

func nftAction(lower string) string {
	fields := strings.Fields(lower)
	for i := len(fields) - 1; i >= 0; i-- {
		switch strings.Trim(fields[i], `"'`) {
		case "accept":
			return v2.FirewallActionAllow
		case "drop", "reject":
			return v2.FirewallActionDeny
		}
	}
	return ""
}

func parseWindowsRules(raw string) []v2.FirewallHostRule {
	blocks := strings.Split(raw, "Rule Name:")
	var out []v2.FirewallHostRule
	for _, block := range blocks[1:] {
		fields := map[string]string{}
		name := strings.TrimSpace(strings.Split(block, "\n")[0])
		fields["name"] = name
		for _, line := range strings.Split(block, "\n") {
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
		if !strings.EqualFold(fields["direction"], "in") && fields["direction"] != "" {
			continue
		}
		proto := strings.ToLower(fields["protocol"])
		port := fields["localport"]
		rule := v2.FirewallHostRule{
			Key:     hostKey("windows", name, proto, port),
			Raw:     strings.TrimSpace(block),
			Comment: name,
			Stack:   v2.FirewallStackV4,
		}
		if strings.Contains(fields["localip"], ":") || strings.Contains(strings.ToLower(name), "ipv6") {
			rule.Stack = v2.FirewallStackV6
		}
		if proto != "tcp" && proto != "udp" {
			rule.Reason = "unsupported match"
			out = append(out, rule)
			continue
		}
		if strings.Contains(port, ",") {
			rule.Reason = "unsupported match"
			out = append(out, rule)
			continue
		}
		if allPorts(port) || port == "" {
			port = "*"
		} else {
			port = strings.ReplaceAll(port, ":", "-")
			if !validHostPort(port) {
				rule.Reason = "unsupported match"
				out = append(out, rule)
				continue
			}
		}
		action := v2.FirewallActionAllow
		if strings.EqualFold(fields["action"], "block") {
			action = v2.FirewallActionDeny
		}
		rule.Adoptable = true
		rule.Action = action
		rule.Protocol = proto
		rule.Port = port
		if remote := fields["remoteip"]; remote != "" && !strings.EqualFold(remote, "any") {
			rule.Source = remote
		}
		out = append(out, rule)
	}
	return out
}

func parseUFWRuleCounts(raw string) (v4, v6 int) {
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if ufwLineRe.FindStringSubmatch(trim) == nil {
			continue
		}
		if ufwLineIsV6(trim) {
			v6++
		} else {
			v4++
		}
	}
	return v4, v6
}

func ufwOutputInserted(out string) bool {
	return strings.Contains(strings.ToLower(out), "rule inserted")
}

func ufwOutputAdded(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "rule added") || strings.Contains(lower, "rule inserted")
}

func canonicalUFWPort(port string) string {
	port = strings.TrimSpace(port)
	if allPorts(port) || port == "" {
		return "*"
	}
	norm := strings.ReplaceAll(port, ":", "-")
	if from, to, ok := strings.Cut(norm, "-"); ok {
		if from == to {
			return from
		}
		return from + ":" + to
	}
	return norm
}

func canonicalUFWSource(src, stack string) string {
	src = strings.TrimSpace(src)
	if src == "" {
		if stack == v2.FirewallStackV6 {
			return "::/0"
		}
		return "0.0.0.0/0"
	}
	if pfx, err := netip.ParsePrefix(src); err == nil {
		pfx = pfx.Masked()
		addr := pfx.Addr()
		bits := pfx.Bits()
		if addr.Is4In6() && bits >= 96 {
			addr = addr.Unmap()
			bits -= 96
		}
		if (addr.Is4() && bits == 32) || (addr.Is6() && bits == 128) {
			return addr.String()
		}
		return netip.PrefixFrom(addr, bits).String()
	}
	if addr, err := netip.ParseAddr(src); err == nil {
		return addr.Unmap().String()
	}
	return src
}

func ufwRuleMatchKey(rule v2.FirewallRule) string {
	return rule.Stack + "|" + rule.Protocol + "|" + canonicalUFWSource(rule.Source, rule.Stack) + "|" + canonicalUFWPort(rule.Port)
}

type ufwQueuedRule struct {
	args   []string
	isDeny bool
	rule   v2.FirewallRule
}

type ufwHostEntry struct {
	action      string
	proto       string
	port        string
	source      string
	logged      bool
	ifaceScoped bool
	plainAllow  bool
}

func parseUFWHostEntries(raw, stack string) []ufwHostEntry {
	var out []ufwHostEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, plusCommentMark) {
			continue
		}
		v6 := ufwLineIsV6(line)
		if stack == v2.FirewallStackV4 && v6 {
			continue
		}
		if stack == v2.FirewallStackV6 && !v6 {
			continue
		}
		match := ufwLineRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		to, action, dir, rawFrom := strings.TrimSpace(match[2]), strings.ToUpper(match[3]), strings.ToUpper(match[4]), match[5]
		if dir != "IN" {
			continue
		}
		fromNoComment := strings.ToLower(strings.Split(rawFrom, "#")[0])
		logged := strings.Contains(fromNoComment, "(log)") || strings.Contains(fromNoComment, "(log-all)")
		ifaceScoped := strings.Contains(strings.ToLower(to), " on ")
		cleanTo := strings.TrimSpace(strings.TrimSuffix(to, "(v6)"))
		proto, port := splitPortProto(cleanTo)
		if proto == "" && port == "" {
			if strings.EqualFold(cleanTo, "Anywhere") {
				proto = "any"
				port = "*"
			} else if portSpecOK(strings.ReplaceAll(cleanTo, ":", "-")) {
				proto = "any"
				port = canonicalUFWPort(cleanTo)
			}
		} else {
			port = canonicalUFWPort(port)
		}
		src := canonicalUFWSource(ufwFromField(rawFrom), stack)
		plainAllow := action == "ALLOW" && !logged && !ifaceScoped && (proto == "tcp" || proto == "udp") && port != ""
		out = append(out, ufwHostEntry{
			action:      action,
			proto:       proto,
			port:        port,
			source:      src,
			logged:      logged,
			ifaceScoped: ifaceScoped,
			plainAllow:  plainAllow,
		})
	}
	return out
}

func ufwEntryTupleCollides(e ufwHostEntry, rule v2.FirewallRule) bool {
	if e.ifaceScoped || e.port == "" {
		return false
	}
	if e.source != canonicalUFWSource(rule.Source, rule.Stack) {
		return false
	}
	if e.port != canonicalUFWPort(rule.Port) {
		return false
	}
	return e.proto == rule.Protocol || e.proto == "any"
}

func ufwHostAllowMatches(statusOut, stack string, rule v2.FirewallRule) bool {
	entries := parseUFWHostEntries(statusOut, stack)
	for i, e := range entries {
		if !ufwEntryTupleCollides(e, rule) {
			continue
		}
		if !e.plainAllow {
			return false
		}
		for j := 0; j < i; j++ {
			if entries[j].action == "DENY" || entries[j].action == "REJECT" || entries[j].action == "LIMIT" {
				return false
			}
		}
		return true
	}
	return false
}

func planUFWFamily(statusOut, stack string, items []ufwQueuedRule, defaultDeny bool) (toInsert []ufwQueuedRule, appendDrop bool, err error) {
	entries := parseUFWHostEntries(statusOut, stack)
	matchedHost := make(map[int]bool, len(entries))
	hadAllowCollision := false
	toInsert = make([]ufwQueuedRule, 0, len(items))
	for _, item := range items {
		collided := false
		for i, e := range entries {
			if !ufwEntryTupleCollides(e, item.rule) {
				continue
			}
			collided = true
			if item.isDeny || !e.plainAllow {
				return nil, false, fmt.Errorf("ufw 规则 %s/%s 与宿主机已有规则冲突，请先接管或清理宿主机规则", item.rule.Port, item.rule.Protocol)
			}
			for j := 0; j < i; j++ {
				if entries[j].action == "DENY" || entries[j].action == "REJECT" || entries[j].action == "LIMIT" {
					return nil, false, fmt.Errorf("ufw 放行规则 %s/%s 被宿主机更早的拒绝/限流规则遮蔽，请先接管宿主机规则", item.rule.Port, item.rule.Protocol)
				}
			}
			matchedHost[i] = true
			hadAllowCollision = true
			break
		}
		if collided {
			continue
		}
		if hadAllowCollision && item.isDeny {
			return nil, false, fmt.Errorf("ufw 拒绝规则 %s/%s 与已跳过的宿主机放行规则顺序冲突，请先接管宿主机规则", item.rule.Port, item.rule.Protocol)
		}
		toInsert = append(toInsert, item)
	}
	if !defaultDeny {
		return toInsert, false, nil
	}
	anySrc := canonicalUFWSource("", stack)
	for _, e := range entries {
		if !e.ifaceScoped && e.port == "*" && e.source == anySrc && (e.proto == "any" || e.proto == "") {
			return nil, false, fmt.Errorf("ufw 默认拒绝规则与宿主机已有规则冲突，请先接管或清理宿主机规则")
		}
	}
	if hadAllowCollision {
		for i, e := range entries {
			if matchedHost[i] {
				continue
			}
			if e.action == "ALLOW" || e.action == "LIMIT" {
				return nil, false, fmt.Errorf("ufw 开启默认拒绝时存在未接管的宿主机放行规则，请先接管宿主机规则")
			}
		}
		return toInsert, true, nil
	}
	return toInsert, len(entries) == 0, nil
}

func plusComment(id string) string {
	return fmt.Sprintf("lite-plus:%s", id)
}
