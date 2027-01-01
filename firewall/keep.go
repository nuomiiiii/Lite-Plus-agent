package firewall

import (
	"strconv"
	"strings"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func sshPortOf(intent v2.FirewallIntent) string {
	if port := keepPort(intent.SshPort); port != "" {
		return port
	}
	return keepPort(detectedSSHPort())
}

func strictPortToken(raw string) (int, bool) {
	if raw == "" || len(raw) > 5 || raw[0] == '0' {
		return 0, false
	}
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
		n = n*10 + int(raw[i]-'0')
	}
	return n, n >= 1 && n <= 65535
}

func portSpecOK(raw string) bool {
	if raw != strings.TrimSpace(raw) {
		return false
	}
	if allPorts(raw) {
		return true
	}
	from, to, cut := strings.Cut(raw, "-")
	if !cut {
		_, ok := strictPortToken(raw)
		return ok
	}
	ai, okA := strictPortToken(from)
	bi, okB := strictPortToken(to)
	return okA && okB && ai <= bi
}

func ruleIDOK(raw string) bool {
	if raw == "" {
		return true
	}
	if len(raw) > 64 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == ':' || c == '-':
		default:
			return false
		}
	}
	return true
}

func ruleSafe(rule v2.FirewallRule) bool {
	if !ruleIDOK(rule.ID) {
		return false
	}
	switch rule.Protocol {
	case v2.FirewallProtoTCP, v2.FirewallProtoUDP:
	default:
		return false
	}
	switch rule.Action {
	case v2.FirewallActionAllow, v2.FirewallActionDeny, "":
	default:
		return false
	}
	switch rule.Stack {
	case v2.FirewallStackV4, v2.FirewallStackV6:
	default:
		return false
	}
	return portSpecOK(rule.Port) && sourceFitsStack(rule.Source, rule.Stack)
}

func holeSafe(hole v2.FirewallHole) bool {
	return ruleSafe(v2.FirewallRule{
		Action:   v2.FirewallActionAllow,
		Protocol: hole.Protocol,
		Port:     hole.Port,
		Stack:    hole.Stack,
	})
}

func keepPort(raw string) string {
	raw = strings.TrimSpace(raw)
	n, ok := strictPortToken(raw)
	if !ok {
		return ""
	}
	return strconv.Itoa(n)
}

func filterOmittedKeep(intent v2.FirewallIntent, rules []v2.FirewallRule) []v2.FirewallRule {
	if len(intent.OmitKeep) == 0 || len(rules) == 0 {
		return rules
	}
	skip := make(map[string]struct{}, len(intent.OmitKeep))
	for _, item := range intent.OmitKeep {
		key := strings.ToLower(strings.TrimSpace(item))
		if key == "" {
			continue
		}
		skip[key] = struct{}{}
	}
	if len(skip) == 0 {
		return rules
	}
	out := make([]v2.FirewallRule, 0, len(rules))
	for _, rule := range rules {
		if _, ok := skip[strings.ToLower(strings.TrimSpace(rule.Comment))]; ok {
			continue
		}
		out = append(out, rule)
	}
	return out
}

func keepTCP(port, comment string) []v2.FirewallRule {
	port = keepPort(port)
	if port == "" {
		return nil
	}
	out := make([]v2.FirewallRule, 0, 2)
	for _, stack := range []string{v2.FirewallStackV4, v2.FirewallStackV6} {
		if !stackAllowed(stack) {
			continue
		}
		out = append(out, v2.FirewallRule{
			ID:       "keep-" + stack + "-" + port,
			Enabled:  true,
			Action:   v2.FirewallActionAllow,
			Protocol: v2.FirewallProtoTCP,
			Port:     port,
			Stack:    stack,
			Comment:  comment,
			Origin:   v2.FirewallOriginKeep,
			Priority: 1,
		})
	}
	return out
}

func eachKeepRule(intent v2.FirewallIntent, fn func(v2.FirewallRule)) {
	if !intent.DefaultDeny4 && !intent.DefaultDeny6 {
		return
	}
	for _, rule := range keepRules(intent) {
		if rule.Stack == v2.FirewallStackV4 && !intent.DefaultDeny4 {
			continue
		}
		if rule.Stack == v2.FirewallStackV6 && !intent.DefaultDeny6 {
			continue
		}
		if !stackAllowed(rule.Stack) || !ruleSafe(rule) {
			continue
		}
		fn(rule)
	}
}
