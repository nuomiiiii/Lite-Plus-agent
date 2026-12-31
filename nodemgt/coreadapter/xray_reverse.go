package coreadapter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	xoutbound "github.com/xtls/xray-core/features/outbound"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
)

func (c *xrayCore) ProbeReverse(ctx context.Context, chainID, revision string) (int64, int, string, error) {
	return c.probeReverse(ctx, chainID, revision, "https://myip.ipip.net/json", "https://api64.ipify.org")
}

func (c *xrayCore) probeReverse(ctx context.Context, chainID, revision string, urls ...string) (int64, int, string, error) {
	c.mu.Lock()
	inst := c.inst
	applied := false
	for _, row := range c.lastReverse {
		if row.ID == chainID && row.InboundID != "" && row.Enabled && row.UUID != "" {
			applied = revision == fmt.Sprintf("%x", sha256.Sum256([]byte(row.UUID)))
			break
		}
	}
	c.mu.Unlock()
	if inst == nil {
		return 0, 0, "", fmt.Errorf("xray %w", ErrCoreNotRunning)
	}
	if !applied {
		return 0, 0, "", errors.New("reverse tunnel configuration is not applied")
	}

	tag := reverseTag(chainID)
	manager, _ := inst.GetFeature(xoutbound.ManagerType()).(xoutbound.Manager)
	if manager == nil {
		return 0, 0, "", errors.New("xray outbound manager unavailable")
	}
	if _, ok := manager.GetHandler(tag).(*vlessinbound.Reverse); !ok {
		return 0, 0, "", errors.New("reverse tunnel is disconnected")
	}

	// The forced outbound is the portal's live reverse handler. Xray fails the
	// dial if the handler disappears instead of using the default outbound.
	dial := xrayProbeDialer(inst, tag)
	ctx, cancel := normalizeProbeContext(ctx)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if len(urls) == 0 {
		return 0, 0, "", errors.New("no reverse IP probe endpoints")
	}

	var lastLatency int64
	var lastStatus int
	var failures []error
	for i, url := range urls {
		// Leave time for the other endpoints when this one does not respond.
		attempt, cancelAttempt := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(urls)-i))
		latency, status, ip, err := probeReverseExitIP(attempt, url, dial)
		cancelAttempt()
		if err == nil {
			return latency, status, ip, nil
		}
		lastLatency, lastStatus = latency, status
		failures = append(failures, fmt.Errorf("%s: %w", url, err))
		if ctx.Err() != nil {
			break
		}
	}
	return lastLatency, lastStatus, "", errors.Join(failures...)
}

func probeReverseExitIP(ctx context.Context, url string, dial func(context.Context, string, string) (net.Conn, error)) (int64, int, string, error) {
	const maxReply = 1024
	var exitIP string
	latency, status, err := probeHTTP(ctx, http.MethodGet, url, dial, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
		if err != nil {
			return err
		}
		if len(body) > maxReply {
			return errors.New("reverse IP probe response is too large")
		}
		address := strings.TrimSpace(string(body))
		if strings.HasPrefix(address, "{") {
			var reply struct {
				Result string `json:"ret"`
				Data   struct {
					IP string `json:"ip"`
				} `json:"data"`
			}
			if err := json.Unmarshal(body, &reply); err != nil || reply.Result != "ok" {
				return errors.New("reverse IP probe returned an invalid JSON result")
			}
			address = reply.Data.IP
		}
		ip, err := netip.ParseAddr(address)
		if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is4In6() {
			return errors.New("probe target did not return a public IP address")
		}
		exitIP = ip.String()
		return nil
	})
	return latency, status, exitIP, err
}

func reverseTag(id string) string { return "nodemgt-reverse-" + id }

func reverseDialAddress(raw string) (string, bool) {
	if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		if ip.Zone() != "" || ip.Is4In6() {
			return "", false
		}
		return ip.String(), true
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t/\\@:") {
		return "", false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return "", false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", false
			}
		}
	}
	return host, true
}

func reverseHomeActive(rows []v2.ReverseForward) bool {
	for _, row := range rows {
		if row.InboundID == "" && row.Enabled {
			return true
		}
	}
	return false
}

func xrayReverseForwarding(rows []v2.ReverseForward, inboundTags map[string][]string, dialStack string) ([]map[string]any, []map[string]any, error) {
	var outbounds, rules []map[string]any
	for _, row := range rows {
		tag := reverseTag(row.ID)
		if row.InboundID != "" {
			tags := inboundTags[row.InboundID]
			if len(tags) == 0 {
				continue
			}
			if !row.Enabled {
				tag = "block"
			}
			rules = append(rules, reverseRoute(tags, tag))
			continue
		}
		if !row.Enabled {
			continue
		}
		address, ok := reverseDialAddress(row.Address)
		if !ok || row.Port <= 0 || row.Port > 65535 || row.UUID == "" || row.SNI == "" || row.PublicKey == "" || row.Fingerprint == "" {
			return nil, nil, fmt.Errorf("invalid VLESS reverse dial settings for %s", row.ID)
		}
		ingress, egress := tag+"-in", tag+"-direct"
		outbounds = append(outbounds, map[string]any{
			"tag": tag + "-dial", "protocol": "vless",
			"settings": map[string]any{
				"address": address, "port": row.Port, "id": row.UUID,
				"encryption": "none", "flow": row.Flow,
				"reverse": map[string]any{"tag": ingress},
			},
			"streamSettings": outboundStream("tcp", "reality", row.SNI, row.Fingerprint, "", "", "", "", row.PublicKey, row.ShortID, "", ""),
		}, map[string]any{
			"tag": egress, "protocol": "freedom",
			"settings": xrayReverseEgress(dialStack),
		})
		rules = append(rules, reverseRoute([]string{ingress}, egress))
	}
	return outbounds, rules, nil
}

// Xray uses the first matching rule. Only user overrides scoped to an active
// portal may precede its reverse fallback. Keep the block guard in place for
// broken credentials, and leave unrelated rules in their original order.
func mergeXrayReverseRules(rows []v2.ReverseForward, inboundTags map[string][]string, reverseRules, rules []map[string]any) []map[string]any {
	if len(reverseRules) == 0 {
		return rules
	}
	portals := make(map[string]bool)
	for _, row := range rows {
		if row.InboundID != "" && row.Enabled && row.UUID != "" {
			for _, tag := range inboundTags[row.InboundID] {
				portals[tag] = true
			}
		}
	}
	ordered := make([]map[string]any, 0, len(reverseRules)+len(rules))
	rest := rules[:0]
	for _, rule := range rules {
		users, _ := rule["user"].([]string)
		tags, _ := rule["inboundTag"].([]string)
		if len(users) > 0 && len(tags) > 0 && portals[tags[0]] {
			ordered = append(ordered, rule)
		} else {
			rest = append(rest, rule)
		}
	}
	ordered = append(ordered, reverseRules...)
	return append(ordered, rest...)
}

func xrayReverseEgress(dialStack string) map[string]any {
	strategy := "ForceIP"
	if preference := xrayDomainStrategy(dialStack); preference != "" {
		// Resolve within Xray before the destination is checked by finalRules.
		strategy = "Force" + strings.TrimPrefix(preference, "Use")
	}
	allowed := []string{"0.0.0.0/0", "2000::/3"}
	switch NormalizeDialStack(dialStack) {
	case dialStackIPv4:
		allowed = allowed[:1]
	case dialStackIPv6:
		allowed = allowed[1:]
	}

	return map[string]any{
		"domainStrategy": strategy,
		"finalRules": []map[string]any{
			{"action": "block", "ip": []string{
				"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
				"172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
				"2001::/32", "2002::/16",
			}},
			{"action": "allow", "network": "tcp,udp", "ip": allowed},
			{"action": "block", "ip": []string{"0.0.0.0/0", "::/0"}},
		},
	}
}

func reverseRoute(inboundTags []string, outboundTag string) map[string]any {
	return map[string]any{"type": "field", "inboundTag": inboundTags, "outboundTag": outboundTag}
}
