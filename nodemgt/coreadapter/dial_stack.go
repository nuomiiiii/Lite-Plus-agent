package coreadapter

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dialStackDual       = "dual"
	dialStackIPv4       = "ipv4"
	dialStackIPv6       = "ipv6"
	dialStackPreferIPv4 = "prefer_ipv4"
	dialStackPreferIPv6 = "prefer_ipv6"
)

var (
	imdsBlockedCIDRs = []string{
		"169.254.169.254/32",
		"169.254.0.0/16",
		"100.100.100.200/32",
		"168.63.129.16/32",
		"fd00:ec2::254/128",
		"fe80::/10",
	}
	loopbackBlockedCIDRs = []string{
		"127.0.0.0/8",
		"::1/128",
		"0.0.0.0/8",
		"::/128",
	}
	imdsBlockedPrefixes []netip.Prefix
	imdsBlockedDomains  = []string{
		"metadata.google.internal",
		"metadata.goog",
	}

	internalLoopbackMu    sync.RWMutex
	internalLoopbackPorts = map[int]int{}
)

func init() {
	imdsBlockedPrefixes = make([]netip.Prefix, 0, len(imdsBlockedCIDRs))
	for _, cidr := range imdsBlockedCIDRs {
		imdsBlockedPrefixes = append(imdsBlockedPrefixes, netip.MustParsePrefix(cidr))
	}
}

func registerInternalLoopbackPort(port int) {
	if port <= 0 {
		return
	}
	internalLoopbackMu.Lock()
	internalLoopbackPorts[port]++
	internalLoopbackMu.Unlock()
}

func unregisterInternalLoopbackPort(port int) {
	if port <= 0 {
		return
	}
	internalLoopbackMu.Lock()
	if n := internalLoopbackPorts[port]; n <= 1 {
		delete(internalLoopbackPorts, port)
	} else {
		internalLoopbackPorts[port] = n - 1
	}
	internalLoopbackMu.Unlock()
}

func isInternalLoopbackPort(port int) bool {
	if port <= 0 {
		return false
	}
	internalLoopbackMu.RLock()
	_, ok := internalLoopbackPorts[port]
	internalLoopbackMu.RUnlock()
	return ok
}

func snapshotInternalLoopbackPorts(extra ...int) []int {
	internalLoopbackMu.RLock()
	seen := make(map[int]struct{}, len(internalLoopbackPorts)+len(extra))
	out := make([]int, 0, len(internalLoopbackPorts)+len(extra))
	for p := range internalLoopbackPorts {
		if p > 0 {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	internalLoopbackMu.RUnlock()
	for _, p := range extra {
		if p <= 0 {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

func isAgentInternalLoopback(ip net.IP, port int) bool {
	if port <= 0 || ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsLoopback() && !addr.IsUnspecified() && !(addr.Is4() && addr.As4()[0] == 0) {
		return false
	}
	return isInternalLoopbackPort(port)
}

func isBlockedDestHostPort(host string, port int) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if isBlockedIMDSHost(h) {
		return true
	}
	if (h == "localhost" || strings.HasSuffix(h, ".localhost")) && isInternalLoopbackPort(port) {
		return true
	}
	if addr, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		ip := net.IP(addr.WithZone("").Unmap().AsSlice())
		return isBlockedIMDSIP(ip) || isAgentInternalLoopback(ip, port)
	}
	return false
}

func isBlockedDestAddr(dest string) bool {
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return false
	}
	return isBlockedDestHostPort(host, port)
}

func isBlockedIMDSHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, d := range imdsBlockedDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func isBlockedIMDSIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range imdsBlockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func NormalizeDialStack(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case dialStackIPv4, "ipv4_only", "useipv4":
		return dialStackIPv4
	case dialStackIPv6, "ipv6_only", "useipv6":
		return dialStackIPv6
	case dialStackPreferIPv4, "useipv4v6":
		return dialStackPreferIPv4
	case dialStackPreferIPv6, "useipv6v4":
		return dialStackPreferIPv6
	default:
		return dialStackDual
	}
}

func xrayDomainStrategy(stack string) string {
	switch NormalizeDialStack(stack) {
	case dialStackIPv4:
		return "UseIPv4"
	case dialStackIPv6:
		return "UseIPv6"
	case dialStackPreferIPv4:
		return "UseIPv4v6"
	case dialStackPreferIPv6:
		return "UseIPv6v4"
	default:
		return ""
	}
}

func singBoxDomainStrategy(stack string) string {
	switch NormalizeDialStack(stack) {
	case dialStackIPv4:
		return "ipv4_only"
	case dialStackIPv6:
		return "ipv6_only"
	case dialStackPreferIPv4:
		return "prefer_ipv4"
	case dialStackPreferIPv6:
		return "prefer_ipv6"
	default:
		return ""
	}
}

func skipXrayDialStackOutbound(ob map[string]any) bool {
	kind := outboundKind(ob)
	if kind == "blackhole" || kind == "block" {
		return true
	}
	tag, _ := ob["tag"].(string)
	if strings.HasPrefix(tag, "nodemgt-") {
		return true
	}
	return outboundDialsLoopback(ob)
}

func outboundDialsLoopback(ob map[string]any) bool {
	if hostIsLoopback(stringFromAny(ob["server"])) {
		return true
	}
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return false
	}
	for _, key := range []string{"servers", "vnext"} {
		for _, row := range anyMaps(settings[key]) {
			if hostIsLoopback(stringFromAny(row["address"])) {
				return true
			}
		}
	}
	return false
}

func hostIsLoopback(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func stringFromAny(v any) string {
	s, _ := v.(string)
	return s
}

func ipAllowedByStack(ip net.IP, stack string) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4() != nil
	switch NormalizeDialStack(stack) {
	case dialStackIPv4:
		return v4
	case dialStackIPv6:
		return !v4
	default:
		return true
	}
}

func orderIPsForStack(ips []net.IP, stack string) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip == nil || !ipAllowedByStack(ip, stack) {
			continue
		}
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	switch NormalizeDialStack(stack) {
	case dialStackIPv4:
		return v4
	case dialStackIPv6:
		return v6
	case dialStackPreferIPv6:
		return append(v6, v4...)
	default:
		return append(v4, v6...)
	}
}

func resolveSafeIPs(ctx context.Context, host string, port int, stack string, failOnAnyBlocked bool) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	rawIPs := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if isBlockedIMDSIP(a.IP) || isAgentInternalLoopback(a.IP, port) {
			if failOnAnyBlocked {
				return nil, fmt.Errorf("resolved destination blocked")
			}
			continue
		}
		rawIPs = append(rawIPs, a.IP)
	}
	return orderIPsForStack(rawIPs, stack), nil
}

type safePacketConn struct {
	net.PacketConn
}

func (c *safePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		if isBlockedIMDSIP(ua.IP) || isAgentInternalLoopback(ua.IP, ua.Port) {
			return 0, fmt.Errorf("destination blocked")
		}
	} else if addr != nil && isBlockedDestAddr(addr.String()) {
		return 0, fmt.Errorf("destination blocked")
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *safePacketConn) Upstream() any {
	return c.PacketConn
}

func dialTCPWithStack(dest, stack string, timeout time.Duration) (net.Conn, error) {
	stack = NormalizeDialStack(stack)
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port")
	}
	if isBlockedDestHostPort(host, port) {
		return nil, fmt.Errorf("blocked destination")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ipAllowedByStack(ip, stack) {
			return nil, fmt.Errorf("dial stack %s", stack)
		}
		network := "tcp6"
		if ip.To4() != nil {
			network = "tcp4"
		}
		return net.DialTimeout(network, net.JoinHostPort(ip.String(), portStr), timeout)
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	candidates, err := resolveSafeIPs(ctx, host, port, stack, false)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no allowed target IP")
	}
	dialer := &net.Dialer{Timeout: timeout}
	var lastErr error
	for _, ip := range candidates {
		network := "tcp6"
		if ip.To4() != nil {
			network = "tcp4"
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), portStr))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("dial failed")
	}
	return nil, lastErr
}

func resolveUDPAddrWithStack(dest, stack string) (*net.UDPAddr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return resolveUDPAddrWithStackContext(ctx, dest, stack)
}

func resolveUDPAddrWithStackContext(ctx context.Context, dest, stack string) (*net.UDPAddr, error) {
	stack = NormalizeDialStack(stack)
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("udp port")
	}
	if isBlockedDestHostPort(host, port) {
		return nil, fmt.Errorf("blocked udp destination")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ipAllowedByStack(ip, stack) {
			return nil, fmt.Errorf("udp stack %s", stack)
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	candidates, err := resolveSafeIPs(ctx, host, port, stack, false)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no allowed udp target IP")
	}
	return &net.UDPAddr{IP: candidates[0], Port: port}, nil
}

func applyXrayDialStack(obs []map[string]any, stack string) {
	ds := xrayDomainStrategy(stack)
	if ds == "" {
		return
	}
	for _, ob := range obs {
		if skipXrayDialStackOutbound(ob) {
			continue
		}
		kind := outboundKind(ob)
		if kind == "freedom" || kind == "direct" || kind == "" {
			settings, _ := ob["settings"].(map[string]any)
			if settings == nil {
				settings = map[string]any{}
				ob["settings"] = settings
			}
			settings["domainStrategy"] = ds
			continue
		}
		stream, _ := ob["streamSettings"].(map[string]any)
		if stream == nil {
			stream = map[string]any{}
			ob["streamSettings"] = stream
		}
		sockopt, _ := stream["sockopt"].(map[string]any)
		if sockopt == nil {
			sockopt = map[string]any{}
			stream["sockopt"] = sockopt
		}
		sockopt["domainStrategy"] = ds
	}
}

func singBoxDNS(stack string) map[string]any {
	strategy := singBoxDomainStrategy(stack)
	if strategy == "" {
		return nil
	}
	return map[string]any{
		"servers":  []map[string]any{{"type": "local", "tag": "local"}},
		"final":    "local",
		"strategy": strategy,
	}
}

func applySingBoxDialStack(cfg, route map[string]any, stack string) {
	strategy := singBoxDomainStrategy(stack)
	if strategy == "" {
		return
	}
	if dns := singBoxDNS(stack); dns != nil {
		cfg["dns"] = dns
	}
	if route == nil {
		route = map[string]any{"final": "direct"}
		cfg["route"] = route
	}
	route["default_domain_resolver"] = map[string]any{
		"server":   "local",
		"strategy": strategy,
	}
}
