package dnsresolver

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
)

var flags = pkg_flags.GlobalConfig
var (
	DNSServers = []string{
		"[2606:4700:4700::1111]:53", // Cloudflare IPv6
		"[2606:4700:4700::1001]:53", // Cloudflare IPv6 备用
		"[2001:4860:4860::8888]:53", // Google IPv6
		"[2001:4860:4860::8844]:53", // Google IPv6 备用

		"114.114.114.114:53", // 114DNS，中国大陆
		"1.1.1.1:53",         // Cloudflare IPv4
		"8.8.8.8:53",         // Google IPv4
		"8.8.4.4:53",         // Google IPv4 备用
		"223.5.5.5:53",       // 阿里DNS，中国大陆
		"119.29.29.29:53",    // DNSPod，中国大陆
	}

	// CustomDNSServer 自定义DNS服务器，可以通过命令行参数设置
	CustomDNSServer string

	preferV4Once sync.Once
	hasIPv4      bool
	httpClientMu sync.Mutex
	httpClients  = make(map[httpClientKey]*http.Client)
)

type httpClientKey struct {
	timeout          time.Duration
	ignoreUnsafeCert bool
	preferIPVersion  string
}

// SetCustomDNSServer 设置自定义DNS服务器
func SetCustomDNSServer(dnsServer string) {
	if dnsServer == "" {
		return
	}
	CustomDNSServer = normalizeDNSServer(dnsServer)
}

// normalizeDNSServer 将输入的 DNS 服务器字符串规范化为 host:port 形式：
// - IPv6 地址自动加方括号并补全端口 :53（若未提供）
// - IPv4/域名未提供端口时补全 :53
func normalizeDNSServer(s string) string {
	s = strings.TrimSpace(s)
	// 已是 [ipv6]:port 或 host:port 形式
	if (strings.HasPrefix(s, "[") && strings.Contains(s, "]:")) || (strings.Count(s, ":") == 1 && !strings.Contains(s, "]")) {
		return s
	}
	// 纯 IPv6（未加端口/括号）
	if strings.Count(s, ":") >= 2 && !strings.Contains(s, "]") {
		return "[" + s + "]:53"
	}
	// 其它情况：若未包含端口则补 53
	if !strings.Contains(s, ":") {
		return s + ":53"
	}
	return s
}

// getCurrentDNSServer 获取当前要使用的DNS服务器
func getCurrentDNSServer() string {
	if CustomDNSServer != "" {
		return CustomDNSServer
	}
	// 如果没有设置自定义DNS，返回空字符串，表示应使用系统默认解析器
	return ""
}

// GetCustomResolver 返回一个解析器：
// - 若设置了自定义 DNS：使用该服务器（并在失败时尝试内置列表作为兜底）。
// - 若未设置自定义 DNS：返回系统默认解析器（不使用内置列表）。
func GetCustomResolver() *net.Resolver {
	// 未设置自定义 DNS，直接使用系统默认解析器
	if getCurrentDNSServer() == "" {
		return net.DefaultResolver
	}

	// 设置了自定义 DNS，则构造使用自定义 DNS 的解析器
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 10 * time.Second}

			dialNet := "udp"
			if strings.HasPrefix(strings.ToLower(network), "tcp") {
				dialNet = "tcp"
			}
			// 优先使用自定义 DNS 服务器
			dnsServer := getCurrentDNSServer()
			if dnsServer != "" {
				if conn, err := d.DialContext(ctx, dialNet, dnsServer); err == nil {
					return conn, nil
				}
			}
			log.Printf("Custom DNS server %s is unreachable, trying fallback servers", dnsServer)
			// 如果自定义DNS不可用，则尝试内置列表作为兜底
			for _, server := range DNSServers {
				if server == dnsServer {
					continue
				}
				if conn, err := d.DialContext(ctx, dialNet, server); err == nil {
					return conn, nil
				}
			}

			return nil, fmt.Errorf("no available DNS server")
		},
	}
}

// buildTransportWithPreference 构建带有自定义解析/拨号策略的 HTTP 传输层，可注入 TLS 配置
func buildTransportWithPreference(timeout time.Duration, tlsConfig *tls.Config, preferIPVersion string) *http.Transport {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	customResolver := GetCustomResolver()
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := customResolver.LookupHost(ctx, host)
			if err != nil {
				return nil, err
			}
			return dialResolvedIPs(ctx, network, port, ips, timeout, preferIPVersion)
		},
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   4,
		MaxConnsPerHost:       8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
	}
}

func GetHTTPClient(timeout time.Duration) *http.Client {
	return getHTTPClientWithTLS(timeout, "", flags.IgnoreUnsafeCert)
}

// GetStrictHTTPClient returns an HTTP client that always enforces TLS
// certificate verification regardless of --ignore-unsafe-cert. Use this for
// external public endpoints such as GitHub release APIs and self-update downloads.
func GetStrictHTTPClient(timeout time.Duration) *http.Client {
	return getHTTPClientWithTLS(timeout, "", false)
}

// GetHTTPClientWithPreference 返回一个使用自定义解析器并按指定 IP 版本排序的 HTTP 客户端。
// preferIPVersion 为 "4" 或 "6" 时固定优先对应地址；为空时保留自动选择逻辑。
func GetHTTPClientWithPreference(timeout time.Duration, preferIPVersion string) *http.Client {
	return getHTTPClientWithTLS(timeout, normalizeIPVersionPreference(preferIPVersion), flags.IgnoreUnsafeCert)
}

func getHTTPClientWithTLS(timeout time.Duration, preferIPVersion string, ignoreUnsafeCert bool) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	key := httpClientKey{timeout: timeout, ignoreUnsafeCert: ignoreUnsafeCert, preferIPVersion: preferIPVersion}
	httpClientMu.Lock()
	defer httpClientMu.Unlock()
	if client := httpClients[key]; client != nil {
		return client
	}
	client := &http.Client{
		Transport: buildTransportWithPreference(timeout, &tls.Config{
			InsecureSkipVerify: ignoreUnsafeCert,
		}, preferIPVersion),
		Timeout: timeout,
	}
	httpClients[key] = client
	return client
}

// GetNetDialer 返回一个使用自定义DNS解析器的网络拨号器
func GetNetDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Resolver:  GetCustomResolver(),
	}
}

// GetDialContextWithPreference 返回一个可显式指定 IPv4/IPv6 优先级的 DialContext。
// preferIPVersion 为 "4" 或 "6" 时固定优先对应地址；为空时保留自动选择逻辑。
func GetDialContextWithPreference(timeout time.Duration, preferIPVersion string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	resolver := GetCustomResolver()
	preferIPVersion = normalizeIPVersionPreference(preferIPVersion)

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}

		// 为解析设置一个带超时的子 context，避免整体拨号过快超时
		lookupCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		ips, err := resolver.LookupHost(lookupCtx, host)
		if err != nil {
			return nil, err
		}

		return dialResolvedIPs(ctx, network, port, ips, timeout, preferIPVersion)
	}
}

const (
	happyEyeballsDelay     = 250 * time.Millisecond
	maxPerAttemptDialWait  = 30 * time.Second
)

func perAttemptDialTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 || timeout > maxPerAttemptDialWait {
		return maxPerAttemptDialWait
	}
	return timeout
}

// dialResolvedIPs races IPv4/IPv6 connections with RFC 8305 Happy Eyeballs
// staggering when no explicit IP version preference is forced, so a silently
// blackholed address family does not stall the entire connection timeout.
// When preferIPVersion ("4" or "6") is explicitly forced, all preferred-family
// addresses are attempted before falling back to the secondary family.
func dialResolvedIPs(ctx context.Context, network, port string, ips []string, timeout time.Duration, preferIPVersion string) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, fmt.Errorf("failed to dial: no resolved IPs")
	}
	preferIPVersion = normalizeIPVersionPreference(preferIPVersion)
	if preferIPVersion != "" {
		primary, secondary := partitionIPsByFamily(ips, preferIPVersion)
		if len(primary) == 0 && len(secondary) == 0 {
			return nil, fmt.Errorf("failed to dial: no valid resolved IPs")
		}
		if len(primary) > 0 {
			primaryTimeout := timeout
			if len(secondary) > 0 && timeout > 0 {
				const minPrimaryTimeout = 100 * time.Millisecond
				half := perAttemptDialTimeout(timeout) / 2
				if half < minPrimaryTimeout {
					if timeout < minPrimaryTimeout {
						half = timeout
					} else {
						half = minPrimaryTimeout
					}
				}
				if half < primaryTimeout {
					primaryTimeout = half
				}
			}
			conn, err := dialCandidateBatch(ctx, network, port, primary, primaryTimeout)
			if err == nil || len(secondary) == 0 || ctx.Err() != nil {
				return conn, err
			}
			secConn, secErr := dialCandidateBatch(ctx, network, port, secondary, timeout)
			if secErr == nil {
				return secConn, nil
			}
			return nil, err
		}
		return dialCandidateBatch(ctx, network, port, secondary, timeout)
	}
	ordered := orderIPsForDial(ips, "")
	if len(ordered) == 0 {
		return nil, fmt.Errorf("failed to dial: no valid resolved IPs")
	}
	return dialCandidateBatch(ctx, network, port, ordered, timeout)
}

func dialCandidateBatch(ctx context.Context, network, port string, ordered []string, timeout time.Duration) (net.Conn, error) {
	attemptTimeout := perAttemptDialTimeout(timeout)
	if len(ordered) == 1 {
		d := &net.Dialer{Timeout: attemptTimeout, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, net.JoinHostPort(ordered[0], port))
	}

	batchTimeout := timeout
	if batchTimeout <= 0 {
		batchTimeout = attemptTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, batchTimeout)
	defer cancel()

	type dialResult struct {
		conn net.Conn
		err  error
	}
	results := make(chan dialResult, len(ordered))
	var active int
	var lastErr error
	var winnerClaimed atomic.Bool

	startAttempt := func(ip string) {
		active++
		go func(targetIP string) {
			d := &net.Dialer{Timeout: attemptTimeout, KeepAlive: 30 * time.Second}
			conn, err := d.DialContext(dialCtx, network, net.JoinHostPort(targetIP, port))
			if err == nil && conn != nil {
				if dialCtx.Err() != nil || !winnerClaimed.CompareAndSwap(false, true) {
					_ = conn.Close()
					conn = nil
					err = context.Canceled
				}
			}
			results <- dialResult{conn: conn, err: err}
		}(ip)
	}

	drainWinnerOnAbort := func() {
		// If a goroutine won the CAS right as dialCtx expired, close its conn
		// once it arrives so no TCP socket leaks.
		if !winnerClaimed.CompareAndSwap(false, true) {
			go func() {
				for i := 0; i < active; i++ {
					res := <-results
					if res.conn != nil {
						_ = res.conn.Close()
					}
				}
			}()
		}
	}

	idx := 0
	startAttempt(ordered[idx])
	idx++

	timer := time.NewTimer(happyEyeballsDelay)
	defer timer.Stop()

	for active > 0 {
		if idx < len(ordered) {
			select {
			case res := <-results:
				active--
				if res.err == nil && res.conn != nil {
					cancel()
					return res.conn, nil
				}
				lastErr = res.err
				// Previous attempt failed immediately; start the next candidate right away.
				startAttempt(ordered[idx])
				idx++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(happyEyeballsDelay)
			case <-timer.C:
				startAttempt(ordered[idx])
				idx++
				if idx < len(ordered) {
					timer.Reset(happyEyeballsDelay)
				}
			case <-dialCtx.Done():
				drainWinnerOnAbort()
				return nil, dialCtx.Err()
			}
		} else {
			select {
			case res := <-results:
				active--
				if res.err == nil && res.conn != nil {
					cancel()
					return res.conn, nil
				}
				lastErr = res.err
			case <-dialCtx.Done():
				drainWinnerOnAbort()
				return nil, dialCtx.Err()
			}
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("failed to dial to any of the resolved IPs: %w", lastErr)
	}
	return nil, fmt.Errorf("failed to dial to any of the resolved IPs")
}

func partitionIPsByFamily(ips []string, preferIPVersion string) (primary, secondary []string) {
	var v4, v6 []string
	for _, ip := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			continue
		}
		normalized := addr.String()
		if addr.Is4() || addr.Is4In6() {
			v4 = append(v4, normalized)
		} else {
			v6 = append(v6, normalized)
		}
	}
	if preferIPVersion == "6" {
		return v6, v4
	}
	return v4, v6
}

func orderIPsForDial(ips []string, preferIPVersion string) []string {
	preferIPVersion = normalizeIPVersionPreference(preferIPVersion)
	if preferIPVersion != "" {
		primary, secondary := partitionIPsByFamily(ips, preferIPVersion)
		return append(primary, secondary...)
	}
	v4, v6 := partitionIPsByFamily(ips, "4")
	// Interleave families so the staggered Happy Eyeballs attempt always races the other family next.
	primary, secondary := v4, v6
	if !preferIPv4First() {
		primary, secondary = v6, v4
	}
	out := make([]string, 0, len(primary)+len(secondary))
	maxLen := len(primary)
	if len(secondary) > maxLen {
		maxLen = len(secondary)
	}
	for i := 0; i < maxLen; i++ {
		if i < len(primary) {
			out = append(out, primary[i])
		}
		if i < len(secondary) {
			out = append(out, secondary[i])
		}
	}
	return out
}

func normalizeIPVersionPreference(preferIPVersion string) string {
	if preferIPVersion == "4" || preferIPVersion == "6" {
		return preferIPVersion
	}
	return ""
}

// preferIPv4First 检测本机是否存在可用的 IPv4 地址，若没有则在连接尝试中优先 IPv6
func preferIPv4First() bool {
	preferV4Once.Do(func() {
		ifaces, _ := net.Interfaces()
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if ip.To4() != nil {
					hasIPv4 = true
					return
				}
			}
		}
		hasIPv4 = false
	})
	return hasIPv4
}
