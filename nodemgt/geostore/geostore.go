package geostore

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxAge  = 7 * 24 * time.Hour
	defaultTimeout = 60 * time.Second
	minDatBytes    = 100 * 1024
	minSRSBytes    = 64
	maxGeoBytes    = 128 << 20
	maxRedirects   = 10
)

// Store keeps Xray geoip.dat/geosite.dat and sing-box rule-set files beside the agent config.
type Store struct {
	Dir     string
	Client  *http.Client
	DatURLs map[string][]string
	SRSURLs func(kind, code string) []string
	MinDat  int64
	MinSRS  int64
	MaxAge  time.Duration

	mu     sync.Mutex
	fileMu map[string]*sync.Mutex
}

func (s *Store) lockFile(name string) func() {
	s.mu.Lock()
	if s.fileMu == nil {
		s.fileMu = map[string]*sync.Mutex{}
	}
	m := s.fileMu[name]
	if m == nil {
		m = &sync.Mutex{}
		s.fileMu[name] = m
	}
	s.mu.Unlock()
	m.Lock()
	return m.Unlock
}

var nonPublicGeoPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
}

func isPublicGeoIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, pfx := range nonPublicGeoPrefixes {
		if pfx.Contains(ip) {
			return false
		}
	}
	return true
}

func safeGeoRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("too many redirects")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "http") {
		return fmt.Errorf("refusing redirect to disallowed scheme %q", req.URL.Scheme)
	}
	for _, prev := range via {
		if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing redirect downgrade from https to %s", req.URL.Scheme)
		}
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.URL.Hostname()), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return fmt.Errorf("refusing redirect to disallowed host %q", host)
	}
	if ip, err := netip.ParseAddr(host); err == nil && !isPublicGeoIP(ip) {
		return fmt.Errorf("refusing redirect to non-public IP %s", ip)
	}
	return nil
}

func safeGeoHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !isPublicGeoIP(ip) {
				return nil, fmt.Errorf("geostore refusing connection to non-public IP %s", ip)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		var v4, v6 []netip.Addr
		for _, ip := range ips {
			if !isPublicGeoIP(ip) {
				continue
			}
			if ip.Unmap().Is4() {
				v4 = append(v4, ip.Unmap())
			} else {
				v6 = append(v6, ip)
			}
		}
		ordered := append(v4, v6...)
		if len(ordered) == 0 {
			return nil, fmt.Errorf("geostore resolved %q only to non-public IPs", host)
		}
		var lastErr error
		for _, ip := range ordered {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return &http.Client{
		Timeout:       defaultTimeout,
		Transport:     tr,
		CheckRedirect: safeGeoRedirect,
	}
}

// ValidCode reports whether a geoip/geosite code is safe for filenames and URLs.
func ValidCode(code string) bool {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 128 || code[0] == '.' || code[len(code)-1] == '.' || strings.Contains(code, "..") {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{
		Dir:     dir,
		Client:  safeGeoHTTPClient(),
		DatURLs: defaultDatURLs(),
		SRSURLs: defaultSRSURLs,
		MinDat:  minDatBytes,
		MinSRS:  minSRSBytes,
		MaxAge:  defaultMaxAge,
	}, nil
}

func defaultDatURLs() map[string][]string {
	return map[string][]string{
		"geoip.dat": {
			"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
			"https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
		},
		"geosite.dat": {
			"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
			"https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
		},
	}
}

func defaultSRSURLs(kind, code string) []string {
	name := kind + "-" + code + ".srs"
	repo := "sing-geosite"
	if kind == "geoip" {
		repo = "sing-geoip"
	}
	escaped := url.PathEscape(name)
	return []string{
		"https://raw.githubusercontent.com/SagerNet/" + repo + "/rule-set/" + escaped,
		"https://cdn.jsdelivr.net/gh/SagerNet/" + repo + "@rule-set/" + escaped,
	}
}

func BindXray(dir string) {
	if os.Getenv("XRAY_LOCATION_ASSET") == dir {
		return
	}
	_ = os.Setenv("XRAY_LOCATION_ASSET", dir)
}

func (s *Store) safePath(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || filepath.Base(name) != name {
		return "", fmt.Errorf("invalid geo asset name %q", name)
	}
	root := filepath.Clean(s.Dir)
	dest := filepath.Clean(filepath.Join(root, name))
	rel, err := filepath.Rel(root, dest)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("geo asset path escapes directory: %q", name)
	}
	return dest, nil
}

func RuleSetFile(kind, code string) string {
	return kind + "-" + code + ".srs"
}

func (s *Store) Ensure(ctx context.Context, geosite, geoip []string, cores ...string) error {
	if s == nil {
		return nil
	}
	needXray, needSingBox := wantedCores(cores)
	if !needXray && !needSingBox {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if needXray {
		BindXray(s.Dir)
		needDat := map[string]bool{}
		if len(geosite) > 0 {
			needDat["geosite.dat"] = true
		}
		if len(geoip) > 0 {
			needDat["geoip.dat"] = true
		}
		for name := range needDat {
			if err := s.ensureFile(ctx, name, s.DatURLs[name], s.minSize(name), false); err != nil {
				return err
			}
		}
	}
	if needSingBox {
		for _, code := range geosite {
			if !ValidCode(code) {
				return fmt.Errorf("invalid geosite code %q", code)
			}
			name := RuleSetFile("geosite", code)
			if err := s.ensureFile(ctx, name, s.srsURLs("geosite", code), s.minSize(name), false); err != nil {
				return err
			}
		}
		for _, code := range geoip {
			if strings.EqualFold(code, "private") {
				continue
			}
			if !ValidCode(code) {
				return fmt.Errorf("invalid geoip code %q", code)
			}
			name := RuleSetFile("geoip", code)
			if err := s.ensureFile(ctx, name, s.srsURLs("geoip", code), s.minSize(name), false); err != nil {
				return err
			}
		}
	}
	return nil
}

func wantedCores(cores []string) (xray, singbox bool) {
	if len(cores) == 0 {
		return true, true
	}
	for _, name := range cores {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "xray":
			xray = true
		case "sing-box", "singbox":
			singbox = true
		}
	}
	return xray, singbox
}

func (s *Store) RefreshStale(ctx context.Context) {
	if s == nil {
		return
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		info, err := ent.Info()
		if err != nil || time.Since(info.ModTime()) < s.maxAge() {
			continue
		}
		urls, min := s.urlsFor(name)
		if len(urls) == 0 {
			continue
		}
		_ = s.ensureFile(ctx, name, urls, min, true)
	}
}

func (s *Store) srsURLs(kind, code string) []string {
	if s.SRSURLs == nil {
		return defaultSRSURLs(kind, code)
	}
	return s.SRSURLs(kind, code)
}

func (s *Store) urlsFor(name string) ([]string, int64) {
	if urls := s.DatURLs[name]; len(urls) > 0 {
		return urls, s.minSize(name)
	}
	if !strings.HasSuffix(name, ".srs") {
		return nil, 0
	}
	base := strings.TrimSuffix(name, ".srs")
	kind, code, ok := strings.Cut(base, "-")
	if !ok || (kind != "geosite" && kind != "geoip") || !ValidCode(code) {
		return nil, 0
	}
	return s.srsURLs(kind, code), s.minSize(name)
}

func (s *Store) minSize(name string) int64 {
	if strings.HasSuffix(name, ".dat") {
		if s.MinDat > 0 {
			return s.MinDat
		}
		return minDatBytes
	}
	if s.MinSRS > 0 {
		return s.MinSRS
	}
	return minSRSBytes
}

func (s *Store) maxAge() time.Duration {
	if s.MaxAge > 0 {
		return s.MaxAge
	}
	return defaultMaxAge
}

func (s *Store) ensureFile(ctx context.Context, name string, urls []string, min int64, refresh bool) error {
	path, err := s.safePath(name)
	if err != nil {
		return err
	}
	if !refresh {
		if info, err := os.Stat(path); err == nil && info.Size() >= min {
			return nil
		}
	}
	unlock := s.lockFile(name)
	defer unlock()
	if !refresh {
		if info, err := os.Stat(path); err == nil && info.Size() >= min {
			return nil
		}
	}
	var last error
	for _, raw := range urls {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.download(ctx, raw, path, min); err != nil {
			last = err
			continue
		}
		return nil
	}
	if !refresh {
		if info, err := os.Stat(path); err == nil && info.Size() >= min {
			return nil
		}
	}
	if last == nil {
		last = fmt.Errorf("no download URL for %s", name)
	}
	return fmt.Errorf("download %s: %w", name, last)
}

func (s *Store) download(ctx context.Context, rawURL, dest string, min int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Lite-Plus-agent")
	client := s.Client
	if client == nil {
		client = safeGeoHTTPClient()
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", rawURL, res.StatusCode)
	}
	tmp, err := os.CreateTemp(s.Dir, ".geo-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	n, err := io.Copy(tmp, io.LimitReader(res.Body, maxGeoBytes+1))
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if n > maxGeoBytes {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("%s: response exceeds maximum size %d bytes", rawURL, maxGeoBytes)
	}
	if n < min {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("%s: got %d bytes, want at least %d", rawURL, n, min)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
