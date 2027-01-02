package coreadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	M "github.com/sagernet/sing/common/metadata"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestWSConnStreamingAndReadLimit(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		wc := newWSConn(c)
		defer wc.Close()
		buf := make([]byte, 32)
		n, err := wc.Read(buf)
		if err != nil {
			return
		}
		got <- append([]byte(nil), buf[:n]...)
		_, _ = wc.Write([]byte("pong"))
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	wc := newWSConn(c)
	defer wc.Close()
	if _, err := wc.Write([]byte("hello-ws")); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-got:
		if string(msg) != "hello-ws" {
			t.Fatalf("got %q, want hello-ws", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for ws read")
	}
	reply := make([]byte, 16)
	n, err := wc.Read(reply)
	if err != nil || string(reply[:n]) != "pong" {
		t.Fatalf("reply=%q err=%v", reply[:n], err)
	}
}

func TestReadVLESSRequestRejectsNonZeroVersion(t *testing.T) {
	bad := make([]byte, 24)
	bad[0] = 1 // invalid VLESS version
	if _, _, err := readVLESSRequest(bytes.NewReader(bad)); err == nil {
		t.Fatal("expected error for non-zero VLESS version")
	}
}

func TestSingBoxDynamicRemovalAndInboundGrantEnforcement(t *testing.T) {
	c := newSingBoxCore()
	defer c.Stop()
	certPEM, keyPEM := testPEMs(t)
	portA := freePort(t)
	portB := freePort(t)
	inbounds := []InboundSpec{
		{ID: "in-a", Core: "sing-box", Listen: "127.0.0.1", Port: portA, Protocol: "trojan", CertPEM: certPEM, KeyPEM: keyPEM, StreamJSON: `{"security":"tls"}`},
		{ID: "in-b", Core: "sing-box", Listen: "127.0.0.1", Port: portB, Protocol: "trojan", CertPEM: certPEM, KeyPEM: keyPEM, StreamJSON: `{"security":"tls"}`},
	}
	u1 := UserSpec{ID: "u1", UUID: vlessAlice, Password: "pw1", InboundIDs: []string{"in-a", "in-b"}}
	u2 := UserSpec{ID: "u2", UUID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", Password: "pw2", InboundIDs: []string{"in-a"}}
	u3 := UserSpec{ID: "u3", UUID: "cccccccc-cccc-cccc-cccc-cccccccccccc", Password: "pw3", InboundIDs: []string{"in-b"}}
	if err := c.ApplyUsers([]UserSpec{u1, u2, u3}); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background(), inbounds); err != nil {
		t.Fatal(err)
	}
	origInst := c.inst
	if origInst == nil {
		t.Fatal("sing-box instance nil")
	}
	// Revoke u1 from in-b and remove u2 completely: sing-box rebuilds to evict
	// revoked credentials from live listeners (preventing handshake/outbound dial
	// abuse) while immediately blocking u2 globally and u1 on in-b, keeping u1 on
	// in-a and u3 on in-b.
	u1Narrow := UserSpec{ID: "u1", UUID: vlessAlice, Password: "pw1", InboundIDs: []string{"in-a"}}
	if err := c.ApplyUsers([]UserSpec{u1Narrow, u3}); err != nil {
		t.Fatal(err)
	}
	if c.inst == origInst {
		t.Fatal("removing/revoking a user must rebuild sing-box to evict revoked credentials")
	}
	if c.policy.userBlockedForInbound("u1", "in-a") {
		t.Fatal("u1 must remain allowed on in-a")
	}
	if !c.policy.userBlockedForInbound("u1", "in-b") {
		t.Fatal("u1 must be blocked on in-b after grant revocation")
	}
	if c.policy.userBlockedForInbound("u3", "in-b") {
		t.Fatal("u3 must remain allowed on in-b")
	}
	if !c.policy.userBlockedForInbound("u2", "in-a") {
		t.Fatal("removed u2 must be blocked immediately")
	}
}

func TestXrayAndSingBoxBlockCloudIMDSAndTrimUnusedXrayStats(t *testing.T) {
	xr := newXrayCore()
	xr.users = []UserSpec{{ID: "u1", UUID: vlessAlice, Password: "pw"}}
	xr.inbounds = []InboundSpec{{
		ID: "vless-in", Protocol: "vless", Listen: "127.0.0.1", Port: 443,
		StreamJSON: `{"network":"tcp","security":"reality","realitySettings":{"dest":"127.0.0.1:9","serverNames":["audit.test"],"privateKey":"dGVzdA","shortIds":["abcd"]}}`,
	}}
	xraw, err := xr.configJSON()
	if err != nil {
		t.Fatal(err)
	}
	xstr := string(xraw)
	if !strings.Contains(xstr, `"169.254.169.254/32"`) || !strings.Contains(xstr, `"fd00:ec2::254/128"`) {
		t.Fatalf("xray direct outbound must block cloud IMDS: %s", xstr)
	}
	if !strings.Contains(xstr, `"statsUserOnline":true`) {
		t.Fatalf("xray must keep statsUserOnline enabled: %s", xstr)
	}
	for _, unused := range []string{"statsUserUplink", "statsUserDownlink", "statsInboundUplink", "statsInboundDownlink"} {
		if strings.Contains(xstr, unused) {
			t.Fatalf("xray should omit unused stat %s: %s", unused, xstr)
		}
	}

	sb := newSingBoxCore()
	sb.users = []UserSpec{{ID: "u1", UUID: vlessAlice, Password: "pw"}}
	sb.inbounds = []InboundSpec{{
		ID: "hy2", Protocol: "hysteria2", Listen: "127.0.0.1", Port: 443,
		StreamJSON: `{"security":"tls"}`,
	}}
	sraw, err := sb.configJSON()
	if err != nil {
		t.Fatal(err)
	}
	sstr := string(sraw)
	if !strings.Contains(sstr, `"169.254.169.254/32"`) || !strings.Contains(sstr, `"fd00:ec2::254/128"`) {
		t.Fatalf("sing-box route must block cloud IMDS: %s", sstr)
	}
}

func TestPolicyUDPBlocksUnsolicitedPeerAndTracksAllowedPeers(t *testing.T) {
	peers := map[string]struct{}{}
	if udpPeerAllowed(peers, "203.0.113.5") {
		t.Fatal("unseen peer must not be allowed")
	}
	rememberUDPPeer(peers, "203.0.113.5")
	if !udpPeerAllowed(peers, "203.0.113.5") {
		t.Fatal("remembered peer should be allowed")
	}
	if udpPeerAllowed(peers, "203.0.113.6") {
		t.Fatal("unrelated peer must remain blocked")
	}
}

func TestFrontSessionIDsAreUnique(t *testing.T) {
	a := newFrontSessionID("u1")
	b := newFrontSessionID("u1")
	if a == b || !strings.HasPrefix(a, "u1-") || !strings.HasPrefix(b, "u1-") {
		t.Fatalf("expected distinct session IDs, got %q and %q", a, b)
	}
}

func TestPolicyEngineAtomicCountersMatchSnapshotsAndAck(t *testing.T) {
	p := newPolicyEngine()
	p.sync([]UserSpec{{ID: "fast-u1", UUID: vlessAlice, Password: "pw", QuotaBytes: 1000}}, nil)
	if !p.accountLinkBytes("fast-u1", 200) {
		t.Fatal("first 200 payload bytes (400 billed) should pass")
	}
	if !p.accountLinkBytes("fast-u1", 300) {
		t.Fatal("exact remaining 300 payload bytes (600 billed) should pass")
	}
	if !p.userBlocked("fast-u1") {
		t.Fatal("exact quota exhaustion must deny user")
	}
	if p.accountLinkBytes("fast-u1", 1) {
		t.Fatal("post-exhaustion byte must fail")
	}
	snaps := p.snapshots()
	if got := totalUser(snaps, "fast-u1"); got != 1000 {
		t.Fatalf("snapshot bytes = %d, want 1000", got)
	}
	p.ack()
	if snaps := p.snapshots(); len(snaps) != 0 {
		t.Fatalf("expected empty snapshots after ack, got %+v", snaps)
	}
	// Verify JSON marshaling of sing-box WS query fallback remains functional.
	sb := newSingBoxCore()
	sb.users = []UserSpec{{ID: "u1", UUID: vlessAlice, Password: "pw"}}
	sb.inbounds = []InboundSpec{{
		ID: "reality", Protocol: "vless", Listen: "127.0.0.1", Port: 443,
		StreamJSON: `{"network":"tcp","security":"reality","realitySettings":{"dest":"127.0.0.1:9","serverNames":["audit.test"],"privateKey":"dGVzdA","shortIds":["abcd"]}}`,
	}}
	outJSON, _ := json.Marshal(map[string]any{
		"address": "127.0.0.1", "port": 8443, "uuid": vlessAlice,
		"transport": "ws", "ws_path": "/ws?token=1",
	})
	sb.outbounds = []OutboundSpec{{ID: "ws-q", Name: "ws-q", Protocol: "vless", Enabled: true, SettingsJSON: string(outJSON)}}
	sb.routes = []RouteSpec{{ID: "r1", Enabled: true, Priority: 1, RuleJSON: `{"inbound_id":"reality","outbound_id":"ws-q"}`}}
	raw, err := sb.configJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"nodemgt-policy-u1-ws-q"`) {
		t.Fatalf("expected policy exit fallback for ws query path, got %s", raw)
	}
}

func TestSpliceFrontMapTracking(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	f := &spliceFront{}
	f.track(c1)
	f.track(c2)
	if f.tracked() != 2 {
		t.Fatalf("tracked=%d want 2", f.tracked())
	}
	f.drop(c1)
	if f.tracked() != 1 {
		t.Fatalf("tracked=%d want 1", f.tracked())
	}
	f.close()
	if f.tracked() != 0 {
		t.Fatalf("tracked=%d want 0 after close", f.tracked())
	}
	// Post-close track must refuse and close conn immediately (no close() deadlock).
	c3, c4 := net.Pipe()
	defer c4.Close()
	if f.track(c3) {
		t.Fatal("track must return false after close()")
	}
}

func TestSecurityFixesFarFutureExpiryAndProxyCRLFAndIMDS(t *testing.T) {
	// Far-future permanent expiry (> year 2262) must NOT overflow UnixNano() into lockout.
	farFuture := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	p := newPolicyEngine()
	p.sync([]UserSpec{{ID: "perm", UUID: vlessAlice, Password: "pw", ExpiresAt: &farFuture}}, nil)
	if p.userBlocked("perm") {
		t.Fatal("year-9999 expiry overflowed and blocked valid user")
	}

	// SOCKS5 / HTTP proxy CONNECT destination must reject CRLF injection.
	if validProxyDest("example.com:443\r\nX-Injected: 1") {
		t.Fatal("CRLF in proxy dest must be rejected")
	}
	if !validProxyDest("example.com:443") {
		t.Fatal("normal host:port must be accepted")
	}

	// IMDS host/IP checks must catch cloud metadata addresses & domains.
	if !isBlockedIMDSHost("metadata.google.internal") {
		t.Fatal("metadata.google.internal must be blocked")
	}
	for _, ipStr := range []string{"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "fd00:ec2::254"} {
		if !isBlockedIMDSIP(net.ParseIP(ipStr)) {
			t.Fatalf("IMDS IP %s must be blocked", ipStr)
		}
	}

	// Internal loopback ports must be blocked via 127.0.0.1, ::1, 0.0.0.0, ::, and localhost.
	const testInternalPort = 54321
	registerInternalLoopbackPort(testInternalPort)
	defer unregisterInternalLoopbackPort(testInternalPort)
	for _, dest := range []string{
		"127.0.0.1:54321",
		"[::1]:54321",
		"0.0.0.0:54321",
		"[::]:54321",
		"localhost:54321",
	} {
		if !isBlockedDestAddr(dest) {
			t.Fatalf("internal loopback dest %s must be blocked", dest)
		}
	}
	if isBlockedDestAddr("127.0.0.1:54322") {
		t.Fatal("unregistered loopback port should not be blocked")
	}

	// sing-box transit proxy routes must NOT trigger global local DNS resolve
	// and dual mode must start cleanly even with a domain-server proxy outbound.
	sb := newSingBoxCore()
	sb.users = []UserSpec{{ID: "u1", UUID: vlessAlice, Password: "pw"}}
	sb.inbounds = []InboundSpec{{
		ID: "socks-in", Protocol: "socks", Listen: "127.0.0.1", Port: freePort(t),
	}}
	sb.outbounds = []OutboundSpec{{
		ID: "up", Name: "upstream", Protocol: "socks", Enabled: true,
		SettingsJSON: `{"address":"relay.example.com","port":1080}`,
	}}
	sb.routes = []RouteSpec{{
		ID: "r1", Enabled: true, Priority: 1,
		RuleJSON: `{"inbound_id":"socks-in","outbound_id":"up"}`,
	}}
	sraw, err := sb.configJSON()
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		DNS   map[string]any `json:"dns"`
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(sraw, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.DNS) != 0 {
		t.Fatalf("dual mode must not inject dns config: %v", parsed.DNS)
	}
	for _, r := range parsed.Route.Rules {
		if r["action"] == "resolve" {
			t.Fatalf("transit sing-box routes must not emit global resolve rule: %v", parsed.Route.Rules)
		}
	}
	if err := sb.Start(context.Background(), sb.inbounds); err != nil {
		t.Fatalf("sing-box dual mode with domain-server proxy outbound must start cleanly: %v", err)
	}
	_ = sb.Stop()

	// Invalid geo rule tokens must NOT collapse into catch-all sing-box rules.
	badRules := singBoxRouteRules([]RouteSpec{{
		ID: "bad-geo", Enabled: true, Priority: 1,
		RuleJSON: `{"domain":"geosite:bad/code","outbound_id":"block"}`,
	}}, nil, nil, nil, nil)
	if len(badRules) != 0 {
		t.Fatalf("invalid-only geo rule collapsed into catch-all rule: %v", badRules)
	}

	// Non-RFC domain (IsFqdn()==false, IsDomain()==true) must still be caught by isBlockedSocksaddr.
	nonRFC := M.Socksaddr{Fqdn: "-a.metadata.google.internal", Port: 80}
	if !isBlockedSocksaddr(nonRFC) {
		t.Fatal("non-RFC IMDS domain must be blocked by isBlockedSocksaddr")
	}

	// safeXraySystemDialer must dynamically block newly-registered internal loopback ports.
	sd := &safeXraySystemDialer{}
	if _, err := sd.Dial(context.Background(), nil, xnet.TCPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), xnet.Port(testInternalPort)), nil); err == nil {
		t.Fatal("safeXraySystemDialer must block live internal loopback port")
	}
	if _, err := sd.Dial(context.Background(), nil, xnet.TCPDestination(xnet.IPAddress(net.IPv4(169, 254, 169, 254)), xnet.Port(80)), nil); err == nil {
		t.Fatal("safeXraySystemDialer must block cloud IMDS IP")
	}
}
