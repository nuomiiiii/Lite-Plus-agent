package coreadapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
)

func TestXrayReverseStartsWithoutListenersAndBlocksPrivateTargets(t *testing.T) {
	cert, key, _ := auditCerts(t)
	decoy := startTLS13Decoy(t, cert, key)
	defer decoy.Close()
	privateKey, publicKey := realityKeys(t)
	stream, err := json.Marshal(map[string]any{
		"network": "tcp", "security": "reality",
		"realitySettings": map[string]any{
			"target": decoy.Addr().String(), "serverNames": []string{"audit.test"},
			"privateKey": privateKey, "shortIds": []string{"abcd"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const chainID = "house"
	const vision = "xtls-rprx-vision"
	port := freePort(t)
	portalInbound := InboundSpec{
		ID: "portal", Core: "xray", Listen: "127.0.0.1", Port: port, Protocol: "vless",
		StreamJSON: string(stream),
	}
	portal := newXrayCore()
	defer portal.Stop()
	portal.SetReverseForwarding([]v2.ReverseForward{{
		ID: chainID, InboundID: "portal", Enabled: true, UUID: vlessBob, Flow: vision,
	}})
	blocked := UserSpec{ID: "blocked", UUID: "05cc93c9-f3ea-46ae-98e2-4350a48d20bc", Flow: vision}
	portal.SetForwarding(nil, []RouteSpec{
		{ID: chainID, Enabled: true, Priority: -2147483648, RuleJSON: `{"inbound_id":"portal","outbound_id":"block"}`},
		{ID: "override", Enabled: true, Priority: -10, RuleJSON: `{"inbound_id":"portal","outbound_id":"block","user_ids":["blocked"]}`},
	})
	portal.StageUsers([]UserSpec{{ID: "alice", UUID: vlessAlice, Flow: vision}, blocked})
	if err := portal.Start(context.Background(), []InboundSpec{portalInbound}); err != nil {
		t.Fatal(err)
	}
	echo := startTLSEcho(t, cert, key)
	defer echo.Close()
	canReachEcho := func(uuid string) bool {
		client, conn, err := xrayDial(port, uuid, vision, "reality", publicKey, "", echo.Addr().String())
		if err != nil {
			return false
		}
		defer client.Close()
		defer conn.Close()
		return echoConn(conn, []byte("reverse"))
	}
	if canReachEcho(vlessAlice) {
		t.Fatal("offline tunnel fell back to the portal")
	}

	const probeIP = "192.0.2.13"
	const fixtureExitIP = "203.0.113.99"
	ipEcho := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET probe, got %s", r.Method)
		}
		switch r.URL.Path {
		case "/rejected":
			http.Error(w, "upstream is unavailable", http.StatusServiceUnavailable)
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(2500 * time.Millisecond):
			}
		case "/json":
			fmt.Fprintf(w, `{"ret":"ok","data":{"ip":%q,"location":["中国"]}}`, fixtureExitIP)
		case "/ipv6":
			fmt.Fprintln(w, "2001:db8::99")
		default:
			fmt.Fprintln(w, fixtureExitIP)
		}
	}))
	defer ipEcho.Close()
	_, probePort, _ := net.SplitHostPort(ipEcho.Listener.Addr().String())
	probeURL := "http://" + net.JoinHostPort(probeIP, probePort)
	revision := fmt.Sprintf("%x", sha256.Sum256([]byte(vlessBob)))
	if _, _, ip, err := portal.probeReverse(context.Background(), chainID, revision, probeURL); err == nil || ip != "" {
		t.Fatalf("disconnected tunnel reported a reachable exit %q: %v", ip, err)
	}

	home := newXrayCore()
	defer home.Stop()
	home.SetReverseForwarding([]v2.ReverseForward{{
		ID: chainID, Enabled: true, UUID: vlessBob, Address: "127.0.0.1", Port: port, Flow: vision,
		PublicKey: publicKey, SNI: "audit.test", ShortID: "abcd", Fingerprint: "chrome",
	}})
	if err := home.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if home.inst == nil || home.LiveInbounds() {
		t.Fatal("expected a running home core without listeners")
	}
	manager := portal.inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	deadline := time.Now().Add(10 * time.Second)
	for manager.GetHandler(reverseTag(chainID)) == nil {
		if time.Now().After(deadline) {
			t.Fatal("home connection did not register the portal outbound")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if canReachEcho(vlessAlice) {
		t.Fatal("the home exit allowed a private target")
	}
	if canReachEcho(vlessBob) {
		t.Fatal("the tunnel credential could act as a regular user")
	}

	portal.StageUsers([]UserSpec{
		blocked,
		{ID: "alice", UUID: vlessAlice, Flow: vision},
		{ID: "carol", UUID: "8feb6d33-be33-4b11-8fd1-1ba8af64e35c", Flow: vision},
	})
	if err := portal.Start(context.Background(), []InboundSpec{portalInbound}); err != nil {
		t.Fatal(err)
	}
	if portal.inst.GetFeature(outbound.ManagerType()) != manager || manager.GetHandler(reverseTag(chainID)) == nil {
		t.Fatal("ordinary user update discarded the reverse tunnel")
	}

	home.SetReverseForwarding(nil)
	if err := home.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if home.inst != nil {
		t.Fatal("home core stayed active after removing its last tunnel")
	}

	// Route a test-only IPv4 address to local listeners so the successful
	// path can be verified without depending on public network access.
	udpEcho := startUDPEcho(t)
	defer udpEcho.Close()
	_, tcpPort, _ := net.SplitHostPort(echo.Addr().String())
	_, udpPort, _ := net.SplitHostPort(udpEcho.LocalAddr().String())
	home.SetReverseForwarding([]v2.ReverseForward{{
		ID: chainID, Enabled: true, UUID: vlessBob, Address: "127.0.0.1", Port: port, Flow: vision,
		PublicKey: publicKey, SNI: "audit.test", ShortID: "abcd", Fingerprint: "chrome",
	}})
	raw, err := home.configJSON()
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
		Routing   struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	const testIP = "192.0.2.12"
	for protocol, target := range map[string]string{"tcp": echo.Addr().String(), "udp": udpEcho.LocalAddr().String()} {
		tag := "fixture-" + protocol
		cfg.Outbounds = append(cfg.Outbounds, map[string]any{
			"tag": tag, "protocol": "freedom",
			"settings": map[string]any{"redirect": target, "finalRules": []map[string]string{{"action": "allow"}}},
		})
		cfg.Routing.Rules = append([]map[string]any{{
			"type": "field", "inboundTag": []string{reverseTag(chainID) + "-in"},
			"network": protocol, "ip": []string{testIP}, "outboundTag": tag,
		}}, cfg.Routing.Rules...)
	}
	cfg.Outbounds = append(cfg.Outbounds, map[string]any{
		"tag": "fixture-probe", "protocol": "freedom",
		"settings": map[string]any{
			"redirect":   ipEcho.Listener.Addr().String(),
			"finalRules": []map[string]string{{"action": "allow"}},
		},
	})
	cfg.Routing.Rules = append([]map[string]any{{
		"type": "field", "inboundTag": []string{reverseTag(chainID) + "-in"},
		"network": "tcp", "ip": []string{probeIP}, "outboundTag": "fixture-probe",
	}}, cfg.Routing.Rules...)
	raw, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fixtureHome, err := xraycore.StartInstance("json", raw)
	if err != nil {
		t.Fatal(err)
	}
	defer fixtureHome.Close()
	deadline = time.Now().Add(12 * time.Second)
	client, conn, err := xrayDial(port, vlessAlice, vision, "reality", publicKey, "", net.JoinHostPort(testIP, tcpPort))
	for err != nil && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		client, conn, err = xrayDial(port, vlessAlice, vision, "reality", publicKey, "", net.JoinHostPort(testIP, tcpPort))
	}
	if err != nil {
		t.Fatalf("reconnected TCP tunnel: %v", err)
	}
	defer client.Close()
	defer conn.Close()
	if !echoConn(conn, []byte("TCP over reverse")) {
		t.Fatal("TCP echo did not traverse the reverse tunnel")
	}
	// Use the same reachable target to distinguish user policy from a dead tunnel.
	if deniedClient, deniedConn, err := xrayDial(port, blocked.UUID, vision, "reality", publicKey, "", net.JoinHostPort(testIP, tcpPort)); err == nil {
		defer deniedClient.Close()
		defer deniedConn.Close()
		if echoConn(deniedConn, []byte("blocked")) {
			t.Fatal("reverse fallback shadowed the user block")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, status, ip, err := portal.probeReverse(ctx, chainID, revision, probeURL); err != nil || status != http.StatusOK || ip != fixtureExitIP {
		t.Fatalf("reverse probe got status %d with exit %q: %v", status, ip, err)
	}
	if _, status, ip, err := portal.probeReverse(ctx, chainID, revision, probeURL+"/rejected", probeURL+"/json"); err != nil || status != http.StatusOK || ip != fixtureExitIP {
		t.Fatalf("reverse probe did not recover with the JSON endpoint: status %d, exit %q: %v", status, ip, err)
	}
	fallbackCtx, cancelFallback := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelFallback()
	if _, status, ip, err := portal.probeReverse(fallbackCtx, chainID, revision, probeURL+"/slow", probeURL); err != nil || status != http.StatusOK || ip != fixtureExitIP {
		t.Fatalf("reverse probe did not reserve time for the second endpoint: status %d, exit %q: %v", status, ip, err)
	}
	if _, status, ip, err := portal.probeReverse(ctx, chainID, revision, probeURL+"/ipv6"); err != nil || status != http.StatusOK || ip != "2001:db8::99" {
		t.Fatalf("reverse probe did not accept an IPv6 echo: status %d, exit %q: %v", status, ip, err)
	}
	if _, _, ip, err := portal.probeReverse(ctx, chainID, "superseded", probeURL); err == nil || ip != "" {
		t.Fatalf("reverse probe accepted a superseded configuration, exit %q: %v", ip, err)
	}

	udp, err := xraycore.DialUDP(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(testIP, udpPort))
	if err != nil {
		t.Fatal(err)
	}
	timeout := time.AfterFunc(5*time.Second, func() { _ = udp.Close() })
	defer timeout.Stop()
	payload := []byte("UDP over reverse")
	if _, err := udp.WriteTo(payload, udpAddr); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 64)
	n, _, err := udp.ReadFrom(got)
	if err != nil || string(got[:n]) != string(payload) {
		t.Fatalf("UDP echo did not traverse the reverse tunnel: %q, %v", got[:n], err)
	}
	if snapshots := portal.TakeSnapshots(); totalUser(snapshots, "alice") == 0 || totalUser(snapshots, vlessBob) != 0 {
		t.Fatal("reverse traffic was not attributed to the regular user")
	}
}

func TestXrayReverseFirstAndLastUser(t *testing.T) {
	ctx := context.Background()
	c := newXrayCore()
	defer c.Stop()
	key, _ := realityKeys(t)
	stream, err := json.Marshal(map[string]any{
		"network": "tcp", "security": "reality",
		"realitySettings": map[string]any{
			"target": "127.0.0.1:443", "serverNames": []string{"audit.test"},
			"privateKey": key, "shortIds": []string{"abcd"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	specs := []InboundSpec{{
		ID: "entry", Core: "xray", Listen: "127.0.0.1", Port: freePort(t),
		Protocol: "vless", StreamJSON: string(stream),
	}}
	c.SetReverseForwarding([]v2.ReverseForward{{ID: "home", InboundID: "entry", Enabled: true, UUID: vlessBob}})
	if err := c.Start(ctx, specs); err != nil {
		t.Fatal(err)
	}
	inst := c.inst
	handler, err := inst.GetFeature(inbound.ManagerType()).(inbound.Manager).GetHandler(ctx, "entry")
	if err != nil {
		t.Fatal(err)
	}
	manager := unwrapXrayInbound(handler.(proxy.GetInbound).GetInbound()).(proxy.UserManager)
	for _, users := range [][]UserSpec{{{ID: "alice", UUID: vlessAlice}}, nil} {
		c.StageUsers(users)
		if err := c.Start(ctx, specs); err != nil {
			t.Fatal(err)
		}
		if c.inst != inst {
			t.Fatalf("portal restarted with %d ordinary users", len(users))
		}
		if (manager.GetUser(ctx, "alice") != nil) != (len(users) > 0) {
			t.Fatalf("live user list out of sync with %d ordinary users", len(users))
		}
	}
}

func TestXrayReverseIPv6Callback(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	cert, key, _ := auditCerts(t)
	decoy := startTLS13Decoy(t, cert, key)
	defer decoy.Close()
	privateKey, publicKey := realityKeys(t)
	stream, err := json.Marshal(map[string]any{
		"network": "tcp", "security": "reality",
		"realitySettings": map[string]any{
			"target": decoy.Addr().String(), "serverNames": []string{"audit.test"},
			"privateKey": privateKey, "shortIds": []string{"abcd"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const chainID = "home-v6"
	const vision = "xtls-rprx-vision"
	portal := newXrayCore()
	defer portal.Stop()
	portal.StageUsers([]UserSpec{{ID: "alice", UUID: vlessAlice, Flow: vision}})
	portal.SetReverseForwarding([]v2.ReverseForward{{
		ID: chainID, InboundID: "portal-v6", Enabled: true, UUID: vlessBob, Flow: vision,
	}})
	if err := portal.Start(context.Background(), []InboundSpec{{
		ID: "portal-v6", Core: "xray", Listen: "::1", Port: port, Protocol: "vless", StreamJSON: string(stream),
	}}); err != nil {
		t.Fatal(err)
	}

	home := newXrayCore()
	defer home.Stop()
	home.SetDialStack(dialStackIPv4)
	home.SetReverseForwarding([]v2.ReverseForward{{
		ID: chainID, Enabled: true, UUID: vlessBob, Address: "::1", Port: port, Flow: vision,
		PublicKey: publicKey, SNI: "audit.test", ShortID: "abcd", Fingerprint: "chrome",
	}})
	if err := home.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	manager := portal.inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	deadline := time.Now().Add(10 * time.Second)
	for manager.GetHandler(reverseTag(chainID)) == nil {
		if time.Now().After(deadline) {
			t.Fatal("IPv6 callback did not register on the portal")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestXrayReverseConfigUsesNodeDNSAndDialStack(t *testing.T) {
	core := newXrayCore()
	_, publicKey := realityKeys(t)
	core.SetReverseForwarding([]v2.ReverseForward{{
		ID: "home", Enabled: true, UUID: vlessBob, Address: "2001:db8::8", Port: 443,
		PublicKey: publicKey, SNI: "audit.test", ShortID: "abcd", Fingerprint: "chrome",
	}})
	doh := []string{"https://dns.alidns.com/dns-query", "https+local://223.6.6.6/dns-query"}
	core.SetXrayDoH(doh)
	for _, test := range []struct {
		stack    string
		strategy string
		allowed  []string
	}{
		{"dual", "ForceIP", []string{"0.0.0.0/0", "2000::/3"}},
		{"ipv4", "ForceIPv4", []string{"0.0.0.0/0"}},
		{"ipv6", "ForceIPv6", []string{"2000::/3"}},
		{"prefer_ipv4", "ForceIPv4v6", []string{"0.0.0.0/0", "2000::/3"}},
		{"prefer_ipv6", "ForceIPv6v4", []string{"0.0.0.0/0", "2000::/3"}},
	} {
		t.Run(test.stack, func(t *testing.T) {
			core.SetDialStack(test.stack)
			raw, err := core.configJSON()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := xraycore.LoadConfig("json", bytes.NewReader(raw)); err != nil {
				t.Fatalf("Xray rejected the reverse config: %v", err)
			}
			var config struct {
				DNS struct {
					Servers []json.RawMessage `json:"servers"`
					Tag     string            `json:"tag"`
				} `json:"dns"`
				Outbounds []struct {
					Tag      string `json:"tag"`
					Settings struct {
						Address        string `json:"address"`
						DomainStrategy string `json:"domainStrategy"`
						FinalRules     []struct {
							Action string   `json:"action"`
							IP     []string `json:"ip"`
						} `json:"finalRules"`
					} `json:"settings"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal(raw, &config); err != nil {
				t.Fatal(err)
			}
			if len(config.DNS.Servers) != len(doh)+1 || string(config.DNS.Servers[len(doh)]) != `"localhost"` {
				t.Fatalf("Xray system DNS must follow the configured DoH servers: %s", config.DNS.Servers)
			}
			for i, address := range doh {
				var server struct {
					Address string   `json:"address"`
					Domains []string `json:"domains"`
				}
				if err := json.Unmarshal(config.DNS.Servers[i], &server); err != nil {
					t.Fatal(err)
				}
				if server.Address != address || !slices.Equal(server.Domains, []string{"regexp:^.+$"}) {
					t.Fatalf("unexpected DoH server %d: %s", i, config.DNS.Servers[i])
				}
			}
			if config.DNS.Tag != "nodemgt-doh" ||
				!bytes.Contains(raw, []byte(`"inboundTag":["nodemgt-doh"],"outboundTag":"nodemgt-doh-direct"`)) {
				t.Fatalf("missing default route for DoH lookups: %s", raw)
			}
			gotDial, gotExit := false, false
			for _, row := range config.Outbounds {
				switch row.Tag {
				case "nodemgt-doh-direct":
					if row.Settings.DomainStrategy != "AsIs" {
						t.Fatalf("DoH resolver hostnames must use the system resolver: %s", raw)
					}
				case reverseTag("home") + "-dial":
					gotDial = row.Settings.Address == "2001:db8::8"
				case reverseTag("home") + "-direct":
					settings := row.Settings
					gotExit = settings.DomainStrategy == test.strategy &&
						len(settings.FinalRules) == 3 && slices.Equal(settings.FinalRules[1].IP, test.allowed) &&
						settings.FinalRules[2].Action == "block"
				}
			}
			if !gotDial || !gotExit {
				t.Fatalf("unexpected reverse dial or egress for %s: %s", test.stack, raw)
			}
		})
	}
	core.SetXrayDoH(nil)
	raw, err := core.configJSON()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"dns":`)) {
		t.Fatal("clearing node DoH should restore Xray's default DNS")
	}
}

func TestXrayReverseDialAllowsPublicHostname(t *testing.T) {
	core := newXrayCore()
	_, publicKey := realityKeys(t)
	core.SetReverseForwarding([]v2.ReverseForward{{
		ID: "home", Enabled: true, UUID: vlessBob, Address: "Entry.Example.com.", Port: 443,
		PublicKey: publicKey, SNI: "audit.test", ShortID: "abcd", Fingerprint: "chrome",
	}})
	raw, err := core.configJSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xraycore.LoadConfig("json", bytes.NewReader(raw)); err != nil {
		t.Fatalf("Xray rejected a public hostname dial: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"address":"entry.example.com"`)) {
		t.Fatalf("hostname was not kept: %s", raw)
	}
	for _, host := range []string{"localhost", "node.local", "metadata.google.internal"} {
		core.SetReverseForwarding([]v2.ReverseForward{{
			ID: "home", Enabled: true, UUID: vlessBob, Address: host, Port: 443,
			PublicKey: publicKey, SNI: "audit.test", ShortID: "abcd", Fingerprint: "chrome",
		}})
		if _, err := core.configJSON(); err == nil {
			t.Fatalf("dial host %s should be rejected", host)
		}
	}
}
