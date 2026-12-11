package coreadapter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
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
	portal.StageUsers([]UserSpec{{ID: "alice", UUID: vlessAlice, Flow: vision}})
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
