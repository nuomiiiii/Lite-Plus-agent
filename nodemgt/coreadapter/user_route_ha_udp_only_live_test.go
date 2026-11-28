package coreadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func startSSNetworkExit(t *testing.T, network string, transit *recordingExit) int {
	t.Helper()
	core := NewSingBox()
	t.Cleanup(func() { _ = core.Stop() })
	port := freePort(t)
	setForwarding(t, core, []OutboundSpec{{
		ID: "record", Name: "record", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(transit.addr),
	}}, []RouteSpec{{ID: "route", Enabled: true, RuleJSON: `{"inbound_id":"ss","outbound_id":"record"}`}})
	if err := core.ApplyUsers([]UserSpec{{ID: "ssuser", UUID: vlessAlice, Password: "audit"}}); err != nil {
		t.Fatal(err)
	}
	in := InboundSpec{
		ID: "ss", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "shadowsocks",
		SettingsJSON: fmt.Sprintf(`{"ss_method":"aes-128-gcm","ss_network":%q}`, network),
	}
	if err := core.Start(context.Background(), []InboundSpec{in}); err != nil {
		t.Fatal(err)
	}
	return port
}

func withHAProbes(t *testing.T) (probeHTTP string, probeUDP string) {
	t.Helper()
	httpProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(httpProbe.Close)
	udpProbe := startUDPEcho(t)
	t.Cleanup(func() { _ = udpProbe.Close() })
	prevURL, prevUDP := chainProbeURL, UDPProbe()
	chainProbeURL = httpProbe.URL
	if err := SetUDPProbe(udpProbe.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		chainProbeURL = prevURL
		_ = SetUDPProbe(prevUDP)
	})
	return httpProbe.Listener.Addr().String(), UDPProbe()
}

func waitRecordingUDP(t *testing.T, exit *recordingExit, dest string, n int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for exit.udpCount(dest) < n && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if exit.udpCount(dest) < n {
		t.Fatalf("udp probes dest=%s have=%d want>=%d", dest, exit.udpCount(dest), n)
	}
}

func TestLiveHAUDPOnlyMembersStayOnProxy(t *testing.T) {
	_, probeUDP := withHAProbes(t)
	business := startUDPEcho(t)
	defer business.Close()
	dest := business.LocalAddr().String()
	aTransit := startRecordingExit(t)
	bTransit := startRecordingExit(t)
	portA := startSSNetworkExit(t, "udp", aTransit)
	portB := startSSNetworkExit(t, "udp", bTransit)
	if got, err := ssUDPRoundTrip(fmt.Sprintf("127.0.0.1:%d", portA), "aes-128-gcm", "audit", dest, []byte("verify-a")); err != nil || string(got) != "verify-a" {
		t.Fatalf("UDP-only exit a is not healthy: %q %v", got, err)
	}
	if got, err := ssUDPRoundTrip(fmt.Sprintf("127.0.0.1:%d", portB), "aes-128-gcm", "audit", dest, []byte("verify-b")); err != nil || string(got) != "verify-b" {
		t.Fatalf("UDP-only exit b is not healthy: %q %v", got, err)
	}
	ssSettings := func(port int) string {
		return clientSettings("127.0.0.1", port, map[string]any{"ss_method": "aes-128-gcm", "ss_network": "udp", "password": "audit"})
	}
	for _, mode := range []string{"individual", "failover_no_direct", "failover_with_direct"} {
		t.Run(mode, func(t *testing.T) {
			core := NewSingBox()
			defer core.Stop()
			spec := []OutboundSpec{
				{ID: "a", Name: "a", Protocol: "shadowsocks", Enabled: true, SettingsJSON: ssSettings(portA)},
				{ID: "b", Name: "b", Protocol: "shadowsocks", Enabled: true, SettingsJSON: ssSettings(portB)},
			}
			outboundID := "a"
			if mode != "individual" {
				spec = append(spec, OutboundSpec{ID: "g", Name: "route-ha", Protocol: "failover", Enabled: true, SettingsJSON: fmt.Sprintf(`{"chain_group":true,"route_managed":true,"member_ids":["a","b"],"strategy":"failover","interval":"300ms","fallback_direct":%t}`, mode == "failover_with_direct")})
				outboundID = "g"
			}
			setForwarding(t, core, spec, []RouteSpec{{ID: "ra", Enabled: true, Priority: -10, RuleJSON: fmt.Sprintf(`{"inbound_id":"in1","outbound_id":%q,"user_ids":["ua"]}`, outboundID)}})
			users := testSplitUsers()
			if err := core.ApplyUsers([]UserSpec{users.alice}); err != nil {
				t.Fatal(err)
			}
			port := freePort(t)
			if err := core.Start(context.Background(), []InboundSpec{{ID: "in1", Core: core.Name(), Protocol: "socks", Listen: "127.0.0.1", Port: port}}); err != nil {
				t.Fatal(err)
			}
			if mode != "individual" {
				waitRecordingUDP(t, aTransit, probeUDP, 1)
			}
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			beforeA, beforeB := aTransit.udpCount(dest), bTransit.udpCount(dest)
			ok := policyUDPEchoOK(addr, "alice", "pwa", dest, []byte("udp-only-"+mode))
			added := (aTransit.udpCount(dest) - beforeA) + (bTransit.udpCount(dest) - beforeB)
			t.Logf("mode=%s udpReply=%v packetsViaSSExit=%d probeA=%d probeB=%d", mode, ok, added, aTransit.udpCount(probeUDP), bTransit.udpCount(probeUDP))
			if !ok {
				t.Fatal("client did not get a UDP reply through healthy UDP-only proxies")
			}
			if added == 0 {
				t.Fatal("healthy UDP-only proxies received no business packets; traffic went direct or dropped")
			}
		})
	}
}

func TestLiveHAMixedTCPAndUDPMembers(t *testing.T) {
	_, probeUDP := withHAProbes(t)
	tcpEcho := startEcho(t)
	defer tcpEcho.Close()
	udpEcho := startUDPEcho(t)
	defer udpEcho.Close()
	tcpDest := tcpEcho.Addr().String()
	udpDest := udpEcho.LocalAddr().String()
	tcpTransit := startRecordingExit(t)
	udpTransit := startRecordingExit(t)
	tcpPort := startSSNetworkExit(t, "tcp", tcpTransit)
	udpPort := startSSNetworkExit(t, "udp", udpTransit)
	core := NewSingBox()
	defer core.Stop()
	setForwarding(t, core, []OutboundSpec{
		{ID: "a", Name: "tcp-only", Protocol: "shadowsocks", Enabled: true, SettingsJSON: clientSettings("127.0.0.1", tcpPort, map[string]any{"ss_method": "aes-128-gcm", "ss_network": "tcp", "password": "audit"})},
		{ID: "b", Name: "udp-only", Protocol: "shadowsocks", Enabled: true, SettingsJSON: clientSettings("127.0.0.1", udpPort, map[string]any{"ss_method": "aes-128-gcm", "ss_network": "udp", "password": "audit"})},
		{ID: "g", Name: "route-ha", Protocol: "failover", Enabled: true, SettingsJSON: `{"chain_group":true,"route_managed":true,"member_ids":["a","b"],"strategy":"failover","interval":"300ms","fallback_direct":true}`},
	}, []RouteSpec{{ID: "ra", Enabled: true, Priority: -10, RuleJSON: `{"inbound_id":"in1","outbound_id":"g","user_ids":["ua"]}`}})
	users := testSplitUsers()
	if err := core.ApplyUsers([]UserSpec{users.alice}); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	if err := core.Start(context.Background(), []InboundSpec{{ID: "in1", Core: core.Name(), Protocol: "socks", Listen: "127.0.0.1", Port: port}}); err != nil {
		t.Fatal(err)
	}
	waitRecordingUDP(t, udpTransit, probeUDP, 1)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	d, err := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: "alice", Password: "pwa"}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	beforeTCP := tcpTransit.tcpCount(tcpDest)
	c, err := d.Dial("tcp", tcpDest)
	if err != nil {
		t.Fatalf("tcp through mixed group: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(c, "check"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "check" {
		t.Fatalf("tcp echo %q %v", buf, err)
	}
	_ = c.Close()
	if tcpTransit.tcpCount(tcpDest) <= beforeTCP {
		t.Fatalf("tcp request did not use the tcp-capable member counts=%d", tcpTransit.tcpCount(tcpDest))
	}
	if udpTransit.tcpCount(tcpDest) != 0 {
		t.Fatal("tcp request leaked onto the udp-only member")
	}
	beforeUDP := udpTransit.udpCount(udpDest)
	if !policyUDPEchoOK(addr, "alice", "pwa", udpDest, []byte("mixed-udp")) {
		t.Fatal("udp through mixed group failed")
	}
	if udpTransit.udpCount(udpDest) <= beforeUDP {
		t.Fatal("udp request did not use the udp-capable member")
	}
	if tcpTransit.udpCount(udpDest) != 0 {
		t.Fatal("udp request leaked onto the tcp-only member")
	}
	t.Logf("mixed tcp via tcp-only=%d udp via udp-only=%d", tcpTransit.tcpCount(tcpDest), udpTransit.udpCount(udpDest))
}

func TestLiveHAUDPOnlyFailoverAndRecovery(t *testing.T) {
	_, probeUDP := withHAProbes(t)
	business := startUDPEcho(t)
	defer business.Close()
	dest := business.LocalAddr().String()
	for _, fallbackDirect := range []bool{true, false} {
		t.Run(fmt.Sprintf("fallback_direct=%v", fallbackDirect), func(t *testing.T) {
			aTransit, aUp := toggleRecordingExit(t)
			bTransit, bUp := toggleRecordingExit(t)
			portA := startSSNetworkExit(t, "udp", aTransit)
			portB := startSSNetworkExit(t, "udp", bTransit)
			core := NewSingBox()
			defer core.Stop()
			spec := []OutboundSpec{
				{ID: "a", Name: "a", Protocol: "shadowsocks", Enabled: true, SettingsJSON: clientSettings("127.0.0.1", portA, map[string]any{"ss_method": "aes-128-gcm", "ss_network": "udp", "password": "audit"})},
				{ID: "b", Name: "b", Protocol: "shadowsocks", Enabled: true, SettingsJSON: clientSettings("127.0.0.1", portB, map[string]any{"ss_method": "aes-128-gcm", "ss_network": "udp", "password": "audit"})},
				{ID: "g", Name: "route-ha", Protocol: "failover", Enabled: true, SettingsJSON: fmt.Sprintf(`{"chain_group":true,"route_managed":true,"member_ids":["a","b"],"strategy":"failover","interval":"300ms","fallback_direct":%t}`, fallbackDirect)},
			}
			raw, err := json.Marshal(singBoxOutbounds(spec))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), `"probe_udp":"`+probeUDP+`"`) {
				t.Fatalf("lite-fallback missing configured probe_udp %s in %s", probeUDP, raw)
			}
			setForwarding(t, core, spec, []RouteSpec{{ID: "ra", Enabled: true, Priority: -10, RuleJSON: `{"inbound_id":"in1","outbound_id":"g","user_ids":["ua"]}`}})
			users := testSplitUsers()
			if err := core.ApplyUsers([]UserSpec{users.alice}); err != nil {
				t.Fatal(err)
			}
			port := freePort(t)
			if err := core.Start(context.Background(), []InboundSpec{{ID: "in1", Core: core.Name(), Protocol: "socks", Listen: "127.0.0.1", Port: port}}); err != nil {
				t.Fatal(err)
			}
			waitRecordingUDP(t, aTransit, probeUDP, 1)
			waitRecordingUDP(t, bTransit, probeUDP, 1)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			hit := func() (int, bool) {
				beforeA, beforeB := aTransit.udpCount(dest), bTransit.udpCount(dest)
				ok := policyUDPEchoOK(addr, "alice", "pwa", dest, []byte("ha-udp-only"))
				afterA, afterB := aTransit.udpCount(dest), bTransit.udpCount(dest)
				switch {
				case afterA > beforeA:
					return 0, ok
				case afterB > beforeB:
					return 1, ok
				default:
					return -1, ok
				}
			}
			until := time.Now().Add(8 * time.Second)
			got, ok := -1, false
			for time.Now().Before(until) {
				got, ok = hit()
				if ok && got == 0 {
					break
				}
				time.Sleep(125 * time.Millisecond)
			}
			if !ok || got != 0 {
				t.Fatalf("wanted primary udp-only exit got=%d ok=%v", got, ok)
			}
			t.Logf("primary-up packets a=%d b=%d", aTransit.udpCount(dest), bTransit.udpCount(dest))
			aUp.Store(false)
			until = time.Now().Add(8 * time.Second)
			switched := false
			for time.Now().Before(until) {
				got, ok = hit()
				if ok && got == 1 {
					switched = true
					break
				}
				time.Sleep(125 * time.Millisecond)
			}
			if !switched {
				t.Fatalf("backup udp-only did not take over after primary probe failure last=%d ok=%v", got, ok)
			}
			t.Logf("primary-down packets a=%d b=%d", aTransit.udpCount(dest), bTransit.udpCount(dest))
			nPrimary := aTransit.udpCount(probeUDP)
			aUp.Store(true)
			waitRecordingUDP(t, aTransit, probeUDP, nPrimary+1)
			until = time.Now().Add(8 * time.Second)
			recoveredPrimary := false
			for time.Now().Before(until) {
				got, ok = hit()
				if ok && got == 0 {
					recoveredPrimary = true
					break
				}
				time.Sleep(125 * time.Millisecond)
			}
			if !recoveredPrimary {
				t.Fatalf("new sessions did not return to recovered primary last=%d ok=%v", got, ok)
			}
			t.Logf("primary-recovered packets a=%d b=%d", aTransit.udpCount(dest), bTransit.udpCount(dest))
			aUp.Store(false)
			until = time.Now().Add(8 * time.Second)
			switched = false
			for time.Now().Before(until) {
				got, ok = hit()
				if ok && got == 1 {
					switched = true
					break
				}
				time.Sleep(125 * time.Millisecond)
			}
			if !switched {
				t.Fatalf("backup did not take over again before dual-fault last=%d ok=%v", got, ok)
			}
			bUp.Store(false)
			until = time.Now().Add(8 * time.Second)
			var added int
			ok = false
			for time.Now().Before(until) {
				beforeA, beforeB := aTransit.udpCount(dest), bTransit.udpCount(dest)
				ok = policyUDPEchoOK(addr, "alice", "pwa", dest, []byte("both-down"))
				added = (aTransit.udpCount(dest) - beforeA) + (bTransit.udpCount(dest) - beforeB)
				if added != 0 {
					t.Fatalf("failed udp-only members received business packets: %d", added)
				}
				if fallbackDirect && ok {
					break
				}
				if !fallbackDirect && !ok {
					time.Sleep(150 * time.Millisecond)
					if !policyUDPEchoOK(addr, "alice", "pwa", dest, []byte("both-down")) {
						ok = false
						break
					}
				}
				time.Sleep(125 * time.Millisecond)
			}
			if fallbackDirect && !ok {
				t.Fatal("no UDP reply when both udp-only members failed and fallback_direct enabled")
			}
			if !fallbackDirect && ok {
				t.Fatal("UDP leaked to direct while fallback_direct disabled")
			}
			t.Logf("both-down udpReply=%v newDatagrams=%d fallback=%v", ok, added, fallbackDirect)
			if !fallbackDirect {
				return
			}
			n := bTransit.udpCount(probeUDP)
			bUp.Store(true)
			waitRecordingUDP(t, bTransit, probeUDP, n+1)
			until = time.Now().Add(8 * time.Second)
			for time.Now().Before(until) {
				got, ok = hit()
				if ok && got == 1 {
					t.Logf("recovered onto backup packets a=%d b=%d", aTransit.udpCount(dest), bTransit.udpCount(dest))
					return
				}
				time.Sleep(125 * time.Millisecond)
			}
			t.Fatal("new UDP sessions did not return to the recovered udp-only backup")
		})
	}
}
