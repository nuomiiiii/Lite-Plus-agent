package coreadapter

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func toggleRecordingExit(t *testing.T) (*recordingExit, *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	allowed := &atomic.Bool{}
	allowed.Store(true)
	exit := &recordingExit{addr: ln.Addr().String(), ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if allowed.Load() {
				go handleRecordingSOCKS(exit, conn)
				continue
			}
			_ = conn.Close()
		}
	}()
	return exit, allowed
}

func liveHAConfig(exits [3]*recordingExit, fallbackDirect bool) ([]OutboundSpec, []RouteSpec) {
	return []OutboundSpec{
		{ID: "a", Name: "exit-primary", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[0].addr)},
		{ID: "b", Name: "exit-standby", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[1].addr)},
		{ID: "c", Name: "exit-catchall", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[2].addr)},
		{ID: "g", Name: "route-ha", Protocol: "failover", Enabled: true, SettingsJSON: fmt.Sprintf(`{"chain_group":true,"route_managed":true,"member_ids":["a","b"],"strategy":"failover","interval":"300ms","fallback_direct":%t}`, fallbackDirect)},
	}, []RouteSpec{
		{ID: "ra", Priority: -10, Enabled: true, RuleJSON: `{"inbound_id":"in1","outbound_id":"g","user_ids":["ua"]}`},
		{ID: "rc", Priority: 0, Enabled: true, RuleJSON: `{"inbound_id":"in1","outbound_id":"c"}`},
	}
}

func TestLiveUserRouteFailover(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()
	origProbe := chainProbeURL
	chainProbeURL = probe.URL
	t.Cleanup(func() { chainProbeURL = origProbe })
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	probeAddr := probe.Listener.Addr().String()
	for _, makeCore := range []func() Core{NewXray, NewSingBox} {
		for _, fallbackDirect := range []bool{false, true} {
			core := makeCore()
			t.Run(fmt.Sprintf("%s/fallback_direct=%v", core.Name(), fallbackDirect), func(t *testing.T) {
				defer core.Stop()
				primary, primaryUp := toggleRecordingExit(t)
				standby, backupUp := toggleRecordingExit(t)
				catchall := startRecordingExit(t)
				exits := [3]*recordingExit{primary, standby, catchall}
				out, routes := liveHAConfig(exits, fallbackDirect)
				setForwarding(t, core, out, routes)
				users := testSplitUsers()
				if err := core.ApplyUsers([]UserSpec{users.alice, users.bob}); err != nil {
					t.Fatal(err)
				}
				port := freePort(t)
				if err := core.Start(context.Background(), []InboundSpec{{ID: "in1", Core: core.Name(), Protocol: "socks", Listen: "127.0.0.1", Port: port}}); err != nil {
					t.Fatal(err)
				}
				addr := fmt.Sprintf("127.0.0.1:%d", port)
				connect := func(user, password string) (int, bool) {
					before := tcpCounts(exits, dest)
					d, err := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: user, Password: password}, &net.Dialer{Timeout: time.Second})
					if err != nil {
						t.Fatal(err)
					}
					c, err := d.Dial("tcp", dest)
					if err != nil {
						return -1, false
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(time.Second))
					if _, err := io.WriteString(c, "check"); err != nil {
						return -1, false
					}
					buf := make([]byte, 5)
					if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "check" {
						return -1, false
					}
					deadline := time.Now().Add(300 * time.Millisecond)
					for time.Now().Before(deadline) {
						for i, count := range tcpCounts(exits, dest) {
							if count > before[i] {
								return i, true
							}
						}
						time.Sleep(20 * time.Millisecond)
					}
					return -1, true
				}
				await := func(want int) {
					t.Helper()
					until := time.Now().Add(8 * time.Second)
					last := -1
					directHits := 0
					for time.Now().Before(until) {
						var ok bool
						last, ok = connect("alice", "pwa")
						if ok && last == want {
							return
						}
						if ok && last == -1 {
							directHits++
						}
						time.Sleep(125 * time.Millisecond)
					}
					t.Fatalf("alice wanted exit %d last=%d counts=%v direct=%d standby probes=%d", want, last, tcpCounts(exits, dest), directHits, standby.tcpCount(probeAddr))
				}
				awaitConsecutive := func(want, n int) {
					t.Helper()
					await(want)
					for i := 0; i < n; i++ {
						got, ok := connect("alice", "pwa")
						if !ok || got != want {
							t.Fatalf("alice consecutive[%d] wanted exit %d got=%d ok=%v counts=%v", i, want, got, ok, tcpCounts(exits, dest))
						}
					}
				}
				waitProbes := func(exit *recordingExit, before int) {
					t.Helper()
					deadline := time.Now().Add(8 * time.Second)
					for exit.tcpCount(probeAddr) < before+3 && time.Now().Before(deadline) {
						time.Sleep(50 * time.Millisecond)
					}
					if exit.tcpCount(probeAddr) < before+3 {
						t.Fatalf("recovery probes did not reach %s had=%d", exit.addr, exit.tcpCount(probeAddr)-before)
					}
				}
				logExits := func(stage string) {
					t.Helper()
					t.Logf("%s counts=%v primary_probes=%d standby_probes=%d", stage, tcpCounts(exits, dest), primary.tcpCount(probeAddr), standby.tcpCount(probeAddr))
				}

				await(0)
				logExits("both-healthy")
				primaryUp.Store(false)
				directBefore := 0
				until := time.Now().Add(8 * time.Second)
				switched := false
				for time.Now().Before(until) {
					got, ok := connect("alice", "pwa")
					if ok && got == -1 {
						directBefore++
					}
					if ok && got == 1 {
						switched = true
						break
					}
					time.Sleep(125 * time.Millisecond)
				}
				if !switched {
					t.Fatalf("standby did not receive alice after primary failure; direct=%d probes=%d counts=%v", directBefore, standby.tcpCount(probeAddr), tcpCounts(exits, dest))
				}
				if directBefore != 0 {
					t.Fatalf("alice used direct while standby was healthy (%d connections)", directBefore)
				}
				logExits("primary-down")
				if got, ok := connect("bob", "pwb"); !ok || got != 2 {
					t.Fatalf("bob lost catchall exit got=%d ok=%v", got, ok)
				}
				var udpDest string
				if core.Name() != "xray" {
					udpEcho := startUDPEcho(t)
					defer udpEcho.Close()
					udpDest = udpEcho.LocalAddr().String()
				}
				expectUDP := func(stage string, want int, allowDirect bool) {
					t.Helper()
					if udpDest == "" {
						return
					}
					until := time.Now().Add(8 * time.Second)
					var lastOK bool
					var lastDirect bool
					for time.Now().Before(until) {
						before := udpCounts(exits, udpDest)
						ok := policyUDPEchoOK(addr, "alice", "pwa", udpDest, []byte("ha-udp-"+stage))
						after := udpCounts(exits, udpDest)
						if want >= 0 && after[want] > before[want] {
							t.Logf("udp-%s exit=%d counts=%v", stage, want, after)
							return
						}
						direct := ok && after == before
						lastOK, lastDirect = ok, direct
						if allowDirect && direct {
							t.Logf("udp-%s direct counts=%v", stage, after)
							return
						}
						time.Sleep(125 * time.Millisecond)
					}
					t.Fatalf("udp-%s wanted exit %d allowDirect=%v lastOK=%v lastDirect=%v counts=%v", stage, want, allowDirect, lastOK, lastDirect, udpCounts(exits, udpDest))
				}
				expectUDP("primary-down", 1, false)
				primaryUp.Store(false)
				backupUp.Store(false)
				if fallbackDirect {
					await(-1)
					logExits("both-down-direct")
					expectUDP("both-down-direct", -1, true)
					n := standby.tcpCount(probeAddr)
					backupUp.Store(true)
					waitProbes(standby, n)
					logExits("backup-probes")
					awaitConsecutive(1, 5)
					logExits("recover-backup")
					expectUDP("recover-backup", 1, false)
					backupUp.Store(false)
					await(-1)
					logExits("backup-down-direct")
					expectUDP("backup-down-direct", -1, true)
					n = primary.tcpCount(probeAddr)
					primaryUp.Store(true)
					waitProbes(primary, n)
					logExits("primary-probes")
					awaitConsecutive(0, 5)
					logExits("recover-primary")
					expectUDP("recover-primary", 0, false)
					return
				}
				failUntil := time.Now().Add(3 * time.Second)
				for time.Now().Before(failUntil) {
					got, ok := connect("alice", "pwa")
					if ok {
						t.Fatalf("alice leaked after both members failed got=%d", got)
					}
					time.Sleep(125 * time.Millisecond)
				}
				logExits("both-down-no-fallback")
			})
		}
	}
}

func TestLiveHATargetRejectStaysOnProxy(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()
	origProbe := chainProbeURL
	chainProbeURL = probe.URL
	t.Cleanup(func() { chainProbeURL = origProbe })
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	probeAddr := probe.Listener.Addr().String()
	core := NewSingBox()
	defer core.Stop()
	primary, _ := toggleRecordingExit(t)
	standby, _ := toggleRecordingExit(t)
	catchall := startRecordingExit(t)
	exits := [3]*recordingExit{primary, standby, catchall}
	out, routes := liveHAConfig(exits, true)
	setForwarding(t, core, out, routes)
	users := testSplitUsers()
	if err := core.ApplyUsers([]UserSpec{users.alice, users.bob}); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	if err := core.Start(context.Background(), []InboundSpec{{ID: "in1", Core: core.Name(), Protocol: "socks", Listen: "127.0.0.1", Port: port}}); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitUntil := time.Now().Add(8 * time.Second)
	for (primary.tcpCount(probeAddr) < 2 || standby.tcpCount(probeAddr) < 2) && time.Now().Before(waitUntil) {
		time.Sleep(50 * time.Millisecond)
	}
	if primary.tcpCount(probeAddr) < 2 || standby.tcpCount(probeAddr) < 2 {
		t.Fatalf("probes did not reach both proxies primary=%d standby=%d", primary.tcpCount(probeAddr), standby.tcpCount(probeAddr))
	}
	t.Logf("healthy probes primary=%d standby=%d", primary.tcpCount(probeAddr), standby.tcpCount(probeAddr))
	primary.setReject(dest)
	standby.setReject(dest)
	a0, b0 := primary.tcpCount(dest), standby.tcpCount(dest)
	d, err := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: "alice", Password: "pwa"}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", dest)
	if err == nil {
		_ = c.Close()
		t.Fatalf("both healthy proxies denied the business target and the dial still succeeded: primary=%d standby=%d", primary.tcpCount(dest)-a0, standby.tcpCount(dest)-b0)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) && (primary.tcpCount(dest)-a0 < 1 || standby.tcpCount(dest)-b0 < 1) {
		time.Sleep(20 * time.Millisecond)
	}
	a, b := primary.tcpCount(dest)-a0, standby.tcpCount(dest)-b0
	if a < 1 || b < 1 {
		t.Fatalf("both already-probed proxies should reject only the business target: primary=%d standby=%d", a, b)
	}
	if catchall.tcpCount(dest) != 0 {
		t.Fatalf("direct/catchall leaked while landings were healthy counts=%v", tcpCounts(exits, dest))
	}
	t.Logf("target-reject failed as expected rejects primary=%d standby=%d", a, b)
	standby.setReject("")
	d, err = proxy.SOCKS5("tcp", addr, &proxy.Auth{User: "alice", Password: "pwa"}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		before := tcpCounts(exits, dest)
		c, err := d.Dial("tcp", dest)
		if err != nil {
			time.Sleep(125 * time.Millisecond)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(c, "check"); err != nil {
			_ = c.Close()
			time.Sleep(125 * time.Millisecond)
			continue
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "check" {
			_ = c.Close()
			time.Sleep(125 * time.Millisecond)
			continue
		}
		_ = c.Close()
		after := tcpCounts(exits, dest)
		if after[1] > before[1] {
			t.Logf("backup accepted dest after reject lifted counts=%v", after)
			return
		}
		if after[2] > before[2] || (after[0] == before[0] && after[1] == before[1]) {
			t.Fatal("echo succeeded via direct after backup started accepting the target")
		}
		time.Sleep(125 * time.Millisecond)
	}
	t.Fatalf("backup did not take new connections after accepting the target counts=%v", tcpCounts(exits, dest))
}

func TestLiveHAUDPFallbackAfterFailedProbes(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()
	orig := chainProbeURL
	chainProbeURL = probe.URL
	t.Cleanup(func() { chainProbeURL = orig })
	type deadExit struct {
		port           int
		probes, packets atomic.Int32
	}
	blackhole := func() *deadExit {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenPacket("udp", tcp.Addr().String())
		if err != nil {
			_ = tcp.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tcp.Close(); _ = udp.Close() })
		exit := &deadExit{port: tcp.Addr().(*net.TCPAddr).Port}
		go func() {
			for {
				c, err := tcp.Accept()
				if err != nil {
					return
				}
				exit.probes.Add(1)
				_ = c.Close()
			}
		}()
		go func() {
			buf := make([]byte, 4096)
			for {
				_, _, err := udp.ReadFrom(buf)
				if err != nil {
					return
				}
				exit.packets.Add(1)
			}
		}()
		return exit
	}
	for _, fallbackDirect := range []bool{true, false} {
		t.Run(fmt.Sprintf("fallback_direct=%v", fallbackDirect), func(t *testing.T) {
			a, b := blackhole(), blackhole()
			core := NewSingBox()
			defer core.Stop()
			obs := []OutboundSpec{
				{ID: "a", Name: "a", Protocol: "shadowsocks", Enabled: true, SettingsJSON: clientSettings("127.0.0.1", a.port, map[string]any{"ss_method": "aes-128-gcm", "password": "local-test"})},
				{ID: "b", Name: "b", Protocol: "shadowsocks", Enabled: true, SettingsJSON: clientSettings("127.0.0.1", b.port, map[string]any{"ss_method": "aes-128-gcm", "password": "local-test"})},
				{ID: "g", Name: "route-ha", Protocol: "failover", Enabled: true, SettingsJSON: fmt.Sprintf(`{"chain_group":true,"route_managed":true,"member_ids":["a","b"],"strategy":"failover","interval":"300ms","fallback_direct":%t}`, fallbackDirect)},
			}
			setForwarding(t, core, obs, []RouteSpec{{ID: "ra", Enabled: true, Priority: -10, RuleJSON: `{"inbound_id":"in1","outbound_id":"g","user_ids":["ua"]}`}})
			users := testSplitUsers()
			if err := core.ApplyUsers([]UserSpec{users.alice}); err != nil {
				t.Fatal(err)
			}
			port := freePort(t)
			if err := core.Start(context.Background(), []InboundSpec{{ID: "in1", Core: core.Name(), Protocol: "socks", Listen: "127.0.0.1", Port: port}}); err != nil {
				t.Fatal(err)
			}
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			echo := startUDPEcho(t)
			defer echo.Close()
			dest := echo.LocalAddr().String()
			deadline := time.Now().Add(8 * time.Second)
			for (a.probes.Load() < 2 || b.probes.Load() < 2) && time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
			}
			if a.probes.Load() < 2 || b.probes.Load() < 2 {
				t.Fatalf("missing failed probes a=%d b=%d", a.probes.Load(), b.probes.Load())
			}
			n := a.packets.Load() + b.packets.Load()
			udpUntil := time.Now().Add(3 * time.Second)
			var ok bool
			for time.Now().Before(udpUntil) {
				ok = policyUDPEchoOK(addr, "alice", "pwa", dest, []byte("should-use-direct"))
				if fallbackDirect && ok {
					break
				}
				if !fallbackDirect && !ok {
					time.Sleep(150 * time.Millisecond)
					if !policyUDPEchoOK(addr, "alice", "pwa", dest, []byte("should-use-direct")) {
						ok = false
						break
					}
				}
				time.Sleep(125 * time.Millisecond)
			}
			added := a.packets.Load() + b.packets.Load() - n
			t.Logf("after both members rejected probes a=%d b=%d udpOK=%v newDatagrams=%d", a.probes.Load(), b.probes.Load(), ok, added)
			if added != 0 {
				t.Fatalf("failed members received business UDP packets: %d", added)
			}
			if fallbackDirect && !ok {
				t.Fatal("no UDP response when both proxies failed and fallback_direct enabled")
			}
			if !fallbackDirect && ok {
				t.Fatal("UDP leaked to direct while fallback_direct disabled")
			}
		})
	}
}

func TestLiveHABackupDirect(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()
	origProbe := chainProbeURL
	chainProbeURL = probe.URL
	t.Cleanup(func() { chainProbeURL = origProbe })
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	probeAddr := probe.Listener.Addr().String()
	core := NewSingBox()
	defer core.Stop()
	primary, primaryUp := toggleRecordingExit(t)
	catchall := startRecordingExit(t)
	out := []OutboundSpec{
		{ID: "a", Name: "exit-primary", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(primary.addr)},
		{ID: "c", Name: "exit-catchall", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(catchall.addr)},
		{ID: "g", Name: "route-ha", Protocol: "failover", Enabled: true, SettingsJSON: `{"chain_group":true,"route_managed":true,"member_ids":["a"],"strategy":"failover","interval":"300ms","backup_direct":true}`},
	}
	routes := []RouteSpec{
		{ID: "ra", Priority: -10, Enabled: true, RuleJSON: `{"inbound_id":"in1","outbound_id":"g","user_ids":["ua"]}`},
		{ID: "rc", Priority: 0, Enabled: true, RuleJSON: `{"inbound_id":"in1","outbound_id":"c"}`},
	}
	setForwarding(t, core, out, routes)
	users := testSplitUsers()
	if err := core.ApplyUsers([]UserSpec{users.alice, users.bob}); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	if err := core.Start(context.Background(), []InboundSpec{{ID: "in1", Core: core.Name(), Protocol: "socks", Listen: "127.0.0.1", Port: port}}); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	connect := func() (int, bool) {
		beforeP, beforeC := primary.tcpCount(dest), catchall.tcpCount(dest)
		d, err := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: "alice", Password: "pwa"}, &net.Dialer{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.Dial("tcp", dest)
		if err != nil {
			return -1, false
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(c, "check"); err != nil {
			return -1, false
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "check" {
			return -1, false
		}
		deadline := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(deadline) {
			if primary.tcpCount(dest) > beforeP {
				return 0, true
			}
			if catchall.tcpCount(dest) > beforeC {
				return 2, true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return -1, true
	}
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		got, ok := connect()
		if ok && got == 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("alice never reached primary last=%d probes=%d", got, primary.tcpCount(probeAddr))
		}
		time.Sleep(125 * time.Millisecond)
	}
	t.Logf("backup-direct primary healthy probes=%d dest=%d", primary.tcpCount(probeAddr), primary.tcpCount(dest))
	primaryUp.Store(false)
	until = time.Now().Add(8 * time.Second)
	direct := false
	for time.Now().Before(until) {
		got, ok := connect()
		if ok && got == -1 {
			direct = true
			break
		}
		time.Sleep(125 * time.Millisecond)
	}
	if !direct {
		t.Fatal("alice did not fall back to direct after primary probe failure")
	}
	t.Logf("backup-direct used direct after primary down")
	n := primary.tcpCount(probeAddr)
	primaryUp.Store(true)
	until = time.Now().Add(8 * time.Second)
	for primary.tcpCount(probeAddr) < n+2 && time.Now().Before(until) {
		time.Sleep(50 * time.Millisecond)
	}
	until = time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		got, ok := connect()
		if ok && got == 0 {
			t.Logf("backup-direct recovered onto primary dest=%d", primary.tcpCount(dest))
			return
		}
		time.Sleep(125 * time.Millisecond)
	}
	t.Fatal("alice did not return to primary after probe recovery")
}
