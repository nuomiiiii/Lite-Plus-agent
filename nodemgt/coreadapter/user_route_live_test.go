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
	"sync"
	"testing"
	"time"
)

const vlessCarol = "cccccccc-cccc-cccc-cccc-cccccccccccc"

type recordingExit struct {
	addr   string
	ln     net.Listener
	mu     sync.Mutex
	tcp    []string
	udp    []string
	reject string
}

func (e *recordingExit) setReject(dest string) {
	e.mu.Lock()
	e.reject = dest
	e.mu.Unlock()
}

func (e *recordingExit) record(kind, dest string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if kind == "udp" {
		e.udp = append(e.udp, dest)
		return
	}
	e.tcp = append(e.tcp, dest)
}

func (e *recordingExit) sawTCP(dest string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, d := range e.tcp {
		if d == dest {
			return true
		}
	}
	return false
}

func (e *recordingExit) sawUDP(dest string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, d := range e.udp {
		if d == dest {
			return true
		}
	}
	return false
}

func startRecordingExit(t *testing.T) *recordingExit {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &recordingExit{addr: ln.Addr().String(), ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleRecordingSOCKS(e, conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return e
}

func handleRecordingSOCKS(e *recordingExit, conn net.Conn) {
	defer conn.Close()
	setTCPNoDelay(conn)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req, err := readSOCKS5AddrHead(conn)
	if err != nil {
		return
	}
	if socks5Cmd(req) != 0x03 {
		dest, err := socks5Dest(req)
		if err != nil {
			return
		}
		e.record("tcp", dest)
		e.mu.Lock()
		drop := e.reject
		e.mu.Unlock()
		if drop != "" && dest == drop {
			_, _ = conn.Write([]byte{0x05, 0x02, 0, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		backend, err := net.DialTimeout("tcp", dest, 2*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer backend.Close()
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		go func() { _, _ = io.Copy(backend, conn) }()
		_, _ = io.Copy(conn, backend)
		return
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer pc.Close()
	reply, err := socks5UDPBindReply(pc.LocalAddr())
	if err != nil {
		return
	}
	if _, err := conn.Write(reply); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	stop := make(chan struct{})
	go func() {
		defer close(stop)
		_, _ = io.Copy(io.Discard, conn)
	}()
	buf := make([]byte, 64*1024)
	var clientAddr net.Addr
	for {
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-stop:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
		select {
		case <-stop:
			return
		default:
		}
		pkt := append([]byte(nil), buf[:n]...)
		if dest, payload, err := parseSocksUDP(pkt); err == nil {
			e.record("udp", dest)
			clientAddr = from
			raddr, err := net.ResolveUDPAddr("udp", dest)
			if err != nil {
				continue
			}
			if _, err := pc.WriteTo(payload, raddr); err != nil {
				return
			}
			continue
		}
		if clientAddr == nil {
			continue
		}
		wrapped, err := encodeSocksUDP(from.String(), pkt)
		if err != nil {
			continue
		}
		if _, err := pc.WriteTo(wrapped, clientAddr); err != nil {
			return
		}
	}
}

func socksExitSettings(addr string) string {
	host, port, _ := net.SplitHostPort(addr)
	raw, _ := json.Marshal(map[string]any{"address": host, "port": atoiPort(port)})
	return string(raw)
}

func atoiPort(port string) int {
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			continue
		}
		n = n*10 + int(c-'0')
	}
	return n
}

type splitUsers struct {
	alice, bob, carol UserSpec
}

func testSplitUsers() splitUsers {
	ids := []string{"in1"}
	return splitUsers{
		alice: UserSpec{ID: "ua", UUID: vlessAlice, Username: "alice", Password: "pwa", InboundIDs: ids, QuotaBytes: 1 << 20},
		bob:   UserSpec{ID: "ub", UUID: vlessBob, Username: "bob", Password: "pwb", InboundIDs: ids, QuotaBytes: 1 << 20},
		carol: UserSpec{ID: "uc", UUID: vlessCarol, Username: "carol", Password: "pwc", InboundIDs: ids, QuotaBytes: 1 << 20},
	}
}

func userSplitRoutes() []RouteSpec {
	return []RouteSpec{
		{ID: "ra", Enabled: true, Priority: 10, RuleJSON: `{"inbound_id":"in1","outbound_id":"exit-a","user_ids":["ua"]}`},
		{ID: "rb", Enabled: true, Priority: 20, RuleJSON: `{"inbound_id":"in1","outbound_id":"exit-b","user_ids":["ub"]}`},
		{ID: "rc", Enabled: true, Priority: 100, RuleJSON: `{"inbound_id":"in1","outbound_id":"exit-c"}`},
	}
}

func startSplitCore(t *testing.T, core Core, in InboundSpec, users splitUsers, exits [3]*recordingExit) {
	t.Helper()
	setForwarding(t, core, []OutboundSpec{
		{ID: "exit-a", Name: "exit-a", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[0].addr)},
		{ID: "exit-b", Name: "exit-b", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[1].addr)},
		{ID: "exit-c", Name: "exit-c", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[2].addr)},
	}, userSplitRoutes())
	if err := core.ApplyUsers([]UserSpec{users.alice, users.bob, users.carol}); err != nil {
		t.Fatal(err)
	}
	if err := core.Start(context.Background(), []InboundSpec{in}); err != nil {
		t.Fatal(err)
	}
	if inboundListensTCP(in) {
		waitProxy(t, fmt.Sprintf("127.0.0.1:%d", in.Port))
	}
}

func tcpCounts(exits [3]*recordingExit, dest string) [3]int {
	return [3]int{exits[0].tcpCount(dest), exits[1].tcpCount(dest), exits[2].tcpCount(dest)}
}

func udpCounts(exits [3]*recordingExit, dest string) [3]int {
	return [3]int{exits[0].udpCount(dest), exits[1].udpCount(dest), exits[2].udpCount(dest)}
}

func (e *recordingExit) tcpCount(dest string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, d := range e.tcp {
		if d == dest {
			n++
		}
	}
	return n
}

func (e *recordingExit) udpCount(dest string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, d := range e.udp {
		if d == dest {
			n++
		}
	}
	return n
}

func expectTCPHit(t *testing.T, dest string, exits [3]*recordingExit, before [3]int, hit int) {
	t.Helper()
	expectExitHit(t, dest, false, exits, before, hit)
}

func expectUDPHit(t *testing.T, dest string, exits [3]*recordingExit, before [3]int, hit int) {
	t.Helper()
	expectExitHit(t, dest, true, exits, before, hit)
}

func expectExitHit(t *testing.T, dest string, udp bool, exits [3]*recordingExit, before [3]int, hit int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got := exits[hit].tcpCount(dest)
		if udp {
			got = exits[hit].udpCount(dest)
		}
		if got > before[hit] {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i, e := range exits {
		got := e.tcpCount(dest)
		kind := "tcp"
		hits := e.tcp
		if udp {
			got = e.udpCount(dest)
			kind = "udp"
			hits = e.udp
		}
		if i == hit {
			if got <= before[i] {
				t.Fatalf("exit %d missing %s %s before=%d after=%d hits=%v", i, kind, dest, before[i], got, hits)
			}
			continue
		}
		if got != before[i] {
			t.Fatalf("exit %d leaked %s %s before=%d after=%d hits=%v", i, kind, dest, before[i], got, hits)
		}
	}
}

func socksUDPRoundTrip(t *testing.T, proxyAddr, user, pass, dest string, payload []byte) {
	t.Helper()
	if !policyUDPEchoOK(proxyAddr, user, pass, dest, payload) {
		t.Fatalf("socks udp %s echo failed", user)
	}
}

func hitTCP(t *testing.T, dest string, exits [3]*recordingExit, want int, fn func()) {
	t.Helper()
	before := tcpCounts(exits, dest)
	fn()
	expectTCPHit(t, dest, exits, before, want)
}

func hitUDP(t *testing.T, dest string, exits [3]*recordingExit, want int, fn func()) {
	t.Helper()
	before := udpCounts(exits, dest)
	fn()
	expectUDPHit(t, dest, exits, before, want)
}

func clientSettings(addr string, port int, extra map[string]any) string {
	m := map[string]any{"address": addr, "port": port}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

func startClientProxy(t *testing.T, coreName, proto, settingsJSON string) string {
	t.Helper()
	var cli Core
	if coreName == "xray" {
		cli = NewXray()
	} else {
		cli = NewSingBox()
	}
	t.Cleanup(func() { cli.Stop() })
	port := freePort(t)
	setForwarding(t, cli, []OutboundSpec{{
		ID: "to-srv", Name: "to-srv", Protocol: proto, Enabled: true, SettingsJSON: settingsJSON,
	}}, []RouteSpec{{ID: "r", Enabled: true, Priority: 1, RuleJSON: `{"inbound_id":"cli-socks","outbound_id":"to-srv"}`}})
	if err := cli.ApplyUsers([]UserSpec{{ID: "c1", UUID: "cli", Password: "clipw"}}); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(context.Background(), []InboundSpec{{
		ID: "cli-socks", Core: coreName, Listen: "127.0.0.1", Port: port, Protocol: "socks",
	}}); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitProxy(t, addr)
	return addr
}

func echoViaClient(t *testing.T, coreName, proto, settingsJSON, dest string, payload []byte) {
	t.Helper()
	addr := startClientProxy(t, coreName, proto, settingsJSON)
	got := socksEcho(t, addr, "cli", "clipw", dest, payload)
	if string(got) != string(payload) {
		t.Fatalf("client echo %q", got)
	}
}

func TestLiveUserRouteSOCKSAndHTTP(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(append([]byte("echo:"), body...))
	}))
	defer origin.Close()
	users := testSplitUsers()
	for _, maker := range []func() Core{NewXray, NewSingBox} {
		core := maker()
		t.Run(core.Name()+"/socks", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			startSplitCore(t, core, InboundSpec{ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "socks"}, users, exits)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			payload := []byte("socks-" + core.Name())
			udpEcho := startUDPEcho(t)
			defer udpEcho.Close()
			udpDest := udpEcho.LocalAddr().String()
			hitTCP(t, dest, exits, 0, func() {
				if got := socksEcho(t, addr, "alice", "pwa", dest, payload); string(got) != string(payload) {
					t.Fatalf("alice echo %q", got)
				}
			})
			hitTCP(t, dest, exits, 1, func() {
				if got := socksEcho(t, addr, vlessBob, "pwb", dest, payload); string(got) != string(payload) {
					t.Fatalf("bob uuid login echo %q", got)
				}
			})
			hitTCP(t, dest, exits, 2, func() {
				if got := socksEcho(t, addr, "carol", "pwc", dest, payload); string(got) != string(payload) {
					t.Fatalf("carol echo %q", got)
				}
			})
			if core.Name() != "xray" {
				hitUDP(t, udpDest, exits, 0, func() {
					socksUDPRoundTrip(t, addr, "alice", "pwa", udpDest, payload)
				})
				hitUDP(t, udpDest, exits, 1, func() {
					socksUDPRoundTrip(t, addr, "bob", "pwb", udpDest, payload)
				})
			}
			if _, err := socksTry(addr, "alice", "wrong", dest); err == nil {
				t.Fatal("wrong password")
			}
		})
		core = maker()
		t.Run(core.Name()+"/http", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			startSplitCore(t, core, InboundSpec{ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "http"}, users, exits)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			payload := []byte("http-" + core.Name())
			originHost := strings.TrimPrefix(origin.URL, "http://")
			hitTCP(t, dest, exits, 0, func() {
				if got := httpEcho(t, addr, "alice", "pwa", dest, payload); string(got) != string(payload) {
					t.Fatalf("connect echo %q", got)
				}
			})
			hitTCP(t, originHost, exits, 1, func() {
				got := httpForward(t, addr, "bob", "pwb", origin.URL+"/sms", "hello")
				if got != "echo:hello" {
					t.Fatalf("forward %q", got)
				}
			})
			hitTCP(t, dest, exits, 2, func() {
				if got := httpEcho(t, addr, "carol", "pwc", dest, payload); string(got) != string(payload) {
					t.Fatalf("carol echo %q", got)
				}
			})
		})
	}
	t.Run("sing-box/mixed", func(t *testing.T) {
		core := NewSingBox()
		defer core.Stop()
		exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
		port := freePort(t)
		startSplitCore(t, core, InboundSpec{ID: "in1", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "mixed"}, users, exits)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		payload := []byte("mixed")
		hitTCP(t, dest, exits, 0, func() {
			if got := socksEcho(t, addr, "alice", "pwa", dest, payload); string(got) != string(payload) {
				t.Fatalf("mixed socks %q", got)
			}
		})
		hitTCP(t, dest, exits, 0, func() {
			if got := httpEcho(t, addr, "alice", "pwa", dest, payload); string(got) != string(payload) {
				t.Fatalf("mixed http %q", got)
			}
		})
		hitTCP(t, dest, exits, 1, func() {
			if got := socksEcho(t, addr, "bob", "pwb", dest, payload); string(got) != string(payload) {
				t.Fatalf("mixed bob %q", got)
			}
		})
		hitTCP(t, dest, exits, 2, func() {
			if got := socksEcho(t, addr, "carol", "pwc", dest, payload); string(got) != string(payload) {
				t.Fatalf("mixed carol %q", got)
			}
		})
	})
}

func TestLiveUserRouteVLESSAndShadowsocks(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	host, portStr, _ := net.SplitHostPort(dest)
	var destPort int
	fmt.Sscanf(portStr, "%d", &destPort)
	udpEcho := startUDPEcho(t)
	defer udpEcho.Close()
	users := testSplitUsers()
	payload := []byte("split-payload")
	for _, maker := range []func() Core{NewXray, NewSingBox} {
		core := maker()
		t.Run(core.Name()+"/vless-tcp", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			startSplitCore(t, core, InboundSpec{ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "vless"}, users, exits)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			hitTCP(t, dest, exits, 0, func() {
				if got := vlessEcho(t, addr, vlessAlice, host, destPort, payload, false); string(got) != string(payload) {
					t.Fatalf("alice %q", got)
				}
			})
			hitTCP(t, dest, exits, 1, func() {
				if got := vlessEcho(t, addr, vlessBob, host, destPort, payload, false); string(got) != string(payload) {
					t.Fatalf("bob %q", got)
				}
			})
			hitTCP(t, dest, exits, 2, func() {
				if got := vlessEcho(t, addr, vlessCarol, host, destPort, payload, false); string(got) != string(payload) {
					t.Fatalf("carol %q", got)
				}
			})
		})
		core = maker()
		t.Run(core.Name()+"/ss-tcp-udp", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			startSplitCore(t, core, InboundSpec{
				ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "shadowsocks",
				SettingsJSON: `{"ss_method":"aes-128-gcm"}`,
			}, users, exits)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			hitTCP(t, dest, exits, 0, func() {
				if got := ssEcho(t, addr, "aes-128-gcm", "pwa", dest, payload); string(got) != string(payload) {
					t.Fatalf("alice ss %q", got)
				}
			})
			hitTCP(t, dest, exits, 1, func() {
				if got := ssEcho(t, addr, "aes-128-gcm", "pwb", dest, payload); string(got) != string(payload) {
					t.Fatalf("bob ss %q", got)
				}
			})
			hitTCP(t, dest, exits, 2, func() {
				if got := ssEcho(t, addr, "aes-128-gcm", "pwc", dest, payload); string(got) != string(payload) {
					t.Fatalf("carol ss %q", got)
				}
			})
			udpDest := udpEcho.LocalAddr().String()
			hitUDP(t, udpDest, exits, 0, func() {
				got, err := ssUDPRoundTrip(addr, "aes-128-gcm", "pwa", udpDest, payload)
				if err != nil {
					t.Fatalf("alice udp: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatalf("alice udp echo %q", got)
				}
			})
			hitUDP(t, udpDest, exits, 1, func() {
				got, err := ssUDPRoundTrip(addr, "aes-128-gcm", "pwb", udpDest, payload)
				if err != nil {
					t.Fatalf("bob udp: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatalf("bob udp echo %q", got)
				}
			})
		})
		core = maker()
		t.Run(core.Name()+"/ss2022", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			method := "2022-blake3-aes-128-gcm"
			serverKey := ss2022Key("ss-server:in1", method)
			startSplitCore(t, core, InboundSpec{
				ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "shadowsocks",
				SettingsJSON: fmt.Sprintf(`{"ss_method":%q,"ss_password":%q}`, method, serverKey),
			}, users, exits)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			alicePass := serverKey + ":" + ss2022Key("pwa", method)
			bobPass := serverKey + ":" + ss2022Key("pwb", method)
			carolPass := serverKey + ":" + ss2022Key("pwc", method)
			hitTCP(t, dest, exits, 0, func() {
				got, err := ss2022RoundTrip(addr, method, alicePass, dest, payload)
				if err != nil {
					t.Fatalf("alice 2022: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatalf("alice 2022 %q", got)
				}
			})
			hitTCP(t, dest, exits, 1, func() {
				got, err := ss2022RoundTrip(addr, method, bobPass, dest, payload)
				if err != nil {
					t.Fatalf("bob 2022: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatalf("bob 2022 %q", got)
				}
			})
			hitTCP(t, dest, exits, 2, func() {
				got, err := ss2022RoundTrip(addr, method, carolPass, dest, payload)
				if err != nil {
					t.Fatalf("carol 2022: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatalf("carol 2022 %q", got)
				}
			})
			udpDest := udpEcho.LocalAddr().String()
			hitUDP(t, udpDest, exits, 0, func() {
				got, err := ss2022UDPRoundTrip(addr, method, alicePass, udpDest, payload)
				if err != nil {
					t.Fatalf("alice 2022 udp: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatalf("alice 2022 udp echo %q", got)
				}
			})
			hitUDP(t, udpDest, exits, 1, func() {
				got, err := ss2022UDPRoundTrip(addr, method, bobPass, udpDest, payload)
				if err != nil {
					t.Fatalf("bob 2022 udp: %v", err)
				}
				if string(got) != string(payload) {
					t.Fatalf("bob 2022 udp echo %q", got)
				}
			})
		})
	}
}

func TestLiveUserRouteVMessTrojanAnyTLS(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	certPEM, keyPEM := testPEMs(t)
	users := testSplitUsers()
	payload := []byte("proxy-split")
	for _, maker := range []func() Core{NewXray, NewSingBox} {
		for _, proto := range []string{"vmess", "trojan"} {
			core := maker()
			t.Run(core.Name()+"/"+proto, func(t *testing.T) {
				defer core.Stop()
				exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
				port := freePort(t)
				in := InboundSpec{ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: proto}
				if proto == "trojan" {
					in.CertPEM, in.KeyPEM = certPEM, keyPEM
					in.StreamJSON = `{"network":"tcp","security":"tls"}`
				}
				startSplitCore(t, core, in, users, exits)
				extra := map[string]any{"uuid": vlessAlice, "password": "pwa", "security": "tls", "sni": "localhost", "insecure": true}
				if proto == "vmess" {
					extra = map[string]any{"uuid": vlessAlice}
				}
				aliceSettings := clientSettings("127.0.0.1", port, extra)
				cliCore := core.Name()
				if proto == "trojan" {
					cliCore = "sing-box"
				}
				hitTCP(t, dest, exits, 0, func() {
					echoViaClient(t, cliCore, proto, aliceSettings, dest, payload)
				})
				bobSettings := strings.ReplaceAll(aliceSettings, vlessAlice, vlessBob)
				bobSettings = strings.ReplaceAll(bobSettings, "pwa", "pwb")
				hitTCP(t, dest, exits, 1, func() {
					echoViaClient(t, cliCore, proto, bobSettings, dest, payload)
				})
				carolSettings := strings.ReplaceAll(aliceSettings, vlessAlice, vlessCarol)
				carolSettings = strings.ReplaceAll(carolSettings, "pwa", "pwc")
				hitTCP(t, dest, exits, 2, func() {
					echoViaClient(t, cliCore, proto, carolSettings, dest, payload)
				})
			})
		}
	}
	t.Run("sing-box/anytls", func(t *testing.T) {
		core := NewSingBox()
		defer core.Stop()
		exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
		port := freePort(t)
		startSplitCore(t, core, InboundSpec{
			ID: "in1", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "anytls",
			CertPEM: certPEM, KeyPEM: keyPEM, StreamJSON: `{"network":"tcp","security":"tls"}`,
		}, users, exits)
		tlsExtra := map[string]any{"password": "pwa", "security": "tls", "sni": "localhost", "insecure": true, "fingerprint": "chrome"}
		hitTCP(t, dest, exits, 0, func() {
			echoViaClient(t, "sing-box", "anytls", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
		})
		tlsExtra["password"] = "pwb"
		hitTCP(t, dest, exits, 1, func() {
			echoViaClient(t, "sing-box", "anytls", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
		})
		tlsExtra["password"] = "pwc"
		hitTCP(t, dest, exits, 2, func() {
			echoViaClient(t, "sing-box", "anytls", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
		})
	})
}

func TestLiveUserRouteVLESSVariants(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	users := testSplitUsers()
	payload := []byte("vless-var")
	certPEM, keyPEM, pin := auditCerts(t)
	decoy := startTLS13Decoy(t, certPEM, keyPEM)
	defer decoy.Close()
	priv, pub := realityKeys(t)
	realityStream, err := json.Marshal(map[string]any{
		"network": "tcp", "security": "reality",
		"realitySettings": map[string]any{
			"dest": decoy.Addr().String(), "target": decoy.Addr().String(),
			"serverNames": []string{"audit.test"}, "privateKey": priv, "shortIds": []string{"abcd"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsStream, _ := json.Marshal(map[string]any{"network": "tcp", "security": "tls"})
	wsStream, _ := json.Marshal(map[string]any{"network": "ws", "security": "none", "wsSettings": map[string]any{"path": "/ws"}})
	for _, maker := range []func() Core{NewXray, NewSingBox} {
		core := maker()
		t.Run(core.Name()+"/vless-ws", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			startSplitCore(t, core, InboundSpec{
				ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "vless", StreamJSON: string(wsStream),
			}, users, exits)
			wsExtra := map[string]any{"uuid": vlessAlice, "transport": "ws", "ws_path": "/ws"}
			hitTCP(t, dest, exits, 0, func() {
				echoViaClient(t, core.Name(), "vless", clientSettings("127.0.0.1", port, wsExtra), dest, payload)
			})
			wsExtra["uuid"] = vlessBob
			hitTCP(t, dest, exits, 1, func() {
				echoViaClient(t, core.Name(), "vless", clientSettings("127.0.0.1", port, wsExtra), dest, payload)
			})
			wsExtra["uuid"] = vlessCarol
			hitTCP(t, dest, exits, 2, func() {
				echoViaClient(t, core.Name(), "vless", clientSettings("127.0.0.1", port, wsExtra), dest, payload)
			})
		})
		core = maker()
		t.Run(core.Name()+"/vless-tls", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			startSplitCore(t, core, InboundSpec{
				ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "vless",
				CertPEM: certPEM, KeyPEM: keyPEM, StreamJSON: string(tlsStream),
			}, users, exits)
			tlsExtra := map[string]any{
				"uuid": vlessAlice, "security": "tls", "sni": "audit.test", "insecure": true, "pinned_peer_cert_sha256": pin,
			}
			hitTCP(t, dest, exits, 0, func() {
				echoViaClient(t, core.Name(), "vless", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
			})
			tlsExtra["uuid"] = vlessBob
			hitTCP(t, dest, exits, 1, func() {
				echoViaClient(t, core.Name(), "vless", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
			})
			tlsExtra["uuid"] = vlessCarol
			hitTCP(t, dest, exits, 2, func() {
				echoViaClient(t, core.Name(), "vless", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
			})
		})
		core = maker()
		t.Run(core.Name()+"/vless-reality", func(t *testing.T) {
			defer core.Stop()
			exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
			port := freePort(t)
			startSplitCore(t, core, InboundSpec{
				ID: "in1", Core: core.Name(), Listen: "127.0.0.1", Port: port, Protocol: "vless", StreamJSON: string(realityStream),
			}, users, exits)
			hitTCP(t, dest, exits, 0, func() {
				cli, conn, err := xrayDialRetry(port, vlessAlice, "", "reality", pub, "", dest)
				if err != nil {
					t.Fatalf("alice reality: %v", err)
				}
				defer cli.Close()
				defer conn.Close()
				if !echoConn(conn, payload) {
					t.Fatal("alice reality echo")
				}
			})
			hitTCP(t, dest, exits, 1, func() {
				cli, conn, err := xrayDialRetry(port, vlessBob, "", "reality", pub, "", dest)
				if err != nil {
					t.Fatalf("bob reality: %v", err)
				}
				defer cli.Close()
				defer conn.Close()
				if !echoConn(conn, payload) {
					t.Fatal("bob reality echo")
				}
			})
			hitTCP(t, dest, exits, 2, func() {
				cli, conn, err := xrayDialRetry(port, vlessCarol, "", "reality", pub, "", dest)
				if err != nil {
					t.Fatalf("carol reality: %v", err)
				}
				defer cli.Close()
				defer conn.Close()
				if !echoConn(conn, payload) {
					t.Fatal("carol reality echo")
				}
			})
		})
	}
	t.Run("xray/vless-vision", func(t *testing.T) {
		core := NewXray()
		defer core.Stop()
		exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
		port := freePort(t)
		visionUsers := users
		visionUsers.alice.Flow = "xtls-rprx-vision"
		visionUsers.bob.Flow = "xtls-rprx-vision"
		visionUsers.carol.Flow = "xtls-rprx-vision"
		startSplitCore(t, core, InboundSpec{
			ID: "in1", Core: "xray", Listen: "127.0.0.1", Port: port, Protocol: "vless",
			CertPEM: certPEM, KeyPEM: keyPEM, Flow: "xtls-rprx-vision",
		}, visionUsers, exits)
		visionExtra := map[string]any{
			"uuid": vlessAlice, "security": "tls", "sni": "audit.test", "insecure": true,
			"pinned_peer_cert_sha256": pin, "flow": "xtls-rprx-vision",
		}
		hitTCP(t, dest, exits, 0, func() {
			echoViaClient(t, "xray", "vless", clientSettings("127.0.0.1", port, visionExtra), dest, payload)
		})
		visionExtra["uuid"] = vlessBob
		hitTCP(t, dest, exits, 1, func() {
			echoViaClient(t, "xray", "vless", clientSettings("127.0.0.1", port, visionExtra), dest, payload)
		})
		visionExtra["uuid"] = vlessCarol
		hitTCP(t, dest, exits, 2, func() {
			echoViaClient(t, "xray", "vless", clientSettings("127.0.0.1", port, visionExtra), dest, payload)
		})
	})
}

func TestLiveUserRouteRotateAndIsolation(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	users := testSplitUsers()
	core := NewSingBox()
	defer core.Stop()
	exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
	port := freePort(t)
	startSplitCore(t, core, InboundSpec{ID: "in1", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "socks"}, users, exits)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	payload := []byte("rotate")
	hitTCP(t, dest, exits, 0, func() {
		if got := socksEcho(t, addr, "alice", "pwa", dest, payload); string(got) != string(payload) {
			t.Fatalf("before %q", got)
		}
	})
	users.alice.Password = "pwa2"
	if err := core.ApplyUsers([]UserSpec{users.alice, users.bob, users.carol}); err != nil {
		t.Fatal(err)
	}
	waitProxy(t, addr)
	if _, err := socksTry(addr, "alice", "pwa", dest); err == nil {
		t.Fatal("old password still worked")
	}
	hitTCP(t, dest, exits, 0, func() {
		if got := socksEcho(t, addr, "alice", "pwa2", dest, payload); string(got) != string(payload) {
			t.Fatalf("rotated %q", got)
		}
	})

	other := NewXray()
	defer other.Stop()
	otherExits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
	otherPort := freePort(t)
	otherUsers := users
	otherUsers.alice.InboundIDs = []string{"in2"}
	otherUsers.bob.InboundIDs = []string{"in2"}
	otherUsers.carol.InboundIDs = []string{"in2"}
	setForwarding(t, other, []OutboundSpec{
		{ID: "exit-a", Name: "exit-a", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(otherExits[0].addr)},
		{ID: "exit-b", Name: "exit-b", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(otherExits[1].addr)},
		{ID: "exit-c", Name: "exit-c", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(otherExits[2].addr)},
	}, []RouteSpec{{ID: "all", Enabled: true, Priority: 100, RuleJSON: `{"inbound_id":"in2","outbound_id":"exit-c"}`}})
	if err := other.ApplyUsers([]UserSpec{otherUsers.alice, otherUsers.bob, otherUsers.carol}); err != nil {
		t.Fatal(err)
	}
	if err := other.Start(context.Background(), []InboundSpec{{
		ID: "in2", Core: "xray", Listen: "127.0.0.1", Port: otherPort, Protocol: "socks",
	}}); err != nil {
		t.Fatal(err)
	}
	otherAddr := fmt.Sprintf("127.0.0.1:%d", otherPort)
	waitProxy(t, otherAddr)
	if got := socksEcho(t, otherAddr, "alice", "pwa2", dest, payload); string(got) != string(payload) {
		t.Fatalf("other inbound %q", got)
	}
	if otherExits[0].sawTCP(dest) {
		t.Fatal("inbound A user rule leaked onto inbound B")
	}
	if !otherExits[2].sawTCP(dest) {
		t.Fatalf("inbound B should use catch-all tcp=%v", otherExits[2].tcp)
	}
}

func TestLiveXrayReenableUserRoute(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	users := testSplitUsers()
	users.alice.Disabled = true
	core := NewXray()
	defer core.Stop()
	exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
	port := freePort(t)
	startSplitCore(t, core, InboundSpec{ID: "in1", Core: "xray", Listen: "127.0.0.1", Port: port, Protocol: "vmess"}, users, exits)
	payload := []byte("reenable")
	hitTCP(t, dest, exits, 1, func() {
		echoViaClient(t, "xray", "vmess", clientSettings("127.0.0.1", port, map[string]any{"uuid": vlessBob}), dest, payload)
	})
	users.alice.Disabled = false
	if err := core.ApplyUsers([]UserSpec{users.alice, users.bob, users.carol}); err != nil {
		t.Fatal(err)
	}
	hitTCP(t, dest, exits, 0, func() {
		echoViaClient(t, "xray", "vmess", clientSettings("127.0.0.1", port, map[string]any{"uuid": vlessAlice}), dest, payload)
	})
}

func TestLiveSingBoxAnyTLSLogicalDomainLoads(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	certPEM, keyPEM := testPEMs(t)
	users := testSplitUsers()
	core := NewSingBox()
	defer core.Stop()
	exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
	port := freePort(t)
	setForwarding(t, core, []OutboundSpec{
		{ID: "exit-a", Name: "exit-a", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[0].addr)},
		{ID: "exit-b", Name: "exit-b", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[1].addr)},
		{ID: "exit-c", Name: "exit-c", Protocol: "socks", Enabled: true, SettingsJSON: socksExitSettings(exits[2].addr)},
	}, []RouteSpec{
		{ID: "ra", Enabled: true, Priority: 10, RuleJSON: `{"inbound_id":"in1","outbound_id":"exit-a","user_ids":["ua"],"domain":"example.com,full:api.example.com"}`},
		{ID: "rb", Enabled: true, Priority: 20, RuleJSON: `{"inbound_id":"in1","outbound_id":"exit-b","user_ids":["ub"]}`},
		{ID: "rc", Enabled: true, Priority: 100, RuleJSON: `{"inbound_id":"in1","outbound_id":"exit-c"}`},
	})
	if err := core.ApplyUsers([]UserSpec{users.alice, users.bob, users.carol}); err != nil {
		t.Fatal(err)
	}
	if err := core.Start(context.Background(), []InboundSpec{{
		ID: "in1", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "anytls",
		CertPEM: certPEM, KeyPEM: keyPEM, StreamJSON: `{"network":"tcp","security":"tls"}`,
	}}); err != nil {
		t.Fatalf("anytls + user + two domain types must load: %v", err)
	}
	payload := []byte("logical-anytls")
	tlsExtra := map[string]any{"password": "pwb", "security": "tls", "sni": "localhost", "insecure": true, "fingerprint": "chrome"}
	hitTCP(t, dest, exits, 1, func() {
		echoViaClient(t, "sing-box", "anytls", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
	})
	tlsExtra["password"] = "pwc"
	hitTCP(t, dest, exits, 2, func() {
		echoViaClient(t, "sing-box", "anytls", clientSettings("127.0.0.1", port, tlsExtra), dest, payload)
	})
}
