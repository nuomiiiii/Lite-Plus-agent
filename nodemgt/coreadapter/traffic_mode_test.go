package coreadapter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/proxy"
)

func TestPolicyEngineDirectionalAccounting(t *testing.T) {
	p := newPolicyEngine()
	p.sync([]UserSpec{
		{ID: "u-both", QuotaBytes: 1500, TrafficMode: TrafficModeBoth},
		{ID: "u-down", QuotaBytes: 1000, TrafficMode: TrafficModeDown},
		{ID: "u-up", QuotaBytes: 1000, TrafficMode: TrafficModeUp},
		{ID: "u-odd", QuotaBytes: 1001, TrafficMode: TrafficModeBoth},
	}, nil)

	// Server-perspective: forwarding N payload bytes in either client direction
	// generates N bytes server RX (down) + N bytes server TX (up).
	// Both mode bills 2*N (server TX + RX): (300 + 400) payload => 1400 billed, 700 up, 700 down.
	if got, exhausted, ok := p.takeBytesEx("u-both", 300, nil); !ok || exhausted || got != 300 {
		t.Fatalf("u-both up: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if got, exhausted, ok := p.takeBytesEx("u-both", 400, nil); !ok || exhausted || got != 400 {
		t.Fatalf("u-both down: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}

	// Down mode (server inbound RX only): bills 1*N for every forwarded byte.
	// 200 (client->target) + 600 (target->client) => 800 billed, 800 up, 800 down.
	if got, exhausted, ok := p.takeBytesEx("u-down", 200, nil); !ok || exhausted || got != 200 {
		t.Fatalf("u-down up: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if got, exhausted, ok := p.takeBytesEx("u-down", 600, nil); !ok || exhausted || got != 600 {
		t.Fatalf("u-down down: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}

	// Up mode (server outbound TX only): bills 1*N for every forwarded byte.
	// 500 (target->client) + 250 (client->target) => 750 billed, 750 up, 750 down.
	if got, exhausted, ok := p.takeBytesEx("u-up", 500, nil); !ok || exhausted || got != 500 {
		t.Fatalf("u-up down: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if got, exhausted, ok := p.takeBytesEx("u-up", 250, nil); !ok || exhausted || got != 250 {
		t.Fatalf("u-up up: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}

	// Odd quota (1001B) in both mode allows exactly 500 payload bytes (1000 billed) and exhausts cleanly.
	if got, exhausted, ok := p.takeBytesEx("u-odd", 600, nil); !ok || !exhausted || got != 500 {
		t.Fatalf("u-odd down: got=%d exhausted=%v ok=%v, want 500 true true", got, exhausted, ok)
	}
	if _, exhausted, ok := p.takeBytesEx("u-odd", 1, nil); ok || !exhausted {
		t.Fatalf("u-odd post-exhaustion: exhausted=%v ok=%v, want true false", exhausted, ok)
	}
	// userLive / HasQuotaRoom must agree with ConsumeUnits on odd 1B remainder.
	zeroMult := 0.0
	if userLive(UserSpec{ID: "u-odd-both", QuotaBytes: 1001, UsedBytes: 1000, TrafficMode: TrafficModeBoth}) {
		t.Fatal("userLive must treat 1000/1001 in both mode (factor 2) as exhausted")
	}
	if !userLive(UserSpec{ID: "u-odd-up", QuotaBytes: 1001, UsedBytes: 1000, TrafficMode: TrafficModeUp}) {
		t.Fatal("userLive must allow 1000/1001 in up mode (factor 1)")
	}
	if !userLive(UserSpec{ID: "u-odd-free", QuotaBytes: 1001, UsedBytes: 1000, TrafficMode: TrafficModeBoth, TrafficMultiplier: &zeroMult}) {
		t.Fatal("userLive must allow 1000/1001 when traffic multiplier is 0x")
	}

	byID := map[string]Snapshot{}
	for _, snap := range p.snapshots() {
		byID[snap.UserID] = snap
	}
	if got := byID["u-both"]; got.Bytes != 1400 || got.UpBytes != 700 || got.DownBytes != 700 {
		t.Fatalf("u-both expected bytes=1400 up=700 down=700, got %+v", got)
	}
	if got := byID["u-down"]; got.Bytes != 800 || got.UpBytes != 800 || got.DownBytes != 800 {
		t.Fatalf("u-down expected bytes=800 up=800 down=800, got %+v", got)
	}
	if got := byID["u-up"]; got.Bytes != 750 || got.UpBytes != 750 || got.DownBytes != 750 {
		t.Fatalf("u-up expected bytes=750 up=750 down=750, got %+v", got)
	}
	if got := byID["u-odd"]; got.Bytes != 1000 || got.UpBytes != 500 || got.DownBytes != 500 {
		t.Fatalf("u-odd expected bytes=1000 up=500 down=500, got %+v", got)
	}

	// Acking a split snapshot via ackUserTuple drains all 3 dimensions cleanly.
	if ab, au, ad := p.ackUserTuple("u-down", 800, 800, 800); ab != 800 || au != 800 || ad != 800 {
		t.Fatalf("ackUserTuple u-down got (%d,%d,%d)", ab, au, ad)
	}
	for _, snap := range p.snapshots() {
		if snap.UserID == "u-down" {
			t.Fatalf("u-down should be drained after ackUserTuple, got %+v", snap)
		}
	}

	// Once u-down exhausts remaining 200B quota, further traffic in either direction is blocked.
	if got, exhausted, ok := p.takeBytesEx("u-down", 200, nil); !ok || !exhausted || got != 200 {
		t.Fatalf("u-down exhausting: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if _, exhausted, ok := p.takeBytesEx("u-down", 10, nil); ok || !exhausted {
		t.Fatalf("u-down exhausted must block subsequent traffic: exhausted=%v ok=%v", exhausted, ok)
	}

	// Switching u-odd from both -> down while 500B payload (1000B billed in both) is still
	// unacked must recompute effective unacked as 500B (< 1001B) and immediately unblock!
	p.sync([]UserSpec{
		{ID: "u-odd", QuotaBytes: 1001, UsedBytes: 0, TrafficMode: TrafficModeDown},
	}, nil)
	if p.userBlocked("u-odd") {
		t.Fatal("u-odd must unblock immediately when mode switches both->down with 500B unacked payload")
	}
	if got := p.quota.Used("u-odd"); got != 500 {
		t.Fatalf("u-odd effective unacked after both->down sync = %d, want 500", got)
	}
	if got, exhausted, ok := p.takeBytesEx("u-odd", 100, nil); !ok || exhausted || got != 100 {
		t.Fatalf("u-odd post-switch takeBytesEx(100) = (%d, %v, %v), want (100, false, true)", got, exhausted, ok)
	}
}

// startAsymmetricTarget accepts a TCP connection, reads uploadLen bytes, then
// writes downloadLen bytes and closes.
func startAsymmetricTarget(t *testing.T, uploadLen, downloadLen int) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resp := bytes.Repeat([]byte("D"), downloadLen)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				req := make([]byte, uploadLen)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				_, _ = conn.Write(resp)
			}(c)
		}
	}()
	return ln
}

func runAsymmetricExchange(t *testing.T, conn net.Conn, uploadLen, downloadLen int) {
	t.Helper()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(bytes.Repeat([]byte("U"), uploadLen)); err != nil {
		t.Fatalf("write upload: %v", err)
	}
	got := make([]byte, downloadLen)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read download: %v", err)
	}
}

func meteredSnapshotForUser(core Core, userID string) Snapshot {
	var total Snapshot
	total.UserID = userID
	for _, snap := range core.TakeSnapshots() {
		if snap.UserID == userID {
			total.Bytes += snap.Bytes
			total.UpBytes += snap.UpBytes
			total.DownBytes += snap.DownBytes
		}
	}
	core.AcknowledgeUsage()
	return total
}

func TestDirectionalMeteringEndToEndAcrossCores(t *testing.T) {
	const (
		uploadLen   = 512
		downloadLen = 16384
		forwarded   = uploadLen + downloadLen
	)
	target := startAsymmetricTarget(t, uploadLen, downloadLen)
	defer target.Close()

	// 1. Policy front (SOCKS5) on sing-box: exercises policy_front splicePolicy.
	t.Run("policy-front-socks", func(t *testing.T) {
		core := NewSingBox()
		defer core.Stop()
		port := freePort(t)
		inbounds := []InboundSpec{{ID: "s1", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "socks"}}
		for _, tc := range []struct {
			mode   string
			factor int64
		}{
			{TrafficModeDown, 1},
			{TrafficModeUp, 1},
			{TrafficModeBoth, 2},
		} {
			uid := "pf-" + tc.mode
			if err := core.ApplyUsers([]UserSpec{{
				ID: uid, Username: uid, Password: "pw", TrafficMode: tc.mode, InboundIDs: []string{"s1"},
			}}); err != nil {
				t.Fatal(err)
			}
			if err := core.Start(context.Background(), inbounds); err != nil {
				t.Fatal(err)
			}
			d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: uid, Password: "pw"}, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			c, err := d.Dial("tcp", target.Addr().String())
			if err != nil {
				t.Fatalf("mode %s dial: %v", tc.mode, err)
			}
			runAsymmetricExchange(t, c, uploadLen, downloadLen)
			// Brief pause for splice goroutines to finish accounting.
			time.Sleep(50 * time.Millisecond)
			got := meteredSnapshotForUser(core, uid)
			minDir := int64(forwarded)
			maxDir := int64(forwarded + 1024)
			if got.UpBytes < minDir || got.UpBytes > maxDir || got.DownBytes != got.UpBytes {
				t.Fatalf("policy-front mode=%s: dir=(up=%d,down=%d) want equal in [%d, %d]", tc.mode, got.UpBytes, got.DownBytes, minDir, maxDir)
			}
			if got.Bytes != got.UpBytes*tc.factor {
				t.Fatalf("policy-front mode=%s: billed=%d want %d*%d", tc.mode, got.Bytes, got.UpBytes, tc.factor)
			}
		}
	})

	// 2. Core-owned Shadowsocks on both sing-box (quotaTracker CounterConn) and
	// xray (ipLimitDispatcher quotaReader/quotaWriter).
	for _, coreName := range []string{"sing-box", "xray"} {
		t.Run("core-owned-ss-"+coreName, func(t *testing.T) {
			var core Core
			if coreName == "sing-box" {
				core = NewSingBox()
			} else {
				core = NewXray()
			}
			defer core.Stop()
			port := freePort(t)
			ssMethod := "2022-blake3-aes-128-gcm"
			serverKey := ss2022Key("ss-server:ss1", ssMethod)
			settings := fmt.Sprintf(`{"ss_method":%q,"ss_password":%q}`, ssMethod, serverKey)
			inbounds := []InboundSpec{{
				ID:           "ss1",
				Core:         coreName,
				Listen:       "127.0.0.1",
				Port:         port,
				Protocol:     "shadowsocks",
				SettingsJSON: settings,
			}}
			for _, tc := range []struct {
				mode   string
				factor int64
			}{
				{TrafficModeDown, 1},
				{TrafficModeUp, 1},
				{TrafficModeBoth, 2},
			} {
				uid := "ss-" + coreName + "-" + tc.mode
				userPass := "pw-" + tc.mode
				if err := core.ApplyUsers([]UserSpec{{
					ID: uid, Username: uid, Password: userPass, TrafficMode: tc.mode, InboundIDs: []string{"ss1"},
				}}); err != nil {
					t.Fatal(err)
				}
				if err := core.Start(context.Background(), inbounds); err != nil {
					t.Fatal(err)
				}
				addr := fmt.Sprintf("127.0.0.1:%d", port)
				waitProxy(t, addr)
				clientPass := serverKey + ":" + ss2022Key(userPass, ssMethod)
				m, err := shadowaead_2022.NewWithPassword(ssMethod, clientPass, nil)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					t.Fatalf("%s mode %s dial: %v", coreName, tc.mode, err)
				}
				dest := M.ParseSocksaddr(target.Addr().String())
				c, err := m.DialConn(raw, dest)
				if err != nil {
					_ = raw.Close()
					t.Fatalf("%s mode %s DialConn: %v", coreName, tc.mode, err)
				}
				runAsymmetricExchange(t, c, uploadLen, downloadLen)
				time.Sleep(80 * time.Millisecond)
				got := meteredSnapshotForUser(core, uid)
				minDir := int64(forwarded)
				maxDir := int64(forwarded + 2048)
				if got.UpBytes < minDir || got.UpBytes > maxDir || got.DownBytes != got.UpBytes {
					t.Fatalf("%s mode=%s: dir=(up=%d,down=%d) want equal in [%d, %d]", coreName, tc.mode, got.UpBytes, got.DownBytes, minDir, maxDir)
				}
				if got.Bytes != got.UpBytes*tc.factor {
					t.Fatalf("%s mode=%s: billed=%d want %d*%d", coreName, tc.mode, got.Bytes, got.UpBytes, tc.factor)
				}
			}
		})
	}
}
