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
		{ID: "u-both", QuotaBytes: 1000, TrafficMode: TrafficModeBoth},
		{ID: "u-down", QuotaBytes: 1000, TrafficMode: TrafficModeDown},
		{ID: "u-up", QuotaBytes: 1000, TrafficMode: TrafficModeUp},
	}, nil)

	// Both: up + down both count.
	if got, exhausted, ok := p.takeBytesDirEx("u-both", 300, trafficDirUp, nil); !ok || exhausted || got != 300 {
		t.Fatalf("u-both up: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if got, exhausted, ok := p.takeBytesDirEx("u-both", 400, trafficDirDown, nil); !ok || exhausted || got != 400 {
		t.Fatalf("u-both down: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}

	// Down-only: huge upload does NOT consume quota or usage; download does.
	if got, exhausted, ok := p.takeBytesDirEx("u-down", 5000, trafficDirUp, nil); !ok || exhausted || got != 5000 {
		t.Fatalf("u-down up should pass uncounted: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if got, exhausted, ok := p.takeBytesDirEx("u-down", 600, trafficDirDown, nil); !ok || exhausted || got != 600 {
		t.Fatalf("u-down down: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}

	// Up-only: huge download does NOT consume quota or usage; upload does.
	if got, exhausted, ok := p.takeBytesDirEx("u-up", 5000, trafficDirDown, nil); !ok || exhausted || got != 5000 {
		t.Fatalf("u-up down should pass uncounted: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if got, exhausted, ok := p.takeBytesDirEx("u-up", 250, trafficDirUp, nil); !ok || exhausted || got != 250 {
		t.Fatalf("u-up up: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}

	byID := map[string]Snapshot{}
	for _, snap := range p.snapshots() {
		byID[snap.UserID] = snap
	}
	if got := byID["u-both"]; got.Bytes != 700 || got.UpBytes != 300 || got.DownBytes != 400 {
		t.Fatalf("u-both expected bytes=700 up=300 down=400, got %+v", got)
	}
	if got := byID["u-down"]; got.Bytes != 600 || got.UpBytes != 5000 || got.DownBytes != 600 {
		t.Fatalf("u-down expected bytes=600 up=5000 down=600, got %+v", got)
	}
	if got := byID["u-up"]; got.Bytes != 250 || got.UpBytes != 250 || got.DownBytes != 5000 {
		t.Fatalf("u-up expected bytes=250 up=250 down=5000, got %+v", got)
	}

	// Acking a split snapshot via ackUserTuple drains all 3 dimensions cleanly.
	if ab, au, ad := p.ackUserTuple("u-down", 600, 5000, 600); ab != 600 || au != 5000 || ad != 600 {
		t.Fatalf("ackUserTuple u-down got (%d,%d,%d)", ab, au, ad)
	}
	for _, snap := range p.snapshots() {
		if snap.UserID == "u-down" {
			t.Fatalf("u-down should be drained after ackUserTuple, got %+v", snap)
		}
	}

	// Once u-down exhausts download quota, upload MUST also be blocked.
	if got, exhausted, ok := p.takeBytesDirEx("u-down", 400, trafficDirDown, nil); !ok || !exhausted || got != 400 {
		t.Fatalf("u-down exhausting down: got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if _, exhausted, ok := p.takeBytesDirEx("u-down", 10, trafficDirUp, nil); ok || !exhausted {
		t.Fatalf("u-down exhausted must block uncounted direction too: exhausted=%v ok=%v", exhausted, ok)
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

func meteredBytesForUser(core Core, userID string) int64 {
	var total int64
	for _, snap := range core.TakeSnapshots() {
		if snap.UserID == userID {
			total += snap.Bytes
		}
	}
	core.AcknowledgeUsage()
	return total
}

func TestDirectionalMeteringEndToEndAcrossCores(t *testing.T) {
	const (
		uploadLen   = 512
		downloadLen = 16384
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
			minExp int64
			maxExp int64
		}{
			{TrafficModeDown, downloadLen, downloadLen + 1024},
			{TrafficModeUp, uploadLen, uploadLen + 1024},
			{TrafficModeBoth, uploadLen + downloadLen, uploadLen + downloadLen + 1024},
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
			got := meteredBytesForUser(core, uid)
			if got < tc.minExp || got > tc.maxExp {
				t.Fatalf("policy-front mode=%s: metered=%d want [%d, %d]", tc.mode, got, tc.minExp, tc.maxExp)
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
				minExp int64
				maxExp int64
			}{
				{TrafficModeDown, downloadLen, downloadLen + 2048},
				{TrafficModeUp, uploadLen, uploadLen + 2048},
				{TrafficModeBoth, uploadLen + downloadLen, uploadLen + downloadLen + 2048},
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
				got := meteredBytesForUser(core, uid)
				if got < tc.minExp || got > tc.maxExp {
					t.Fatalf("%s mode=%s: metered=%d want [%d, %d]", coreName, tc.mode, got, tc.minExp, tc.maxExp)
				}
			}
		})
	}
}
