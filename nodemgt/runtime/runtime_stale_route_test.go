package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func TestTargetFingerprintIgnoresQuotaAndTimestamps(t *testing.T) {
	base := map[string]any{
		"acked_usage_ops": []string{"ack-1"},
		"inbounds":        []any{map[string]any{"id": "in1", "core": "xray", "enabled": true, "updated_at": "2026-01-01T00:00:00Z"}},
		"outbounds": []any{map[string]any{
			"id": "ob1", "name": "exit-a", "protocol": "socks", "enabled": true,
			"settings_json": `{"address":"127.0.0.1","port":1}`,
			"created_at":    "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "revision": 3,
		}},
		"routes": []any{map[string]any{
			"id": "r1", "priority": 10, "enabled": true,
			"rule_json":  `{"inbound_id":"in1","outbound_id":"block","user_ids":["ua"]}`,
			"created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
		}},
		"users": []any{map[string]any{
			"id": "ua", "status": "active", "quota_bytes": 100, "used_bytes": 10,
			"inbound_ids": []string{"in1"}, "updated_at": "2026-01-01T00:00:00Z",
			"credentials": []any{map[string]any{"uuid": "alice", "secret": "pw", "enabled": true}},
		}},
	}
	sameQuota := cloneMap(base)
	sameQuota["acked_usage_ops"] = []any{"ack-2"}
	sameQuota["users"].([]any)[0].(map[string]any)["used_bytes"] = 90
	sameQuota["users"].([]any)[0].(map[string]any)["quota_bytes"] = 200
	sameQuota["outbounds"].([]any)[0].(map[string]any)["updated_at"] = "2026-02-01T00:00:00Z"
	sameQuota["routes"].([]any)[0].(map[string]any)["updated_at"] = "2026-02-01T00:00:00Z"
	sameQuota["inbounds"].([]any)[0].(map[string]any)["updated_at"] = "2026-02-01T00:00:00Z"
	sameQuota["inbounds"].([]any)[0].(map[string]any)["name"] = "renamed-inbound"
	if targetFingerprint(mustJSON(base)) != targetFingerprint(mustJSON(sameQuota)) {
		t.Fatal("quota usage, acks, and timestamps must not change the fingerprint")
	}

	usernameOnly := cloneMap(base)
	usernameOnly["users"].([]any)[0].(map[string]any)["username"] = "alice-renamed"
	if targetFingerprint(mustJSON(base)) == targetFingerprint(mustJSON(usernameOnly)) {
		t.Fatal("username change must change the fingerprint")
	}

	routeOnly := cloneMap(base)
	routeOnly["routes"].([]any)[0].(map[string]any)["rule_json"] = `{"inbound_id":"in1","outbound_id":"direct","user_ids":["ua"]}`
	if targetFingerprint(mustJSON(base)) == targetFingerprint(mustJSON(routeOnly)) {
		t.Fatal("route change must change the fingerprint")
	}

	outboundOnly := cloneMap(base)
	outboundOnly["outbounds"].([]any)[0].(map[string]any)["settings_json"] = `{"address":"127.0.0.1","port":2}`
	if targetFingerprint(mustJSON(base)) == targetFingerprint(mustJSON(outboundOnly)) {
		t.Fatal("outbound change must change the fingerprint")
	}
}

func TestTargetFingerprintOldAgentUpgradeMigratesAndAcceptsSyncQuota(t *testing.T) {
	payload := mustJSON(map[string]any{
		"inbounds": []any{map[string]any{"id": "in1", "enabled": true}},
		"routes":   []any{map[string]any{"id": "r1", "priority": 1, "enabled": true, "rule_json": `{"outbound_id":"block"}`}},
		"users":    []any{map[string]any{"id": "ua", "status": "active", "quota_bytes": 100, "used_bytes": 10, "credentials": []any{map[string]any{"uuid": "alice", "secret": "pw", "enabled": true}}}},
	})
	old := oldTargetFingerprint(payload)
	next := targetFingerprint(payload)
	if old == next {
		t.Fatal("expanded fingerprint should differ from the previous inbound/user hash")
	}

	// Case 1: Upgraded agent has legacy op-log.json (version 0, v1 hash) and last-snapshot.json.
	// On startup restore(), migrateLegacyTarget upgrades LatestTarget to v2 so:
	// - subsequent syncQuota with same routes/outbounds is NOT dropped
	// - stale syncQuota with different routes IS rejected
	dir := t.TempDir()
	nodemgtDir := filepath.Join(dir, "nodemgt")
	if err := os.MkdirAll(nodemgtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyOpLog := mustJSON(map[string]any{
		"latest_seq":      1,
		"latest_apply_id": "op-old",
		"latest_target":   old,
		"applied":         map[string]int{"op-old": 1},
	})
	if err := os.WriteFile(filepath.Join(nodemgtDir, "op-log.json"), legacyOpLog, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodemgtDir, "last-snapshot.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	if rt.ops.LatestTargetVersion != currentTargetFingerprintVersion || rt.ops.LatestTarget != next {
		t.Fatalf("expected legacy target to migrate to v%d (%s), got v%d (%s)", currentTargetFingerprintVersion, next, rt.ops.LatestTargetVersion, rt.ops.LatestTarget)
	}

	quotaUpdate := mustJSON(map[string]any{
		"inbounds": []any{map[string]any{"id": "in1", "enabled": true}},
		"routes":   []any{map[string]any{"id": "r1", "priority": 1, "enabled": true, "rule_json": `{"outbound_id":"block"}`}},
		"users":    []any{map[string]any{"id": "ua", "status": "active", "quota_bytes": 100, "used_bytes": 100, "credentials": []any{map[string]any{"uuid": "alice", "secret": "pw", "enabled": true}}}},
	})
	if rt.staleTarget(quotaUpdate) {
		t.Fatal("upgraded agent must NOT treat matching syncQuota as stale")
	}

	staleRouteQuota := mustJSON(map[string]any{
		"inbounds": []any{map[string]any{"id": "in1", "enabled": true}},
		"routes":   []any{map[string]any{"id": "r1", "priority": 1, "enabled": true, "rule_json": `{"outbound_id":"direct"}`}},
		"users":    []any{map[string]any{"id": "ua", "status": "active", "quota_bytes": 100, "used_bytes": 50, "credentials": []any{map[string]any{"uuid": "alice", "secret": "pw", "enabled": true}}}},
	})
	if !rt.staleTarget(staleRouteQuota) {
		t.Fatal("upgraded agent must still reject stale-route syncQuota after migration")
	}

	// Case 2: Upgraded agent has legacy op-log.json WITHOUT last-snapshot.json.
	// staleTarget falls back to v1 comparison so syncQuota is not falsely dropped.
	rtNoSnap := &Runtime{
		dir: t.TempDir(),
		ops: opLog{
			LatestSeq:    1,
			LatestID:     "op-old",
			LatestTarget: old,
			Applied:      map[string]int{"op-old": 1},
		},
	}
	if rtNoSnap.staleTarget(quotaUpdate) {
		t.Fatal("legacy op-log without snapshot must not drop matching syncQuota")
	}
}

func TestHandleControlStaleQuotaKeepsNewRoutes(t *testing.T) {
	for _, core := range []string{"xray", "sing-box"} {
		t.Run(core+"/route", func(t *testing.T) {
			rt, port, echo := startStaleQuotaRuntime(t)
			target := echo.Addr().String()
			deny := startClosedExit(t)
			denyHost, denyPort, _ := net.SplitHostPort(deny)
			denySettings, _ := json.Marshal(map[string]any{"address": denyHost, "port": atoiPort(denyPort)})
			users := []any{
				map[string]any{"id": "ua", "username": "alice", "status": "active", "inbound_ids": []string{"in1"}, "quota_bytes": 1 << 20, "used_bytes": 0, "credentials": []any{map[string]any{"uuid": "alice", "secret": "pwa", "enabled": true}}},
				map[string]any{"id": "ub", "username": "bob", "status": "active", "inbound_ids": []string{"in1"}, "quota_bytes": 1 << 20, "used_bytes": 0, "credentials": []any{map[string]any{"uuid": "bob", "secret": "pwb", "enabled": true}}},
			}
			denyOut := []any{map[string]any{"id": "deny", "name": "deny", "protocol": "socks", "enabled": true, "settings_json": string(denySettings)}}
			newRoutes := []any{
				map[string]any{"id": "ra", "priority": -10, "enabled": true, "rule_json": `{"inbound_id":"in1","outbound_id":"deny","user_ids":["ua"]}`},
				map[string]any{"id": "rb", "priority": 0, "enabled": true, "rule_json": `{"inbound_id":"in1","outbound_id":"direct"}`},
			}
			oldRoutes := []any{
				map[string]any{"id": "ra", "priority": -10, "enabled": true, "rule_json": `{"inbound_id":"in1","outbound_id":"direct","user_ids":["ua"]}`},
				map[string]any{"id": "rb", "priority": 0, "enabled": true, "rule_json": `{"inbound_id":"in1","outbound_id":"direct"}`},
			}
			snap := func(routes []any, usedBob int64) map[string]any {
				copyUsers := []any{
					users[0],
					map[string]any{"id": "ub", "username": "bob", "status": "active", "inbound_ids": []string{"in1"}, "quota_bytes": 1 << 20, "used_bytes": usedBob, "credentials": []any{map[string]any{"uuid": "bob", "secret": "pwb", "enabled": true}}},
				}
				return map[string]any{
					"inbounds":  []any{map[string]any{"id": "in1", "core": core, "listen": "127.0.0.1", "port": port, "protocol": "socks", "enabled": true}},
					"outbounds": denyOut,
					"routes":    routes,
					"users":     copyUsers,
				}
			}
			apply := func(op, kind string, payload map[string]any) {
				rt.HandleControl(map[string]any{"operation_id": op, "kind": kind, "payload": payload}, "")
			}
			apply("apply-new", "applyConfig", snap(newRoutes, 0))
			waitSOCKS(t, port, "bob", "pwb", target, true)
			waitSOCKS(t, port, "alice", "pwa", target, false)
			apply("stale-quota", "syncQuota", snap(oldRoutes, 0))
			if canSOCKS(port, "alice", "pwa", target) {
				t.Fatal("stale route snapshot restored alice to direct")
			}
			if !canSOCKS(port, "bob", "pwb", target) {
				t.Fatal("bob lost direct after stale quota")
			}
			apply("quota-only", "syncQuota", snap(newRoutes, 1<<20))
			waitSOCKS(t, port, "alice", "pwa", target, false)
			waitSOCKS(t, port, "bob", "pwb", target, false)
		})
		t.Run(core+"/outbound", func(t *testing.T) {
			rt, port, echo := startStaleQuotaRuntime(t)
			target := echo.Addr().String()
			closed := startClosedExit(t)
			open := startOpenExit(t, echo.Addr().String())
			users := []any{map[string]any{"id": "ua", "status": "active", "inbound_ids": []string{"in1"}, "quota_bytes": 1 << 20, "used_bytes": 0, "credentials": []any{map[string]any{"uuid": "alice", "secret": "pwa", "enabled": true}}}}
			snap := func(exitAddr string) map[string]any {
				host, p, _ := net.SplitHostPort(exitAddr)
				settings, _ := json.Marshal(map[string]any{"address": host, "port": atoiPort(p)})
				return map[string]any{
					"inbounds":  []any{map[string]any{"id": "in1", "core": core, "listen": "127.0.0.1", "port": port, "protocol": "socks", "enabled": true}},
					"outbounds": []any{map[string]any{"id": "ob1", "name": "exit-a", "protocol": "socks", "enabled": true, "settings_json": string(settings)}},
					"routes":    []any{map[string]any{"id": "ra", "priority": -10, "enabled": true, "rule_json": `{"inbound_id":"in1","outbound_id":"ob1","user_ids":["ua"]}`}},
					"users":     users,
				}
			}
			rt.HandleControl(map[string]any{"operation_id": "apply-new", "kind": "applyConfig", "payload": snap(open)}, "")
			waitSOCKS(t, port, "alice", "pwa", target, true)
			rt.HandleControl(map[string]any{"operation_id": "stale-quota", "kind": "syncQuota", "payload": snap(closed)}, "")
			if !canSOCKS(port, "alice", "pwa", target) {
				t.Fatal("stale outbound snapshot replaced the live exit")
			}
		})
	}
}

func startStaleQuotaRuntime(t *testing.T) (*Runtime, int, net.Listener) {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	rt, err := Start(filepath.Join(t.TempDir(), "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	return rt, port, echo
}

func startClosedExit(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startOpenExit(t *testing.T, backend string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 2)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				n := int(buf[1])
				if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				head := make([]byte, 4)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				switch head[3] {
				case 0x01:
					if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
						return
					}
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					if _, err := io.ReadFull(c, make([]byte, int(l[0])+2)); err != nil {
						return
					}
				default:
					return
				}
				up, err := net.DialTimeout("tcp", backend, time.Second)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func canSOCKS(port int, user, pass, target string) bool {
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: user, Password: pass}, &net.Dialer{Timeout: 2 * time.Second})
	if err != nil {
		return false
	}
	c, err := d.Dial("tcp", target)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ok")); err != nil {
		return false
	}
	buf := make([]byte, 2)
	_, err = io.ReadFull(c, buf)
	return err == nil
}

func waitSOCKS(t *testing.T, port int, user, pass, target string, want bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if canSOCKS(port, user, pass, target) == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("socks %s want=%v", user, want)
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

func mustJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return raw
}

func cloneMap(v map[string]any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}

func oldTargetFingerprint(payload json.RawMessage) string {
	var snap struct {
		Inbounds json.RawMessage `json:"inbounds"`
		Users    []struct {
			ID          string `json:"id"`
			Status      string `json:"status"`
			Credentials []struct {
				UUID    string `json:"uuid"`
				Secret  string `json:"secret"`
				Enabled bool   `json:"enabled"`
			} `json:"credentials"`
		} `json:"users"`
	}
	if json.Unmarshal(payload, &snap) != nil {
		return ""
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
