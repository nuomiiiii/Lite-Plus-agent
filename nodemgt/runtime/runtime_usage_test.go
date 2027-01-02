package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nuomiiiii/lite-agent/nodemgt/coreadapter"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	"golang.org/x/net/proxy"
)

func TestFlushUsageRecoversAfterPendingWriteFailure(t *testing.T) {
	dir := t.TempDir()
	echo := startEcho(t)
	defer echo.Close()
	port := freePort(t)
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	rt.HandleControl(map[string]any{
		"operation_id": "start",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"inbounds": []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "persist-user", "status": "active", "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	waitPort(t, port)
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: "alice", Password: "pw"}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var sent []int64
	rt.SetSender(func(method string, params any) error {
		if method == "nodemgt.usage" {
			sent = append(sent, params.(map[string]any)["bytes"].(int64))
		}
		return nil
	})
	pending := filepath.Join(dir, "nodemgt", "pending-usage.json")
	if err := os.Mkdir(pending, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := echoN(c, 10); err != nil {
		t.Fatal(err)
	}
	rt.FlushUsage()
	if err := os.Remove(pending); err != nil {
		t.Fatal(err)
	}
	rt.FlushUsage()
	if err := echoN(c, 10); err != nil {
		t.Fatal(err)
	}
	rt.FlushUsage()
	var total int64
	for _, n := range sent {
		total += n
	}
	if total != 80 {
		t.Fatalf("sent %+v total %d want 80", sent, total)
	}
}

func TestMergeUsageItemsSumsSameUser(t *testing.T) {
	got := mergeUsageItems([]coreadapter.Snapshot{
		{UserID: "u1", Bytes: 20},
		{UserID: "u2", Bytes: 5},
		{UserID: "u1", Bytes: 40},
	})
	if len(got) != 2 || got[0].UserID != "u1" || got[0].Bytes != 60 || got[1].Bytes != 5 {
		t.Fatalf("%+v", got)
	}
}

func TestFlushUsageMergesDualCoreAndKeepsGap(t *testing.T) {
	dir := t.TempDir()
	echo := startEcho(t)
	defer echo.Close()
	ports := make([]int, 2)
	var inbounds []any
	for i, name := range []string{"xray", "sing-box"} {
		ports[i] = freePort(t)
		inbounds = append(inbounds, map[string]any{
			"id": name, "core": name, "protocol": "socks", "listen": "127.0.0.1", "port": ports[i], "enabled": true,
		})
	}
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	rt.HandleControl(map[string]any{
		"operation_id": "dual-start",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"inbounds": inbounds,
			"users": []any{map[string]any{
				"id": "u1", "status": "active", "inbound_ids": []string{"xray", "sing-box"},
				"credentials": []any{map[string]any{"uuid": "alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	conns := make([]net.Conn, 2)
	for i, port := range ports {
		waitPort(t, port)
		d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: "alice", Password: "pw"}, &net.Dialer{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.Dial("tcp", echo.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
		defer c.Close()
		if err := echoN(c, 10*(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	var batches []int64
	inject := true
	rt.SetSender(func(method string, params any) error {
		if method != "nodemgt.usage" {
			return nil
		}
		v := params.(map[string]any)
		batches = append(batches, v["bytes"].(int64))
		if inject {
			inject = false
			_ = echoN(conns[0], 20)
		}
		return nil
	})
	rt.FlushUsage()
	if len(batches) != 1 || batches[0] != 120 {
		t.Fatalf("merged batch %+v want [120]", batches)
	}
	if err := echoN(conns[0], 30); err != nil {
		t.Fatal(err)
	}
	rt.FlushUsage()
	if len(batches) != 2 || batches[1] != 200 {
		t.Fatalf("gap batch %+v want [120 200]", batches)
	}
	rt.FlushUsage()
	if len(batches) != 2 {
		t.Fatalf("idle extra %+v", batches)
	}
}

func startEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	return ln
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitPort(t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("proxy %s not listening", addr)
}

func echoN(c net.Conn, n int) error {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(make([]byte, n)); err != nil {
		return err
	}
	_, err := io.ReadFull(c, make([]byte, n))
	return err
}

func TestFlushUsagePartialSendPersistsRemainingItems(t *testing.T) {
	dir := t.TempDir()
	echo := startEcho(t)
	defer echo.Close()
	port := freePort(t)
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stopGeoRuntime(rt)

	rt.HandleControl(map[string]any{
		"operation_id": "partial-init",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"inbounds": []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{
				map[string]any{
					"id": "p-u1", "status": "active", "inbound_ids": []string{"socks"},
					"credentials": []any{map[string]any{"uuid": "p-alice", "secret": "pw", "enabled": true}},
				},
				map[string]any{
					"id": "p-u2", "status": "active", "inbound_ids": []string{"socks"},
					"credentials": []any{map[string]any{"uuid": "p-bob", "secret": "pw", "enabled": true}},
				},
			},
		},
	}, "")
	waitPort(t, port)

	for _, cred := range []string{"p-alice", "p-bob"} {
		d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: cred, Password: "pw"}, &net.Dialer{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.Dial("tcp", echo.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := echoN(c, 10); err != nil {
			c.Close()
			t.Fatal(err)
		}
		c.Close()
	}

	sentByUser := map[string]int{}
	failSecond := true
	callNum := 0
	rt.SetSender(func(method string, params any) error {
		if method != "nodemgt.usage" {
			return nil
		}
		callNum++
		if failSecond && callNum == 2 {
			return fmt.Errorf("transient network failure")
		}
		uid := params.(map[string]any)["user_id"].(string)
		sentByUser[uid]++
		return nil
	})

	rt.FlushUsage()
	pending, err := rt.loadPendingUsage()
	if err != nil || pending == nil || len(pending.Items) != 1 {
		t.Fatalf("after partial send, pending = %+v err=%v, want 1 remaining item", pending, err)
	}

	failSecond = false
	rt.FlushUsage()
	if sentByUser["p-u1"] != 1 || sentByUser["p-u2"] != 1 {
		t.Fatalf("expected each user sent once across retry, got %+v", sentByUser)
	}
	if _, err := os.Stat(rt.pendingUsagePath()); !os.IsNotExist(err) {
		t.Fatalf("pending-usage.json should be removed after retry succeeds: %v", err)
	}
}

type countRestartCore struct {
	coreadapter.Core
	applyUsersCalls int
	stageUsersCalls int
	startCalls      int
}

func (c *countRestartCore) ApplyUsers(users []coreadapter.UserSpec) error {
	c.applyUsersCalls++
	return c.Core.ApplyUsers(users)
}

func (c *countRestartCore) StageUsers(users []coreadapter.UserSpec) {
	c.stageUsersCalls++
	if stager, ok := c.Core.(interface{ StageUsers([]coreadapter.UserSpec) }); ok {
		stager.StageUsers(users)
	}
}

func (c *countRestartCore) Start(ctx context.Context, inbounds []coreadapter.InboundSpec) error {
	c.startCalls++
	return c.Core.Start(ctx, inbounds)
}

func (c *countRestartCore) AcknowledgeUsageItem(userID string, maxBytes int64) int64 {
	if acker, ok := c.Core.(interface{ AcknowledgeUsageItem(string, int64) int64 }); ok {
		return acker.AcknowledgeUsageItem(userID, maxBytes)
	}
	return 0
}

func (c *countRestartCore) AcknowledgeUsageTuple(userID string, maxBilled, maxUp, maxDown int64) (int64, int64, int64) {
	if acker, ok := c.Core.(interface {
		AcknowledgeUsageTuple(string, int64, int64, int64) (int64, int64, int64)
	}); ok {
		return acker.AcknowledgeUsageTuple(userID, maxBilled, maxUp, maxDown)
	}
	return 0, 0, 0
}

func TestApplySnapshotStagesUsersOnceAndPerItemAckPreventsDoubleCount(t *testing.T) {
	dir := t.TempDir()
	echo := startEcho(t)
	defer echo.Close()
	port := freePort(t)
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stopGeoRuntime(rt)

	wrapped := &countRestartCore{Core: rt.cores[0]}
	rt.cores[0] = wrapped

	rt.HandleControl(map[string]any{
		"operation_id": "stage-once-1",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"inbounds": []any{map[string]any{"id": "socks", "core": "xray", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{
				map[string]any{
					"id": "ack-u1", "status": "active", "quota_bytes": 200, "used_bytes": 0, "inbound_ids": []string{"socks"},
					"credentials": []any{map[string]any{"uuid": "ack-alice", "secret": "pw", "enabled": true}},
				},
				map[string]any{
					"id": "ack-u2", "status": "active", "quota_bytes": 200, "used_bytes": 0, "inbound_ids": []string{"socks"},
					"credentials": []any{map[string]any{"uuid": "ack-bob", "secret": "pw", "enabled": true}},
				},
			},
		},
	}, "")
	waitPort(t, port)

	if wrapped.applyUsersCalls != 0 || wrapped.stageUsersCalls != 1 || wrapped.startCalls != 1 {
		t.Fatalf("expected StageUsers(1) + Start(1) with 0 redundant ApplyUsers, got apply=%d stage=%d start=%d",
			wrapped.applyUsersCalls, wrapped.stageUsersCalls, wrapped.startCalls)
	}

	// Send 30 bytes (60 echo total) for ack-u1 and 10 bytes (20 echo total) for ack-u2.
	for _, tc := range []struct {
		user string
		n    int
	}{
		{"ack-alice", 30},
		{"ack-bob", 10},
	} {
		d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: tc.user, Password: "pw"}, &net.Dialer{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.Dial("tcp", echo.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := echoN(c, tc.n); err != nil {
			c.Close()
			t.Fatal(err)
		}
		c.Close()
	}

	// First item (ack-u1) succeeds, second item (ack-u2) fails!
	var sentOrder []string
	rt.SetSender(func(method string, params any) error {
		if method != "nodemgt.usage" {
			return nil
		}
		m, _ := params.(map[string]any)
		uid, _ := m["user_id"].(string)
		sentOrder = append(sentOrder, uid)
		if uid == "ack-u1" {
			return nil
		}
		return fmt.Errorf("second item send error")
	})
	rt.FlushUsage()
	if len(sentOrder) != 2 || sentOrder[0] != "ack-u1" || sentOrder[1] != "ack-u2" {
		t.Fatalf("expected deterministic flush order [ack-u1 ack-u2], got %v", sentOrder)
	}

	// Now Master sends syncQuota where ack-u1's UsedBytes is 120 (Master received ack-u1's 120 billed bytes!).
	// Because ack-u1 was already acked per-item despite ack-u2 failing, ack-u1 MUST still have 80 bytes of quota room (NOT 120+120=240 >= 200 blocked!).
	rt.HandleControl(map[string]any{
		"operation_id": "sync-after-partial",
		"kind":         "syncQuota",
		"payload": map[string]any{
			"inbounds": []any{map[string]any{"id": "socks", "core": "xray", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{
				map[string]any{
					"id": "ack-u1", "status": "active", "quota_bytes": 200, "used_bytes": 120, "inbound_ids": []string{"socks"},
					"credentials": []any{map[string]any{"uuid": "ack-alice", "secret": "pw", "enabled": true}},
				},
				map[string]any{
					"id": "ack-u2", "status": "active", "quota_bytes": 200, "used_bytes": 0, "inbound_ids": []string{"socks"},
					"credentials": []any{map[string]any{"uuid": "ack-bob", "secret": "pw", "enabled": true}},
				},
			},
		},
	}, "")

	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: "ack-alice", Password: "pw"}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("ack-u1 falsely quota-blocked by double-counting after partial FlushUsage + syncQuota: %v", err)
	}
	defer c.Close()
	if err := echoN(c, 10); err != nil {
		t.Fatalf("ack-u1 should still have 40B room, echo 20B failed: %v", err)
	}
}

func TestStaleMasterSnapshotAfterFlushAckPreservesReportedQuota(t *testing.T) {
	dir := t.TempDir()
	echo := startEcho(t)
	defer echo.Close()
	port := freePort(t)
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stopGeoRuntime(rt)

	const nodeUUID = "node-quota-race"
	rt.HandleControl(map[string]any{
		"operation_id": "init-race",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"node_uuid":       nodeUUID,
			"acked_usage_ops": []string{},
			"inbounds":        []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "race-u1", "status": "active", "quota_bytes": 200, "used_bytes": 40, "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "race-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	waitPort(t, port)

	dialAndEcho := func(n int) error {
		d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: "race-alice", Password: "pw"}, &net.Dialer{Timeout: time.Second})
		if err != nil {
			return err
		}
		c, err := d.Dial("tcp", echo.Addr().String())
		if err != nil {
			return err
		}
		defer c.Close()
		return echoN(c, n)
	}

	// Consume 120 billed bytes (60B forwarded payload in server-perspective both mode) -> total effective used = 40 + 120 = 160 (40B remaining out of 200B).
	if err := dialAndEcho(30); err != nil {
		t.Fatalf("initial 120B billed echo: %v", err)
	}

	var flushedBatchID string
	rt.SetSender(func(method string, params any) error {
		if method == "nodemgt.usage" {
			flushedBatchID = params.(map[string]any)["batch_id"].(string)
		}
		return nil
	})
	rt.FlushUsage()
	if flushedBatchID == "" {
		t.Fatal("expected FlushUsage to send batch")
	}

	// Now an in-flight stale Master snapshot arrives (generated BEFORE Master processed flushedBatchID:
	// used_bytes is still 40 and acked_usage_ops is empty!).
	// Agent MUST preserve the 120 flushed bytes -> effective used remains 160 (only 40B room left, so 80B billed echo must fail!).
	rt.HandleControl(map[string]any{
		"operation_id": "stale-master-snap",
		"kind":         "syncQuota",
		"payload": map[string]any{
			"node_uuid":       nodeUUID,
			"acked_usage_ops": []string{},
			"inbounds":        []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "race-u1", "status": "active", "quota_bytes": 200, "used_bytes": 40, "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "race-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")

	// Trying to use 80 billed bytes (20 up + 20 down payload) exceeds the 40B remaining quota and MUST be blocked!
	if err := dialAndEcho(20); err == nil {
		t.Fatal("stale snapshot wiped out just-acked 120B usage, allowing user to exceed 200B quota!")
	}

	// Once Master sends a caught-up snapshot (acked_usage_ops includes the batch AND admin topped up quota to 400),
	// effective used is accurately 200 (not double-counted as 320), leaving 200B room!
	rt.HandleControl(map[string]any{
		"operation_id": "caught-up-topup",
		"kind":         "syncQuota",
		"payload": map[string]any{
			"node_uuid":       nodeUUID,
			"acked_usage_ops": []string{usageDedupOpID(nodeUUID, flushedBatchID, "race-u1")},
			"inbounds":        []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "race-u1", "status": "active", "quota_bytes": 400, "used_bytes": 200, "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "race-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	if err := dialAndEcho(30); err != nil {
		t.Fatalf("after caught-up topup (200/400 used), 120B billed echo failed (double-counted?): %v", err)
	}
}

type testPermanentRejectErr struct{ msg string }

func (e testPermanentRejectErr) Error() string                 { return e.msg }
func (e testPermanentRejectErr) PermanentUsageRejection() bool { return true }

func TestFlushUsageDropsPermanentlyRejectedItemWithoutBlockingOthers(t *testing.T) {
	dir := t.TempDir()
	rt := &Runtime{
		dir: dir,
		users: []coreadapter.UserSpec{
			{ID: "u-good", QuotaBytes: 10000, UsedBytes: 0},
		},
	}
	if err := rt.savePendingUsage(&pendingUsage{
		BatchID: "b-poison",
		Items: []pendingUsageItem{
			{UserID: "u-deleted", Bytes: 123},
			{UserID: "socks-acct:in1:static", Bytes: 456},
			{UserID: "u-good", Bytes: 789},
		},
	}); err != nil {
		t.Fatal(err)
	}
	var sent []string
	rt.SetSender(func(method string, params any) error {
		if method != "nodemgt.usage" {
			return nil
		}
		m := params.(map[string]any)
		uid := m["user_id"].(string)
		if uid == "u-deleted" {
			return testPermanentRejectErr{msg: "status code: 400, node mismatch"}
		}
		sent = append(sent, uid)
		return nil
	})
	rt.FlushUsage()
	if len(sent) != 1 || sent[0] != "u-good" {
		t.Fatalf("expected u-good to flush despite permanently rejected head item, got %v", sent)
	}
	if _, err := os.Stat(rt.pendingUsagePath()); !os.IsNotExist(err) {
		t.Fatalf("pending-usage.json should be removed after dropping rejected item and sending remaining: %v", err)
	}
}

func TestTargetFingerprintTracksTrafficModeChanges(t *testing.T) {
	base := json.RawMessage(`{"users":[{"id":"u1","username":"alice","status":"active","traffic_mode":"both"}]}`)
	omitted := json.RawMessage(`{"users":[{"id":"u1","username":"alice","status":"active"}]}`)
	down := json.RawMessage(`{"users":[{"id":"u1","username":"alice","status":"active","traffic_mode":"down"}]}`)
	up := json.RawMessage(`{"users":[{"id":"u1","username":"alice","status":"active","traffic_mode":"up"}]}`)

	if targetFingerprint(base) != targetFingerprint(omitted) {
		t.Fatal("default traffic_mode=both should match omitted traffic_mode in targetFingerprint")
	}
	if targetFingerprint(base) == targetFingerprint(down) {
		t.Fatal("traffic_mode=down must produce a distinct targetFingerprint")
	}
	if targetFingerprint(down) == targetFingerprint(up) {
		t.Fatal("traffic_mode=down and traffic_mode=up must produce distinct targetFingerprints")
	}
}

func TestApplySnapshotResetGenHandlesSupersededSyncQuotaAndStaleOrder(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	rt := &Runtime{
		dir: dir,
		usageSync: map[string]*userUsageSync{
			"u1": {
				BaseUsed:    500,
				ResetCycle:  "2026-12-01",
				ResetGen:    0,
				HasResetGen: true,
				InFlight:    []sentUsageBatch{{BatchID: "b1", Bytes: 200, SentAt: now}},
			},
			"u2": {
				BaseUsed:    0,
				ResetCycle:  "2026-12-01",
				ResetGen:    0,
				HasResetGen: true,
				InFlight:    []sentUsageBatch{{BatchID: "b2", Bytes: 150, SentAt: now}},
			},
		},
	}
	gen0 := uint64(0)
	if err := rt.savePendingUsage(&pendingUsage{
		BatchID: "b-disk",
		Items: []pendingUsageItem{
			{UserID: "u1", Bytes: 100, ResetGen: &gen0},
			{UserID: "u2", Bytes: 150, ResetGen: &gen0},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate an applyConfig (NOT a traffic-reset: opID) after syncQuota was
	// superseded: u1's traffic_reset_gen advanced 0->1 while u2 stayed at 0.
	gen1 := uint64(1)
	eff1, reset1 := rt.reconcileMasterUsedOptLocked("node-1", nil, "apply-uuid-1", snapApplyConfig, "u1", 0, "2026-12-01", &gen1, now, true)
	eff2, reset2 := rt.reconcileMasterUsedOptLocked("node-1", nil, "apply-uuid-1", snapApplyConfig, "u2", 0, "2026-12-01", &gen0, now, true)
	if !reset1 || eff1 != 0 || len(rt.usageSync["u1"].InFlight) != 0 {
		t.Fatalf("u1 reset via traffic_reset_gen failed: eff=%d reset=%v inFlight=%+v", eff1, reset1, rt.usageSync["u1"].InFlight)
	}
	if reset2 || eff2 != 150 || len(rt.usageSync["u2"].InFlight) != 1 {
		t.Fatalf("u2 must NOT be wiped when u1 resets: eff=%d reset=%v inFlight=%+v", eff2, reset2, rt.usageSync["u2"].InFlight)
	}

	rt.prunePendingUsageByResetGen(map[string]uint64{"u1": 1, "u2": 0})
	pending, err := rt.loadPendingUsage()
	if err != nil || pending == nil || len(pending.Items) != 1 || pending.Items[0].UserID != "u2" {
		t.Fatalf("expected only u2 left in pending-usage.json after pruning gen<1, got %+v err=%v", pending, err)
	}

	// Out-of-order pre-reset snapshot with explicit gen=0 must NOT roll back u1.
	staleEff, staleReset := rt.reconcileMasterUsedOptLocked("node-1", nil, "stale-op", snapSyncQuota, "u1", 500, "2026-12-01", &gen0, now, true)
	if staleReset || staleEff != 0 || rt.usageSync["u1"].ResetGen != 1 {
		t.Fatalf("out-of-order pre-reset snapshot corrupted u1: eff=%d reset=%v gen=%d", staleEff, staleReset, rt.usageSync["u1"].ResetGen)
	}

	// Legacy Master snapshot omitting traffic_reset_gen (nil) must still sync
	// normally and clear HasResetGen so Agent stops emitting reset_gen after a
	// Master downgrade.
	legacyEff, legacyReset := rt.reconcileMasterUsedOptLocked("node-1", nil, "legacy-op", snapSyncQuota, "u1", 250, "2026-12-01", nil, now, true)
	if legacyReset || legacyEff != 250 || rt.usageSync["u1"].HasResetGen || rt.usageSync["u1"].ResetGen != 0 {
		t.Fatalf("legacy snapshot omitting traffic_reset_gen should sync and clear HasResetGen, got eff=%d reset=%v st=%+v", legacyEff, legacyReset, rt.usageSync["u1"])
	}
	if gens := rt.snapshotMasterResetGen(); len(gens) != 1 {
		t.Fatalf("expected only u2 in snapshotMasterResetGen after u1 downgraded to legacy master, got %+v", gens)
	}
}

func TestLegacyTargetV2MigratesToV3WithoutDroppingSyncQuota(t *testing.T) {
	dir := t.TempDir()
	snap := json.RawMessage(`{"node_uuid":"n1","inbounds":[],"users":[{"id":"u1","username":"alice","status":"active","traffic_mode":"down","inbound_ids":[],"credentials":[{"uuid":"a","secret":"s","enabled":true}]}]}`)
	v2Hash := targetFingerprintForVersion(2, snap)
	v3Hash := targetFingerprint(snap)
	if v2Hash == v3Hash {
		t.Fatal("expected v2 and v3 fingerprints to differ when traffic_mode=down")
	}

	rt := &Runtime{
		dir: dir,
		ops: opLog{
			LatestTarget:        v2Hash,
			LatestTargetVersion: 2,
		},
	}
	// Before migration, staleTarget must accept syncQuota against v2 hash.
	if rt.staleTarget(snap) {
		t.Fatal("upgraded agent must not treat v2 target as stale before migration")
	}
	// Migration upgrades op-log.json from v2 -> v3 seamlessly.
	rt.migrateLegacyTarget(snap)
	if rt.ops.LatestTargetVersion != currentTargetFingerprintVersion || rt.ops.LatestTarget != v3Hash {
		t.Fatalf("expected migration to v%d (%s), got v%d (%s)", currentTargetFingerprintVersion, v3Hash, rt.ops.LatestTargetVersion, rt.ops.LatestTarget)
	}
	if rt.staleTarget(snap) {
		t.Fatal("migrated v3 target must accept matching syncQuota")
	}
	// A stale syncQuota with old traffic_mode=both must now be rejected.
	staleSnap := json.RawMessage(`{"node_uuid":"n1","inbounds":[],"users":[{"id":"u1","username":"alice","status":"active","traffic_mode":"both","inbound_ids":[],"credentials":[{"uuid":"a","secret":"s","enabled":true}]}]}`)
	if !rt.staleTarget(staleSnap) {
		t.Fatal("stale syncQuota carrying outdated traffic_mode must be rejected after v3 migration")
	}
}

func TestApplySnapshotResyncsCoreWhenMidFlightBatchAlreadyAcked(t *testing.T) {
	dir := t.TempDir()
	echo := startEcho(t)
	defer echo.Close()
	port := freePort(t)
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stopGeoRuntime(rt)

	const nodeUUID = "node-midflight-ack"
	rt.HandleControl(map[string]any{
		"operation_id": "mid-init",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"node_uuid": nodeUUID,
			"inbounds":  []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "mid-u1", "status": "active", "quota_bytes": 200, "used_bytes": 0, "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "mid-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	waitPort(t, port)

	dialAndEcho := func(n int) error {
		d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: "mid-alice", Password: "pw"}, &net.Dialer{Timeout: time.Second})
		if err != nil {
			return err
		}
		c, err := d.Dial("tcp", echo.Addr().String())
		if err != nil {
			return err
		}
		defer c.Close()
		return echoN(c, n)
	}

	// Consume 120B billed (60B forwarded payload in both mode), leaving 80B room out of 200B quota.
	if err := dialAndEcho(30); err != nil {
		t.Fatalf("initial 120B billed echo: %v", err)
	}
	// TakeSnapshots + simulate mid-flight send where Master already processed the
	// batch and sends syncQuota BEFORE FlushUsage receives the HTTP response.
	for _, core := range rt.cores {
		_ = core.TakeSnapshots()
	}
	rt.mu.Lock()
	rt.sendingBatchID = "mid-b1"
	rt.sendingUserID = "mid-u1"
	rt.sendingRawBytes = 120
	rt.sendingRawUp = 60
	rt.sendingRawDown = 60
	rt.sendingAlreadyAcked = false
	rt.mu.Unlock()

	rt.HandleControl(map[string]any{
		"operation_id": "mid-sync",
		"kind":         "syncQuota",
		"payload": map[string]any{
			"node_uuid":       nodeUUID,
			"acked_usage_ops": []string{usageDedupOpID(nodeUUID, "mid-b1", "mid-u1")},
			"inbounds":        []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "mid-u1", "status": "active", "quota_bytes": 200, "used_bytes": 120, "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "mid-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")

	// Without post-ack resync, policyEngine would have double-counted 120+120=240>=200
	// and permanently blocked mid-u1. With resync, 40B billed (10+10 payload) must still succeed!
	if err := dialAndEcho(10); err != nil {
		t.Fatalf("mid-u1 falsely quota-blocked after mid-flight acked syncQuota: %v", err)
	}
}

func TestFlushUsageReportsSplitDirectionsAndModeSwitchUnblocksQuota(t *testing.T) {
	dir := t.TempDir()
	// Accept TCP, read 256 bytes, send nothing back (upload-only test), then close.
	uploadOnlyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer uploadOnlyLn.Close()
	go func() {
		for {
			c, err := uploadOnlyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = io.ReadFull(conn, buf)
			}(c)
		}
	}()

	echo := startEcho(t)
	defer echo.Close()
	port := freePort(t)

	var sent []map[string]any
	rt, err := Start(filepath.Join(dir, "agent.json"), func(string, any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer stopGeoRuntime(rt)
	rt.SetSender(func(method string, params any) error {
		if method == v2.MethodNodemgtUsage {
			if m, ok := params.(map[string]any); ok {
				sent = append(sent, m)
			}
		}
		return nil
	})

	const nodeUUID = "node-split-mode"
	rt.HandleControl(map[string]any{
		"operation_id": "split-init",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"node_uuid": nodeUUID,
			"inbounds":  []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "split-u1", "status": "active", "quota_bytes": 1024, "used_bytes": 0, "traffic_mode": "down", "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "split-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	waitPort(t, port)

	// 1. In server-perspective down mode, sending 256B payload generates 256B
	// server RX (down_bytes) + 256B server TX (up_bytes), billing 256B (1x),
	// and FlushUsage must report accounting_scope="server" then drain cleanly.
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: "split-alice", Password: "pw"}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", uploadOnlyLn.Addr().String())
	if err != nil {
		t.Fatalf("upload-only dial: %v", err)
	}
	if _, err := c.Write(make([]byte, 256)); err != nil {
		t.Fatalf("upload-only write: %v", err)
	}
	_ = c.Close()
	time.Sleep(50 * time.Millisecond)

	rt.FlushUsage()
	if len(sent) != 1 {
		t.Fatalf("expected 1 split usage report, got %d: %#v", len(sent), sent)
	}
	if gotScope, _ := sent[0]["accounting_scope"].(string); gotScope != "server" {
		t.Fatalf("expected accounting_scope=server, got %#v", sent[0]["accounting_scope"])
	}
	gotBytes, _ := sent[0]["bytes"].(int64)
	gotUp, _ := sent[0]["up_bytes"].(int64)
	gotDown, _ := sent[0]["down_bytes"].(int64)
	if gotUp < 256 || gotDown != gotUp || gotBytes != gotUp {
		t.Fatalf("down-mode server-perspective report must send up==down==bytes>=256, got bytes=%d up=%d down=%d", gotBytes, gotUp, gotDown)
	}
	// Second FlushUsage must report nothing (tuple cleanly acked).
	rt.FlushUsage()
	if len(sent) != 1 {
		t.Fatalf("second FlushUsage must not re-send acked split usage, got %d", len(sent))
	}

	// 2. Switch user to both mode with quota exhausted (used_bytes=1024 >= 1024) -> blocked.
	rt.HandleControl(map[string]any{
		"operation_id": "split-exhaust",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"node_uuid": nodeUUID,
			"inbounds":  []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "split-u1", "status": "active", "quota_bytes": 1024, "used_bytes": 1024, "traffic_mode": "both", "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "split-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	if c2, err := d.Dial("tcp", echo.Addr().String()); err == nil {
		_ = c2.Close()
		t.Fatal("exhausted user in both mode must be rejected")
	}

	// 3. Switch user back to down mode with recalculated used_bytes=512 (< 1024) -> unblocked!
	rt.HandleControl(map[string]any{
		"operation_id": "split-unblock",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"node_uuid": nodeUUID,
			"inbounds":  []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "split-u1", "status": "active", "quota_bytes": 1024, "used_bytes": 512, "traffic_mode": "down", "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "split-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	c3, err := d.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("mode-switch lowering used_bytes below quota must unblock user: %v", err)
	}
	defer c3.Close()
	if err := echoN(c3, 16); err != nil {
		t.Fatalf("unblocked user echo failed: %v", err)
	}
	_ = c3.Close()

	// 4. Reset to a clean baseline, exhaust user in both mode (256B payload = 512B billed == 512B quota)
	// with UNFLUSHED usage, then switch both -> down via applyConfig BEFORE FlushUsage runs.
	// FlushUsage must report down-mode effective bytes (256B = 1x, not stale 512B = 2x) and
	// must NOT falsely re-lock the user in quotaDenied even without an extra syncQuota.
	rt.HandleControl(map[string]any{
		"operation_id": "split-unflushed-both",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"node_uuid": nodeUUID,
			"inbounds":  []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "split-u1", "status": "active", "quota_bytes": 512, "used_bytes": 0, "traffic_reset_gen": 1, "traffic_mode": "both", "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "split-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	c4, err := d.Dial("tcp", uploadOnlyLn.Addr().String())
	if err != nil {
		t.Fatalf("both-mode dial: %v", err)
	}
	if _, err := c4.Write(make([]byte, 256)); err != nil {
		t.Fatalf("both-mode write: %v", err)
	}
	_ = c4.Close()
	time.Sleep(50 * time.Millisecond)

	// Switch to down mode while the 256B payload (512B billed in both) is still unflushed.
	rt.HandleControl(map[string]any{
		"operation_id": "split-unflushed-to-down",
		"kind":         "applyConfig",
		"payload": map[string]any{
			"node_uuid": nodeUUID,
			"inbounds":  []any{map[string]any{"id": "socks", "core": "sing-box", "protocol": "socks", "listen": "127.0.0.1", "port": port, "enabled": true}},
			"users": []any{map[string]any{
				"id": "split-u1", "status": "active", "quota_bytes": 512, "used_bytes": 0, "traffic_reset_gen": 1, "traffic_mode": "down", "inbound_ids": []string{"socks"},
				"credentials": []any{map[string]any{"uuid": "split-alice", "secret": "pw", "enabled": true}},
			}},
		},
	}, "")
	sentBefore := len(sent)
	rt.FlushUsage()
	if len(sent) != sentBefore+1 {
		t.Fatalf("expected 1 post-switch flush report, got %d", len(sent)-sentBefore)
	}
	last := sent[len(sent)-1]
	lastBytes, _ := last["bytes"].(int64)
	lastDown, _ := last["down_bytes"].(int64)
	if lastBytes != lastDown || lastDown != 256 {
		t.Fatalf("post-switch flush must report current down-mode bytes==down_bytes==256, got %#v", last)
	}
	// User has 256/512 used in down mode -> must still be able to connect without any extra syncQuota!
	c5, err := d.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("user falsely locked out after both->down mode switch with unflushed usage: %v", err)
	}
	defer c5.Close()
	if err := echoN(c5, 16); err != nil {
		t.Fatalf("post-switch echo failed: %v", err)
	}
}
