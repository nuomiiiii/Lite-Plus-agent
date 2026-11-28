package runtime

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/nuomiiiii/lite-agent/nodemgt/coreadapter"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

type fakeProbeCore struct {
	name       string
	live       bool
	latencyMS  int64
	statusCode int
	err        error
	lastTag    string
}

func (f *fakeProbeCore) Name() string                                         { return f.name }
func (f *fakeProbeCore) Version() string                                      { return "1.0.0" }
func (f *fakeProbeCore) Linked() bool                                         { return true }
func (f *fakeProbeCore) Start(context.Context, []coreadapter.InboundSpec) error { return nil }
func (f *fakeProbeCore) Stop() error                                          { return nil }
func (f *fakeProbeCore) ApplyUsers([]coreadapter.UserSpec) error              { return nil }
func (f *fakeProbeCore) CloseUserSessions(string) error                       { return nil }
func (f *fakeProbeCore) ClearUserIPs(string)                                  {}
func (f *fakeProbeCore) TakeSnapshots() []coreadapter.Snapshot                { return nil }
func (f *fakeProbeCore) AcknowledgeUsage()                                    {}
func (f *fakeProbeCore) Presence() []coreadapter.Presence                     { return nil }
func (f *fakeProbeCore) LiveInbounds() bool                                   { return f.live }
func (f *fakeProbeCore) ProbeOutbound(_ context.Context, tag string) (int64, int, error) {
	f.lastTag = tag
	return f.latencyMS, f.statusCode, f.err
}

func TestHandleControlTestOutbound(t *testing.T) {
	results := make(chan map[string]any, 2)
	core := &fakeProbeCore{name: "sing-box", live: true, latencyMS: 42, statusCode: 204}
	rt := &Runtime{
		cores: []coreadapter.Core{core},
		result: func(method string, params any) {
			if method != v2.MethodNodemgtControlResult {
				t.Errorf("unexpected method %q", method)
			}
			m, _ := params.(map[string]any)
			results <- m
		},
	}

	ok := rt.HandleControl(map[string]any{
		"operation_id": "probe-1",
		"kind":         "testOutbound",
		"payload": map[string]any{
			"core":       "sing-box",
			"tag":        "hk-hop",
			"timeout_ms": 5000,
		},
	}, "ev-1")
	if !ok {
		t.Fatal("expected HandleControl to return true")
	}

	select {
	case got := <-results:
		if got["operation_id"] != "probe-1" || got["status"] != "applied" || got["latency_ms"] != int64(42) || got["status_code"] != 204 {
			t.Fatalf("unexpected probe result: %#v", got)
		}
		if core.lastTag != "hk-hop" {
			t.Fatalf("expected tag hk-hop, got %q", core.lastTag)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for probe result")
	}

	core.err = errors.New("dial timeout")
	core.latencyMS = 0
	core.statusCode = 0
	rt.HandleControl(map[string]any{
		"operation_id": "probe-2",
		"kind":         "testOutbound",
		"payload": map[string]any{
			"core": "sing-box",
			"tag":  "hk-hop",
		},
	}, "ev-2")

	select {
	case got := <-results:
		if got["operation_id"] != "probe-2" || got["status"] != "failed" || got["error"] != "dial timeout" {
			t.Fatalf("unexpected failed probe result: %#v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for failed probe result")
	}
}

func TestHandleControlTestOutboundFallsBackToLiveCoreWhenCoreEmpty(t *testing.T) {
	results := make(chan map[string]any, 2)
	stoppedXray := &fakeProbeCore{name: "xray", live: false, err: errors.New("xray core is not running")}
	liveSingBox := &fakeProbeCore{name: "sing-box", live: true, latencyMS: 38, statusCode: 204}
	rt := &Runtime{
		cores: []coreadapter.Core{stoppedXray, liveSingBox},
		result: func(_ string, params any) {
			m, _ := params.(map[string]any)
			results <- m
		},
	}

	rt.HandleControl(map[string]any{
		"operation_id": "probe-empty-core",
		"kind":         "testOutbound",
		"payload": map[string]any{
			"core": "",
			"tag":  "manual-socks",
		},
	}, "ev-empty")

	select {
	case got := <-results:
		if got["status"] != "applied" || got["latency_ms"] != int64(38) || got["status_code"] != 204 {
			t.Fatalf("expected fallback to live sing-box core, got %#v", got)
		}
		if liveSingBox.lastTag != "manual-socks" {
			t.Fatalf("expected sing-box to probe manual-socks, got %q", liveSingBox.lastTag)
		}
		if stoppedXray.lastTag != "" {
			t.Fatalf("expected stopped xray core to be skipped, got %q", stoppedXray.lastTag)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for probe result")
	}

	// When no core is live, report clearly.
	liveSingBox.live = false
	rt.HandleControl(map[string]any{
		"operation_id": "probe-no-live",
		"kind":         "testOutbound",
		"payload": map[string]any{
			"core": "",
			"tag":  "manual-socks",
		},
	}, "ev-none")

	select {
	case got := <-results:
		if got["status"] != "failed" || got["error"] != "no proxy core is running" {
			t.Fatalf("expected no proxy core is running error, got %#v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for no-live probe result")
	}
}

func TestHandleControlRejectsUnknownKindWithoutWipingConfig(t *testing.T) {
	var got map[string]any
	rt := &Runtime{
		result: func(_ string, params any) {
			got, _ = params.(map[string]any)
		},
	}
	rt.HandleControl(map[string]any{
		"operation_id": "op-unknown",
		"kind":         "futureUnknownKind",
		"payload":      map[string]any{"foo": "bar"},
	}, "ev-unknown")
	if got["status"] != "failed" || got["error"] == "" {
		t.Fatalf("expected unknown control kind to fail safely, got %#v", got)
	}
}

func TestProbeOutboundFallsBackWhenPreferredCoreStopped(t *testing.T) {
	stoppedXray := &fakeProbeCore{name: "xray", live: false, err: fmt.Errorf("xray %w", coreadapter.ErrCoreNotRunning)}
	liveSingBox := &fakeProbeCore{name: "sing-box", live: true, latencyMS: 35, statusCode: 204}
	rt := &Runtime{cores: []coreadapter.Core{stoppedXray, liveSingBox}}

	// Manual SS outbound saved with core="xray" on a sing-box-only node should probe via sing-box.
	lat, code, err := rt.probeOutboundAcrossCores(context.Background(), "xray", "manual-ss")
	if err != nil || lat != 35 || code != 204 {
		t.Fatalf("expected fallback to live sing-box, got lat=%d code=%d err=%v", lat, code, err)
	}
	if liveSingBox.lastTag != "manual-ss" {
		t.Fatalf("expected sing-box to probe manual-ss, got %q", liveSingBox.lastTag)
	}

	// Real dial error from live fallback core should be returned instead of "xray core is not running".
	liveSingBox.err = errors.New("dial tcp: i/o timeout")
	liveSingBox.latencyMS = 0
	liveSingBox.statusCode = 0
	_, _, err = rt.probeOutboundAcrossCores(context.Background(), "xray", "manual-ss")
	if err == nil || err.Error() != "dial tcp: i/o timeout" {
		t.Fatalf("expected real dial error from fallback core, got %v", err)
	}

	// Sing-box-only outbound (e.g. hysteria2) not present in live xray should preserve "sing-box core is not running".
	liveXray := &fakeProbeCore{name: "xray", live: true, err: fmt.Errorf("outbound \"hy2-exit\": %w", coreadapter.ErrOutboundNotFound)}
	stoppedSingBox := &fakeProbeCore{name: "sing-box", live: false, err: fmt.Errorf("sing-box %w", coreadapter.ErrCoreNotRunning)}
	rt2 := &Runtime{cores: []coreadapter.Core{liveXray, stoppedSingBox}}
	_, _, err = rt2.probeOutboundAcrossCores(context.Background(), "sing-box", "hy2-exit")
	if err == nil || err.Error() != "sing-box core is not running" {
		t.Fatalf("expected sing-box core is not running error, got %v", err)
	}

	// Both cores live: preferred core missing outbound falls back to the other live core and succeeds.
	liveXrayMissing := &fakeProbeCore{name: "xray", live: true, err: fmt.Errorf("outbound \"hy2-exit\": %w", coreadapter.ErrOutboundNotFound)}
	liveSingBoxOK := &fakeProbeCore{name: "sing-box", live: true, latencyMS: 28, statusCode: 204}
	rt3 := &Runtime{cores: []coreadapter.Core{liveXrayMissing, liveSingBoxOK}}
	lat, code, err = rt3.probeOutboundAcrossCores(context.Background(), "xray", "hy2-exit")
	if err != nil || lat != 28 || code != 204 {
		t.Fatalf("expected fallback when live preferred core misses outbound, got lat=%d code=%d err=%v", lat, code, err)
	}
	if liveSingBoxOK.lastTag != "hy2-exit" {
		t.Fatalf("expected sing-box to probe hy2-exit, got %q", liveSingBoxOK.lastTag)
	}

	// Untyped error containing "outbound ... not found" from a live preferred core must not trigger fallback.
	livePref := &fakeProbeCore{name: "xray", live: true, err: errors.New("outbound dial: remote resource not found")}
	liveOther := &fakeProbeCore{name: "sing-box", live: true, latencyMS: 20, statusCode: 204}
	rt4 := &Runtime{cores: []coreadapter.Core{livePref, liveOther}}
	_, _, err = rt4.probeOutboundAcrossCores(context.Background(), "xray", "manual-ss")
	if err == nil || err.Error() != "outbound dial: remote resource not found" {
		t.Fatalf("expected preferred core error without fallback, got %v", err)
	}
	if liveOther.lastTag != "" {
		t.Fatalf("expected fallback core not to be called, got tag %q", liveOther.lastTag)
	}
}
