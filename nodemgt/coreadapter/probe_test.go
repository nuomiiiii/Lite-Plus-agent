package coreadapter

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func probeFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestSingBoxProbeOutbound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	prev := chainProbeURL
	chainProbeURL = srv.URL + "/generate_204"
	defer func() { chainProbeURL = prev }()

	c := newSingBoxCore()
	if _, _, err := c.ProbeOutbound(context.Background(), "direct"); err == nil {
		t.Fatal("expected error when sing-box core is stopped")
	}

	c.StageUsers([]UserSpec{{ID: "u1", UUID: "alice", Password: "pw"}})
	c.SetForwarding([]OutboundSpec{
		{ID: "ob-direct", Name: "my-direct", Protocol: "direct", Enabled: true},
		{ID: "ob-block", Name: "my-block", Protocol: "block", Enabled: true},
	}, nil)
	in := InboundSpec{
		ID:       "in-probe-sb",
		Core:     "sing-box",
		Listen:   "127.0.0.1",
		Port:     probeFreeTCPPort(t),
		Protocol: "socks",
	}
	if err := c.Start(context.Background(), []InboundSpec{in}); err != nil {
		t.Fatalf("start sing-box: %v", err)
	}
	defer c.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	lat, code, err := c.ProbeOutbound(ctx, "my-direct")
	if err != nil {
		t.Fatalf("probe my-direct failed: %v", err)
	}
	if code != http.StatusNoContent || lat < 1 {
		t.Fatalf("unexpected probe result: lat=%d code=%d", lat, code)
	}

	if _, _, err := c.ProbeOutbound(ctx, "my-block"); err == nil || !strings.Contains(err.Error(), "block") {
		t.Fatalf("expected block outbound error, got %v", err)
	}

	if _, _, err := c.ProbeOutbound(ctx, "non-existent"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got %v", err)
	}
}

func TestXrayProbeOutbound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	prev := chainProbeURL
	chainProbeURL = srv.URL + "/generate_204"
	defer func() { chainProbeURL = prev }()

	c := newXrayCore()
	if _, _, err := c.ProbeOutbound(context.Background(), "direct"); err == nil {
		t.Fatal("expected error when xray core is stopped")
	}

	c.StageUsers([]UserSpec{{ID: "u1", UUID: "alice", Password: "pw"}})
	c.SetForwarding([]OutboundSpec{
		{ID: "ob-direct", Name: "my-freedom", Protocol: "freedom", Enabled: true},
		{ID: "ob-block", Name: "my-blackhole", Protocol: "blackhole", Enabled: true},
	}, nil)
	in := InboundSpec{
		ID:       "in-probe-xray",
		Core:     "xray",
		Listen:   "127.0.0.1",
		Port:     probeFreeTCPPort(t),
		Protocol: "socks",
	}
	if err := c.Start(context.Background(), []InboundSpec{in}); err != nil {
		t.Fatalf("start xray: %v", err)
	}
	defer c.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	lat, code, err := c.ProbeOutbound(ctx, "my-freedom")
	if err != nil {
		t.Fatalf("probe my-freedom failed: %v", err)
	}
	if code != http.StatusNoContent || lat < 1 {
		t.Fatalf("unexpected probe result: lat=%d code=%d", lat, code)
	}

	blackholeStart := time.Now()
	if _, _, err := c.ProbeOutbound(ctx, "my-blackhole"); err == nil || !strings.Contains(err.Error(), "blackhole") {
		t.Fatalf("expected immediate blackhole outbound error, got %v", err)
	}
	if elapsed := time.Since(blackholeStart); elapsed > time.Second {
		t.Fatalf("expected blackhole probe to fail immediately, took %v", elapsed)
	}

	if _, _, err := c.ProbeOutbound(ctx, "non-existent"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got %v", err)
	}
}
