package dnsresolver

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestOrderIPsForDialInterleavesFamilies(t *testing.T) {
	ips := []string{"1.1.1.1", "2.2.2.2", "2001:db8::1", "2001:db8::2"}

	v4OnlyPref := orderIPsForDial(ips, "4")
	if v4OnlyPref[0] != "1.1.1.1" || v4OnlyPref[1] != "2.2.2.2" {
		t.Fatalf("prefer 4 order = %v", v4OnlyPref)
	}

	v6OnlyPref := orderIPsForDial(ips, "6")
	if v6OnlyPref[0] != "2001:db8::1" || v6OnlyPref[1] != "2001:db8::2" {
		t.Fatalf("prefer 6 order = %v", v6OnlyPref)
	}

	auto := orderIPsForDial(ips, "")
	if len(auto) != 4 {
		t.Fatalf("auto len = %d, want 4", len(auto))
	}
	firstIsV4 := net.ParseIP(auto[0]).To4() != nil
	secondIsV4 := net.ParseIP(auto[1]).To4() != nil
	if firstIsV4 == secondIsV4 {
		t.Fatalf("expected interleaved address families in auto order, got %v", auto)
	}
}

func TestDialResolvedIPsFallsBackFastToReachableListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// First IP is a non-routable TEST-NET address (simulating silent SYN drop),
	// second IP is the local listener; Happy Eyeballs should connect well within 2s.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := dialResolvedIPs(ctx, "tcp", port, []string{"192.0.2.1", "127.0.0.1"}, 2*time.Second, "4")
	if err != nil {
		t.Fatalf("dialResolvedIPs failed: %v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(start); elapsed > 1800*time.Millisecond {
		t.Fatalf("Happy Eyeballs fallback took too long: %v", elapsed)
	}
}

func TestDialResolvedIPsRejectsUnparseableIPsWithoutPanic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := dialResolvedIPs(ctx, "tcp", "80", []string{"not-an-ip", "also-invalid"}, time.Second, "")
	if conn != nil {
		_ = conn.Close()
		t.Fatal("expected nil conn for invalid IP inputs")
	}
	if err == nil {
		t.Fatal("expected error for invalid IP inputs")
	}
}

func TestPartitionIPsByFamilyTrimsWhitespace(t *testing.T) {
	primary, secondary := partitionIPsByFamily([]string{" 127.0.0.1 ", "\t::1\n", "  not-an-ip  "}, "4")
	if len(primary) != 1 || primary[0] != "127.0.0.1" {
		t.Fatalf("primary = %#v, want [127.0.0.1]", primary)
	}
	if len(secondary) != 1 || secondary[0] != "::1" {
		t.Fatalf("secondary = %#v, want [::1]", secondary)
	}
}

func TestDialResolvedIPsSubTwoSecondTimeoutFallsBackToSecondary(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	// Prefer IPv6 with an unreachable documentation IPv6 primary and reachable IPv4 secondary
	// under a < 2s timeout: primary must only consume half so secondary succeeds.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := dialResolvedIPs(ctx, "tcp", port, []string{" 2001:db8::1 ", " 127.0.0.1 "}, 800*time.Millisecond, "6")
	if err != nil {
		t.Fatalf("dialResolvedIPs sub-2s fallback failed: %v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(start); elapsed > 1200*time.Millisecond {
		t.Fatalf("sub-2s fallback took too long: %v", elapsed)
	}
}

func TestDialResolvedIPsZeroTimeoutMultipleCandidates(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := dialResolvedIPs(ctx, "tcp", port, []string{"192.0.2.1", "127.0.0.1"}, 0, "4")
	if err != nil {
		t.Fatalf("dialResolvedIPs with timeout=0 failed: %v", err)
	}
	_ = conn.Close()
}
