package coreadapter

import "testing"

func TestParseUDPProbeAddr(t *testing.T) {
	got, err := ParseUDPProbeAddr("")
	if err != nil || got != "" {
		t.Fatalf("empty = %q %v", got, err)
	}
	got, err = ParseUDPProbeAddr(" 127.0.0.1:3478 ")
	if err != nil || got != "127.0.0.1:3478" {
		t.Fatalf("ipv4 = %q %v", got, err)
	}
	got, err = ParseUDPProbeAddr("[::1]:9")
	if err != nil || got != "[::1]:9" {
		t.Fatalf("ipv6 = %q %v", got, err)
	}
	if _, err := ParseUDPProbeAddr("no-port"); err == nil {
		t.Fatal("missing port should fail")
	}
	if _, err := ParseUDPProbeAddr(":3478"); err == nil {
		t.Fatal("empty host should fail")
	}
	if _, err := ParseUDPProbeAddr("127.0.0.1:0"); err == nil {
		t.Fatal("port 0 should fail")
	}
}

func TestSetUDPProbeRejectsInvalidWithoutClobbering(t *testing.T) {
	prev := UDPProbe()
	t.Cleanup(func() { _ = SetUDPProbe(prev) })
	if err := SetUDPProbe("10.1.2.3:53"); err != nil {
		t.Fatal(err)
	}
	if err := SetUDPProbe("not-host-port"); err == nil {
		t.Fatal("expected error")
	}
	if UDPProbe() != "10.1.2.3:53" {
		t.Fatalf("invalid value clobbered probe to %q", UDPProbe())
	}
	if err := SetUDPProbe(""); err != nil {
		t.Fatal(err)
	}
	if UDPProbe() != "" {
		t.Fatalf("clear = %q", UDPProbe())
	}
}
