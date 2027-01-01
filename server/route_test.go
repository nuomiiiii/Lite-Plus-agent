package server

import (
	"net"
	"strings"
	"testing"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func TestResolveRouteTargetLiteralAddress(t *testing.T) {
	ip, err := resolveRouteTarget("1.1.1.1", 4)
	if err != nil || ip.String() != "1.1.1.1" {
		t.Fatalf("resolve IPv4 literal = %v, %v", ip, err)
	}
	if _, err := resolveRouteTarget("1.1.1.1", 6); err == nil {
		t.Fatal("IPv4 literal unexpectedly accepted for IPv6 task")
	}
	ip6, err := resolveRouteTarget("[2606:4700:4700::1111]:443", 6)
	if err != nil || ip6.String() != "2606:4700:4700::1111" {
		t.Fatalf("resolve IPv6 literal = %v, %v", ip6, err)
	}
}

func TestRouteTargetReachedIPMatchesHopIP(t *testing.T) {
	hops := []v2.RouteHop{
		{IP: "192.0.2.1"},
		{IP: "1.1.1.1"},
	}
	if !routeTargetReachedIP(hops, net.ParseIP("1.1.1.1")) {
		t.Fatal("expected target reached")
	}
	if routeTargetReachedIP(hops, net.ParseIP("8.8.8.8")) {
		t.Fatal("did not expect target reached")
	}
	if routeTargetReachedIP([]v2.RouteHop{{IP: "1.1.1.1", Timeout: true}}, net.ParseIP("1.1.1.1")) {
		t.Fatal("timeout hop should not count as reached")
	}
	if routeTargetReachedIP(hops, nil) {
		t.Fatal("nil destination should not count as reached")
	}
}

func TestRunRouteProbeConvertsPanicsToErrors(t *testing.T) {
	previous := routeProbeImplementation
	routeProbeImplementation = func(string, int, int) ([]v2.RouteHop, error) {
		panic("probe panic")
	}
	t.Cleanup(func() { routeProbeImplementation = previous })

	_, err := runRouteProbe("1.1.1.1", 4, 1)
	if err == nil || !strings.Contains(err.Error(), "probe panic") {
		t.Fatalf("runRouteProbe() error = %v, want recovered panic", err)
	}
}
