package coreadapter

import (
	"context"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
)

// singBoxContext registers only the inbound/outbound protocols and DNS
// transports actually emitted by Lite-Plus nodemgt. Unused protocols
// (TUN/gVisor, WireGuard, Tor, SSH, Snell, Naive, ShadowTLS, Hysteria v1,
// Bridge, built-in Selector/URLTest groups, Clash API, ACME) are omitted
// to shrink the Agent binary and reduce transitive attack surface.
func singBoxContext(ctx context.Context) context.Context {
	return singBoxContextWithPolicy(ctx, nil)
}

func singBoxContextWithPolicy(ctx context.Context, policy *policyEngine) context.Context {
	var inReg adapter.InboundRegistry = plusInboundRegistry()
	if policy != nil {
		inReg = &guardedInboundRegistry{InboundRegistry: inReg, policy: policy}
	}
	return box.Context(
		ctx,
		inReg,
		plusOutboundRegistry(),
		endpoint.NewRegistry(),
		plusDNSTransportRegistry(),
		service.NewRegistry(),
		certificate.NewRegistry(),
	)
}

func plusInboundRegistry() *inbound.Registry {
	registry := inbound.NewRegistry()
	socks.RegisterInbound(registry)
	http.RegisterInbound(registry)
	mixed.RegisterInbound(registry)
	shadowsocks.RegisterInbound(registry)
	vmess.RegisterInbound(registry)
	trojan.RegisterInbound(registry)
	vless.RegisterInbound(registry)
	anytls.RegisterInbound(registry)
	registerPlusQUICInbounds(registry)
	return registry
}

func plusOutboundRegistry() *outbound.Registry {
	registry := outbound.NewRegistry()
	registerSafeDirect(registry)
	block.RegisterOutbound(registry)
	registerLiteFallback(registry)
	socks.RegisterOutbound(registry)
	http.RegisterOutbound(registry)
	shadowsocks.RegisterOutbound(registry)
	vmess.RegisterOutbound(registry)
	trojan.RegisterOutbound(registry)
	vless.RegisterOutbound(registry)
	anytls.RegisterOutbound(registry)
	registerPlusQUICOutbounds(registry)
	return registry
}

func plusDNSTransportRegistry() *dns.TransportRegistry {
	registry := dns.NewTransportRegistry()
	registerLocalDNS(registry)
	return registry
}
