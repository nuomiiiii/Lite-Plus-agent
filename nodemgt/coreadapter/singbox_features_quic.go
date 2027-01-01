//go:build with_quic

package coreadapter

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/tuic"
)

func registerPlusQUICInbounds(registry *inbound.Registry) {
	tuic.RegisterInbound(registry)
	hysteria2.RegisterInbound(registry)
}

func registerPlusQUICOutbounds(registry *outbound.Registry) {
	tuic.RegisterOutbound(registry)
	hysteria2.RegisterOutbound(registry)
}
