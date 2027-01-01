package coreadapter

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func registerSafeDirect(registry *outbound.Registry) {
	outbound.Register[option.DirectOutboundOptions](registry, C.TypeDirect, newSafeDirectOutbound)
}

var (
	_ N.ParallelDialer                 = (*safeDirectOutbound)(nil)
	_ dialer.ParallelNetworkDialer     = (*safeDirectOutbound)(nil)
	_ dialer.PacketDialerWithDestination = (*safeDirectOutbound)(nil)
	_ dialer.DirectDialer              = (*safeDirectOutbound)(nil)
	_ adapter.FlowOutbound             = (*safeDirectOutbound)(nil)
	_ adapter.InterfaceUpdateListener  = (*safeDirectOutbound)(nil)
)

// safeDirectOutbound wraps sing-box's built-in direct outbound so every direct
// TCP/UDP dial (including custom direct outbounds, lite-fallback -> direct
// fallbacks, and multi-destination full-cone UDP sessions) resolves domains
// via sing-box's configured DNS strategy before connecting and blocks cloud
// IMDS CIDRs and all live Agent internal loopback ports across both cores
// without forcing global DNS on transit hops.
type safeDirectOutbound struct {
	*direct.Outbound
	dnsRouter    adapter.DNSRouter
	queryOptions adapter.DNSQueryOptions
}

func newSafeDirectOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DirectOutboundOptions) (adapter.Outbound, error) {
	inner, err := direct.NewOutbound(ctx, router, logger, tag, options)
	if err != nil {
		return nil, err
	}
	dir, ok := inner.(*direct.Outbound)
	if !ok {
		return inner, nil
	}
	queryOptions, _ := dialer.NewDNSQueryOptions(ctx, options.DomainResolver, false)
	//nolint:staticcheck
	if options.DomainStrategy != option.DomainStrategy(C.DomainStrategyAsIS) &&
		(options.DomainResolver == nil || options.DomainResolver.Server == "" || options.DomainResolver.Strategy == option.DomainStrategy(C.DomainStrategyAsIS)) {
		//nolint:staticcheck
		queryOptions.Strategy = C.DomainStrategy(options.DomainStrategy)
	}
	return &safeDirectOutbound{
		Outbound:     dir,
		dnsRouter:    service.FromContext[adapter.DNSRouter](ctx),
		queryOptions: queryOptions,
	}, nil
}

func isBlockedNetipAddrs(addrs []netip.Addr, port int) bool {
	for _, addr := range addrs {
		if !addr.IsValid() {
			continue
		}
		ip := net.IP(addr.Unmap().AsSlice())
		if isBlockedIMDSIP(ip) || isAgentInternalLoopback(ip, port) {
			return true
		}
	}
	return false
}

func (s *safeDirectOutbound) resolveSafeAddrs(ctx context.Context, dest M.Socksaddr) ([]netip.Addr, error) {
	if isBlockedSocksaddr(dest) {
		return nil, E.New("destination blocked")
	}
	if !dest.IsDomain() {
		return nil, nil
	}
	var (
		addrs []netip.Addr
		err   error
	)
	if s.dnsRouter != nil {
		addrs, err = s.dnsRouter.Lookup(ctx, dest.Fqdn, s.queryOptions)
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", dest.Fqdn)
	}
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, E.New("no address for ", dest.Fqdn)
	}
	if isBlockedNetipAddrs(addrs, int(dest.Port)) {
		return nil, E.New("resolved destination blocked")
	}
	return addrs, nil
}

func (s *safeDirectOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if isBlockedSocksaddr(destination) {
		return nil, E.New("destination blocked")
	}
	if destination.IsDomain() {
		addrs, err := s.resolveSafeAddrs(ctx, destination)
		if err != nil {
			return nil, err
		}
		return s.Outbound.DialParallel(ctx, network, destination, addrs)
	}
	return s.Outbound.DialContext(ctx, network, destination)
}

func (s *safeDirectOutbound) DialParallel(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr) (net.Conn, error) {
	if isBlockedSocksaddr(destination) || isBlockedNetipAddrs(destinationAddresses, int(destination.Port)) {
		return nil, E.New("destination blocked")
	}
	if len(destinationAddresses) == 0 && destination.IsDomain() {
		addrs, err := s.resolveSafeAddrs(ctx, destination)
		if err != nil {
			return nil, err
		}
		destinationAddresses = addrs
	}
	return s.Outbound.DialParallel(ctx, network, destination, destinationAddresses)
}

func (s *safeDirectOutbound) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, networkStrategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	if isBlockedSocksaddr(destination) || isBlockedNetipAddrs(destinationAddresses, int(destination.Port)) {
		return nil, E.New("destination blocked")
	}
	if len(destinationAddresses) == 0 && destination.IsDomain() {
		addrs, err := s.resolveSafeAddrs(ctx, destination)
		if err != nil {
			return nil, err
		}
		destinationAddresses = addrs
	}
	return s.Outbound.DialParallelNetwork(ctx, network, destination, destinationAddresses, networkStrategy, fallbackDelay)
}

func (s *safeDirectOutbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if isBlockedSocksaddr(destination) {
		return nil, netip.Addr{}, E.New("destination blocked")
	}
	if destination.IsDomain() {
		addrs, err := s.resolveSafeAddrs(ctx, destination)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		pc, addr, err := s.Outbound.ListenSerialNetworkPacket(ctx, destination, addrs, nil)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return &safePacketConn{PacketConn: pc}, addr, nil
	}
	pc, err := s.Outbound.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return &safePacketConn{PacketConn: pc}, destination.Addr, nil
}

func (s *safeDirectOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if isBlockedSocksaddr(destination) {
		return nil, E.New("destination blocked")
	}
	if destination.IsDomain() {
		addrs, err := s.resolveSafeAddrs(ctx, destination)
		if err != nil {
			return nil, err
		}
		pc, addr, err := s.Outbound.ListenSerialNetworkPacket(ctx, destination, addrs, nil)
		if err != nil {
			return nil, err
		}
		return bufio.NewNATPacketConn(bufio.NewPacketConn(&safePacketConn{PacketConn: pc}), M.SocksaddrFrom(addr, destination.Port), destination), nil
	}
	pc, err := s.Outbound.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &safePacketConn{PacketConn: pc}, nil
}

func (s *safeDirectOutbound) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, networkStrategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	if isBlockedSocksaddr(destination) || isBlockedNetipAddrs(destinationAddresses, int(destination.Port)) {
		return nil, netip.Addr{}, E.New("destination blocked")
	}
	if len(destinationAddresses) == 0 && destination.IsDomain() {
		addrs, err := s.resolveSafeAddrs(ctx, destination)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		destinationAddresses = addrs
	}
	pc, addr, err := s.Outbound.ListenSerialNetworkPacket(ctx, destination, destinationAddresses, networkStrategy)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return &safePacketConn{PacketConn: pc}, addr, nil
}

// registerLocalDNS wraps sing-box's built-in local DNS transport so RFC 6761
// "localhost" resolves to loopback without external UDP DNS even when the OS
// hosts file omits localhost (e.g. default Windows hosts), while keeping a
// single DNS transport so sing-box v1.14.x dual mode needs no extra resolver.
func registerLocalDNS(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.LocalDNSServerOptions](registry, C.DNSTypeLocal, newLocalDNSWithLocalhost)
}

type localDNSWithLocalhost struct {
	*local.Transport
}

func newLocalDNSWithLocalhost(ctx context.Context, logger log.ContextLogger, tag string, options option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
	inner, err := local.NewTransport(ctx, logger, tag, options)
	if err != nil {
		return nil, err
	}
	lt, ok := inner.(*local.Transport)
	if !ok {
		return inner, nil
	}
	return &localDNSWithLocalhost{Transport: lt}, nil
}

var localhostAddrs = []netip.Addr{
	netip.AddrFrom4([4]byte{127, 0, 0, 1}),
	netip.IPv6Loopback(),
}

func (t *localDNSWithLocalhost) PreferredDomain(domain string) bool {
	if strings.EqualFold(strings.TrimSuffix(domain, "."), "localhost") {
		return true
	}
	return t.Transport.PreferredDomain(domain)
}

func localhostDNSReply(message *mDNS.Msg) *mDNS.Msg {
	if message == nil || len(message.Question) == 0 {
		return nil
	}
	q := message.Question[0]
	if !strings.EqualFold(strings.TrimSuffix(q.Name, "."), "localhost") {
		return nil
	}
	if q.Qtype != mDNS.TypeA && q.Qtype != mDNS.TypeAAAA {
		return dns.FixedResponseStatus(message, mDNS.RcodeSuccess)
	}
	return dns.FixedResponse(message.Id, q, localhostAddrs, C.DefaultDNSTTL)
}

func (t *localDNSWithLocalhost) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if resp := localhostDNSReply(message); resp != nil {
		return resp, nil
	}
	return t.Transport.Exchange(ctx, message)
}

func (t *localDNSWithLocalhost) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	if resp := localhostDNSReply(message); resp != nil {
		callback(resp, nil)
		return
	}
	t.Transport.ExchangeAsync(ctx, message, callback)
}
