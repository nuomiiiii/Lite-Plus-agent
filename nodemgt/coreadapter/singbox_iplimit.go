package coreadapter

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type guardedInboundRegistry struct {
	adapter.InboundRegistry
	policy *policyEngine
}

func (r *guardedInboundRegistry) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, inboundType string, options any) (adapter.Inbound, error) {
	if r.policy != nil && router != nil {
		router = &guardedRouter{Router: router, policy: r.policy}
	}
	return r.InboundRegistry.Create(ctx, router, logger, tag, inboundType, options)
}

type guardedRouter struct {
	adapter.Router
	policy *policyEngine
}

func (r *guardedRouter) holdPreRoute(metadata adapter.InboundContext, closer io.Closer) (func(), bool) {
	if isBlockedSocksaddr(metadata.Destination) {
		return nil, false
	}
	if r.policy == nil {
		return nil, true
	}
	if strings.HasPrefix(metadata.Inbound, "nodemgt-core-") || r.policy.isLoopUser(metadata.User) {
		return nil, true
	}
	userID := r.policy.mapStatNameForInbound(metadata.Inbound, metadata.User)
	if userID != "" && r.policy.userBlockedForInbound(userID, metadata.Inbound) {
		return nil, false
	}
	if r.policy.skipCoreIPTag(metadata.Inbound) || userID == "" {
		return nil, true
	}
	ip := ""
	if metadata.Source.Addr.IsValid() {
		ip = metadata.Source.Addr.String()
	}
	releaseIP, ok := r.policy.acquireIP(userID, ip, r.policy.ipLimit(userID))
	if !ok {
		return nil, false
	}
	untrackSess := r.policy.sess.Track(userID, closer)
	untrackCore := r.policy.trackCoreConn(userID, closer)
	var once sync.Once
	return func() {
		once.Do(func() {
			if releaseIP != nil {
				releaseIP()
			}
			untrackSess()
			untrackCore()
		})
	}, true
}

func (r *guardedRouter) RouteConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	wrapped := &ipLimitConn{Conn: conn}
	release, ok := r.holdPreRoute(metadata, wrapped)
	if !ok {
		_ = conn.Close()
		return E.New("user denied")
	}
	if release != nil {
		wrapped.setRelease(release)
		defer wrapped.fireRelease()
		conn = wrapped
	}
	return r.Router.RouteConnection(ctx, conn, metadata)
}

func (r *guardedRouter) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	wrapped := &ipLimitPacketConn{PacketConn: conn}
	release, ok := r.holdPreRoute(metadata, wrapped)
	if !ok {
		_ = conn.Close()
		return E.New("user denied")
	}
	wrapped.setRelease(release)
	if release != nil {
		defer wrapped.fireRelease()
	}
	return r.Router.RoutePacketConnection(ctx, wrapped, metadata)
}

func (r *guardedRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	wrapped := &ipLimitConn{Conn: conn}
	release, ok := r.holdPreRoute(metadata, wrapped)
	if !ok {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("user denied"))
		return
	}
	if release != nil {
		wrapped.setRelease(release)
		conn = wrapped
		origClose := onClose
		onClose = func(it error) {
			wrapped.fireRelease()
			if origClose != nil {
				origClose(it)
			}
		}
	}
	r.Router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (r *guardedRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	wrapped := &ipLimitPacketConn{PacketConn: conn}
	release, ok := r.holdPreRoute(metadata, wrapped)
	if !ok {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("user denied"))
		return
	}
	wrapped.setRelease(release)
	if release != nil {
		origClose := onClose
		onClose = func(it error) {
			wrapped.fireRelease()
			if origClose != nil {
				origClose(it)
			}
		}
	}
	r.Router.RoutePacketConnectionEx(ctx, wrapped, metadata, onClose)
}

var (
	_ common.WithUpstream = (*ipLimitConn)(nil)
	_ common.WithUpstream = (*ipLimitPacketConn)(nil)
)

type ipLimitTracker struct {
	policy *policyEngine
}

func newIPLimitTracker(policy *policyEngine) *ipLimitTracker {
	return &ipLimitTracker{policy: policy}
}

func isBlockedSocksaddr(dest M.Socksaddr) bool {
	port := int(dest.Port)
	if dest.IsIP() {
		dstIP := net.IP(dest.Addr.AsSlice())
		return isBlockedIMDSIP(dstIP) || isAgentInternalLoopback(dstIP, port)
	}
	if dest.IsDomain() {
		return isBlockedDestHostPort(dest.Fqdn, port)
	}
	return false
}

func (t *ipLimitTracker) postRouteAllowed(metadata adapter.InboundContext) bool {
	if isBlockedSocksaddr(metadata.Destination) {
		return false
	}
	dstPort := int(metadata.Destination.Port)
	for _, addr := range metadata.DestinationAddresses {
		if !addr.IsValid() {
			continue
		}
		dstIP := net.IP(addr.AsSlice())
		if isBlockedIMDSIP(dstIP) || isAgentInternalLoopback(dstIP, dstPort) {
			return false
		}
	}
	if t.policy == nil || strings.HasPrefix(metadata.Inbound, "nodemgt-core-") || t.policy.isLoopUser(metadata.User) {
		return true
	}
	if userID := t.policy.mapStatNameForInbound(metadata.Inbound, metadata.User); userID != "" && t.policy.userBlockedForInbound(userID, metadata.Inbound) {
		return false
	}
	return true
}

func (t *ipLimitTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	if !t.postRouteAllowed(metadata) {
		_ = conn.Close()
		return deniedConn{Conn: conn}
	}
	return conn
}

func (t *ipLimitTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	if !t.postRouteAllowed(metadata) {
		_ = conn.Close()
		return deniedPacketConn{PacketConn: conn}
	}
	return conn
}

func (t *ipLimitTracker) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	return nil
}

type ipCloseState struct {
	mu      sync.Mutex
	closed  bool
	hooks   []func()
	once    sync.Once
	release func()
}

func (s *ipCloseState) setRelease(fn func()) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.release = fn
	closed := s.closed
	s.mu.Unlock()
	if closed {
		s.once.Do(fn)
	}
}

func (s *ipCloseState) addCloseHook(fn func()) bool {
	if fn == nil {
		return false
	}
	s.mu.Lock()
	if s.release == nil {
		s.mu.Unlock()
		return false
	}
	if s.closed {
		s.mu.Unlock()
		fn()
		return true
	}
	s.hooks = append(s.hooks, fn)
	s.mu.Unlock()
	return true
}

func (s *ipCloseState) fireRelease() {
	s.mu.Lock()
	s.closed = true
	hooks := s.hooks
	s.hooks = nil
	rel := s.release
	s.mu.Unlock()
	for _, fn := range hooks {
		fn()
	}
	if rel != nil {
		s.once.Do(rel)
	}
}

type ipLimitConn struct {
	net.Conn
	ipCloseState
}

func (c *ipLimitConn) Close() error {
	c.fireRelease()
	return c.Conn.Close()
}

func (c *ipLimitConn) Upstream() any {
	return c.Conn
}

func (c *ipLimitConn) ReaderReplaceable() bool { return true }
func (c *ipLimitConn) WriterReplaceable() bool { return true }

type ipLimitPacketConn struct {
	N.PacketConn
	ipCloseState
}

func (c *ipLimitPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return dest, err
	}
	if isBlockedSocksaddr(dest) {
		return M.Socksaddr{}, net.ErrClosed
	}
	return dest, nil
}

func (c *ipLimitPacketConn) Close() error {
	c.fireRelease()
	return c.PacketConn.Close()
}

func (c *ipLimitPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *ipLimitPacketConn) ReaderReplaceable() bool { return false }
func (c *ipLimitPacketConn) WriterReplaceable() bool { return true }

type deniedConn struct {
	net.Conn
}

func (deniedConn) Read([]byte) (int, error)  { return 0, net.ErrClosed }
func (deniedConn) Write([]byte) (int, error) { return 0, net.ErrClosed }

type deniedPacketConn struct {
	N.PacketConn
}

func (deniedPacketConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, net.ErrClosed
}

func (deniedPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	if buffer != nil {
		buffer.Release()
	}
	return net.ErrClosed
}
