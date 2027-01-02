package coreadapter

import (
	"context"
	"io"
	"math"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// quotaTracker charges core-owned sing-box inbounds that have no policy front
// or SOCKS exit hop. It uses sing's CounterConn so copy/splice still runs and
// still reports bytes. IP limiting stays on ipLimitTracker.
type quotaTracker struct {
	policy *policyEngine
}

func newQuotaTracker(policy *policyEngine) *quotaTracker {
	return &quotaTracker{policy: policy}
}

func (t *quotaTracker) bindCloseTracking(userID string, raw any, closer io.Closer, state *quotaCloseState) {
	for cur := raw; cur != nil; {
		if tracked, ok := cur.(interface{ addCloseHook(func()) bool }); ok && tracked.addCloseHook(state.signalStop) {
			return
		}
		up, ok := cur.(common.WithUpstream)
		if !ok {
			break
		}
		next := up.Upstream()
		if next == cur {
			break
		}
		cur = next
	}
	untrackCore := t.policy.trackCoreConn(userID, closer)
	untrackSess := t.policy.sess.Track(userID, closer)
	state.setUntrack(func() {
		untrackCore()
		untrackSess()
	})
}

func (t *quotaTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	if _, denied := conn.(deniedConn); denied {
		return conn
	}
	userID := t.meterUser(metadata)
	if userID == "" || conn == nil {
		return conn
	}
	stop := make(chan struct{})
	wc := &quotaCloseConn{quotaCloseState: quotaCloseState{stop: stop}}
	upCount := quotaCount(t.policy, userID, trafficDirUp, wc, stop)
	downCount := quotaCount(t.policy, userID, trafficDirDown, wc, stop)
	wc.Conn = bufio.NewCounterConn(conn, []N.CountFunc{upCount}, []N.CountFunc{downCount})
	t.bindCloseTracking(userID, conn, wc, &wc.quotaCloseState)
	return wc
}

func (t *quotaTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	if _, denied := conn.(deniedPacketConn); denied {
		return conn
	}
	userID := t.meterUser(metadata)
	if userID == "" || conn == nil {
		return conn
	}
	stop := make(chan struct{})
	wc := &quotaClosePacketConn{quotaCloseState: quotaCloseState{stop: stop}}
	upCount := quotaCount(t.policy, userID, trafficDirUp, wc, stop)
	downCount := quotaCount(t.policy, userID, trafficDirDown, wc, stop)
	wc.PacketConn = bufio.NewCounterPacketConn(conn, []N.CountFunc{upCount}, []N.CountFunc{downCount})
	t.bindCloseTracking(userID, conn, wc, &wc.quotaCloseState)
	return wc
}

func (t *quotaTracker) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	return nil
}

func (t *quotaTracker) meterUser(metadata adapter.InboundContext) string {
	if t.policy == nil || !t.policy.meterCoreTag(metadata.Inbound) {
		return ""
	}
	return t.policy.knownUserIDForInbound(metadata.Inbound, metadata.User)
}

func quotaCount(policy *policyEngine, userID string, dir trafficDir, closer io.Closer, stop <-chan struct{}) N.CountFunc {
	var once sync.Once
	return func(n int64) {
		if n <= 0 || policy == nil {
			return
		}
		if n > int64(math.MaxInt) {
			n = int64(math.MaxInt)
		}
		if !policy.accountLinkBytesDirContext(userID, int(n), dir, stop) {
			once.Do(func() {
				if closer != nil {
					_ = closer.Close()
				}
			})
		}
	}
}

type quotaCloseState struct {
	stop     chan struct{}
	stopOnce sync.Once
	mu       sync.Mutex
	closed   bool
	untrack  func()
}

func (s *quotaCloseState) signalStop() {
	s.stopOnce.Do(func() {
		if s.stop != nil {
			close(s.stop)
		}
	})
}

func (s *quotaCloseState) setUntrack(fn func()) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if fn != nil {
			fn()
		}
		return
	}
	s.untrack = fn
	s.mu.Unlock()
}

func (s *quotaCloseState) closeState() {
	s.signalStop()
	s.mu.Lock()
	s.closed = true
	untrack := s.untrack
	s.untrack = nil
	s.mu.Unlock()
	if untrack != nil {
		untrack()
	}
}

type quotaCloseConn struct {
	net.Conn
	quotaCloseState
}

func (c *quotaCloseConn) Close() error {
	c.closeState()
	return c.Conn.Close()
}

func (c *quotaCloseConn) Upstream() any {
	return c.Conn
}

func (c *quotaCloseConn) ReaderReplaceable() bool { return true }
func (c *quotaCloseConn) WriterReplaceable() bool { return true }

func (c *quotaCloseConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if counter, ok := c.Conn.(N.ReadCounter); ok {
		return counter.UnwrapReader()
	}
	return c.Conn, nil
}

func (c *quotaCloseConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if counter, ok := c.Conn.(N.WriteCounter); ok {
		return counter.UnwrapWriter()
	}
	return c.Conn, nil
}

type quotaClosePacketConn struct {
	N.PacketConn
	quotaCloseState
}

func (c *quotaClosePacketConn) Close() error {
	c.closeState()
	return c.PacketConn.Close()
}

func (c *quotaClosePacketConn) Upstream() any {
	return c.PacketConn
}

func (c *quotaClosePacketConn) ReaderReplaceable() bool { return true }
func (c *quotaClosePacketConn) WriterReplaceable() bool { return true }

func (c *quotaClosePacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if counter, ok := c.PacketConn.(N.PacketReadCounter); ok {
		return counter.UnwrapPacketReader()
	}
	return c.PacketConn, nil
}

func (c *quotaClosePacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if counter, ok := c.PacketConn.(N.PacketWriteCounter); ok {
		return counter.UnwrapPacketWriter()
	}
	return c.PacketConn, nil
}
