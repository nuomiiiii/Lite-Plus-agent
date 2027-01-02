package coreadapter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type ipLimitDispatcher struct {
	routing.Dispatcher
	policy *policyEngine
}

type xrayLinkSession struct {
	stop      chan struct{}
	stopOnce  sync.Once
	mu        sync.Mutex
	finished  bool
	stopAfter func() bool
	untrack   func()
	readers   []buf.Reader
	writers   []buf.Writer
	conn      io.Closer
	remDirs   atomic.Int32
}

func newXrayLinkSession(conn io.Closer, readers []buf.Reader, writers []buf.Writer, dirs int32) *xrayLinkSession {
	ls := &xrayLinkSession{
		stop:    make(chan struct{}),
		readers: readers,
		writers: writers,
		conn:    conn,
	}
	ls.remDirs.Store(dirs)
	return ls
}

func (ls *xrayLinkSession) closeStop() {
	if ls == nil {
		return
	}
	ls.stopOnce.Do(func() {
		close(ls.stop)
	})
}

func (ls *xrayLinkSession) dirDone() {
	if ls == nil {
		return
	}
	if ls.remDirs.Add(-1) <= 0 {
		ls.finish()
	}
}

func (ls *xrayLinkSession) setCleanup(untrack func(), stopAfter func() bool) {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	if ls.finished {
		ls.mu.Unlock()
		if stopAfter != nil {
			stopAfter()
		}
		if untrack != nil {
			untrack()
		}
		return
	}
	ls.untrack = untrack
	ls.stopAfter = stopAfter
	ls.mu.Unlock()
}

func (ls *xrayLinkSession) finish() {
	if ls == nil {
		return
	}
	ls.closeStop()
	ls.mu.Lock()
	if ls.finished {
		ls.mu.Unlock()
		return
	}
	ls.finished = true
	stopAfter := ls.stopAfter
	untrack := ls.untrack
	ls.stopAfter = nil
	ls.untrack = nil
	ls.mu.Unlock()
	if stopAfter != nil {
		stopAfter()
	}
	if untrack != nil {
		untrack()
	}
}

func (ls *xrayLinkSession) Close() error {
	if ls == nil {
		return nil
	}
	ls.finish()
	for _, w := range ls.writers {
		common.Close(w)
		common.Interrupt(w)
	}
	for _, r := range ls.readers {
		common.Interrupt(r)
	}
	if ls.conn != nil {
		_ = ls.conn.Close()
	}
	return nil
}

func (d *ipLimitDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*transport.Link, error) {
	if xrayDestBlocked(dest) {
		return nil, fmt.Errorf("destination blocked")
	}
	release, ok := d.hold(ctx)
	if !ok {
		return nil, fmt.Errorf("user denied")
	}
	inLink, outLink := newDispatcherLinks(ctx)
	rawOutReader := outLink.Reader
	rawOutWriter := outLink.Writer
	ls := d.trackAndMeterLinks(ctx, inLink, outLink)
	preDispatchReader := outLink.Reader
	stopCancel := context.AfterFunc(ctx, func() {
		common.Close(inLink.Writer)
		common.Interrupt(rawOutReader)
		common.Close(rawOutWriter)
		common.Interrupt(inLink.Reader)
	})
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				stopCancel()
				common.Close(inLink.Writer)
				common.Interrupt(rawOutReader)
				common.Close(rawOutWriter)
				common.Interrupt(inLink.Reader)
				if ls != nil {
					_ = ls.Close()
				}
				if release != nil {
					release()
				}
			}
		}()
		err := d.Dispatcher.DispatchLink(ctx, dest, outLink)
		stopCancel()
		// DefaultDispatcher.DispatchLink wraps outLink.Reader (either in
		// *buf.TimeoutWrapperReader or in sniffing's *cachedReader, neither of
		// which implements common.Interruptible), so outbound Handler.Dispatch's
		// trailing common.Interrupt(link.Reader) is a no-op. Comparing against
		// preDispatchReader covers both sniffing-off and sniffing-on paths.
		wrappedByDefault := outLink.Reader != preDispatchReader
		if err != nil || wrappedByDefault {
			common.Close(inLink.Writer)
			common.Interrupt(rawOutReader)
		}
		if err != nil {
			common.Close(rawOutWriter)
			common.Interrupt(inLink.Reader)
			if ls != nil {
				_ = ls.Close()
			}
			if release != nil {
				release()
			}
			return
		}
		if wrappedByDefault {
			common.Close(rawOutWriter)
			if ls != nil {
				ls.finish()
			}
			if release != nil {
				release()
			}
		}
	}()
	return inLink, nil
}

func xrayDestBlocked(dest xnet.Destination) bool {
	if dest.Address == nil {
		return false
	}
	port := int(dest.Port)
	switch dest.Address.Family() {
	case xnet.AddressFamilyIPv4, xnet.AddressFamilyIPv6:
		ip := dest.Address.IP()
		return isBlockedIMDSIP(ip) || isAgentInternalLoopback(ip, port)
	case xnet.AddressFamilyDomain:
		return isBlockedDestHostPort(dest.Address.Domain(), port)
	default:
		return false
	}
}

func (d *ipLimitDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) (err error) {
	if xrayDestBlocked(dest) {
		if link != nil {
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
		}
		return fmt.Errorf("destination blocked")
	}
	release, ok := d.hold(ctx)
	if !ok {
		if link != nil {
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
		}
		return fmt.Errorf("user denied")
	}
	var rawReader buf.Reader
	var rawWriter buf.Writer
	if link != nil {
		rawReader = link.Reader
		rawWriter = link.Writer
	}
	ls := d.trackAndMeterLink(ctx, link)
	var preDispatchReader buf.Reader
	if link != nil {
		preDispatchReader = link.Reader
	}
	stopCancel := context.AfterFunc(ctx, func() {
		common.Interrupt(rawReader)
		common.Close(rawWriter)
	})
	defer func() {
		if rec := recover(); rec != nil {
			stopCancel()
			if link != nil {
				common.Interrupt(rawReader)
				common.Close(rawWriter)
			}
			if ls != nil {
				_ = ls.Close()
			}
			if release != nil {
				release()
			}
			err = fmt.Errorf("dispatch panic: %v", rec)
		}
	}()
	err = d.Dispatcher.DispatchLink(ctx, dest, link)
	stopCancel()
	wrappedByDefault := false
	if link != nil {
		wrappedByDefault = link.Reader != preDispatchReader
		if err != nil || wrappedByDefault {
			common.Interrupt(rawReader)
			common.Close(rawWriter)
		}
	}
	if err != nil {
		if ls != nil {
			_ = ls.Close()
		}
		if release != nil {
			release()
		}
		return err
	}
	if wrappedByDefault {
		if ls != nil {
			ls.finish()
		}
		if release != nil {
			release()
		}
	}
	return nil
}

func newDispatcherLinks(ctx context.Context) (*transport.Link, *transport.Link) {
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)
	return &transport.Link{Reader: downlinkReader, Writer: uplinkWriter},
		&transport.Link{Reader: uplinkReader, Writer: downlinkWriter}
}

func (d *ipLimitDispatcher) resolveSessionUser(ctx context.Context) (userID string, meter bool, conn io.Closer) {
	if d.policy == nil {
		return "", false, nil
	}
	in := session.InboundFromContext(ctx)
	if in == nil || in.User == nil || in.User.Email == "" {
		return "", false, nil
	}
	if strings.HasPrefix(in.Tag, "nodemgt-core-") || d.policy.isLoopUser(in.User.Email) {
		return "", false, nil
	}
	userID = d.policy.mapStatNameForInbound(in.Tag, in.User.Email)
	if userID == "" {
		return "", false, nil
	}
	meter = d.policy.meterCoreTag(in.Tag)
	if meter {
		in.CanSpliceCopy = 3
		for _, out := range session.OutboundsFromContext(ctx) {
			if out != nil {
				out.CanSpliceCopy = 3
			}
		}
	}
	if !d.policy.skipCoreIPTag(in.Tag) && in.Conn != nil {
		conn = in.Conn
	}
	return userID, meter, conn
}

func (d *ipLimitDispatcher) trackAndMeterLink(ctx context.Context, link *transport.Link) *xrayLinkSession {
	userID, meter, conn := d.resolveSessionUser(ctx)
	if userID == "" || link == nil {
		return nil
	}
	var readers []buf.Reader
	var writers []buf.Writer
	dirs := int32(0)
	if link.Reader != nil {
		readers = append(readers, link.Reader)
		if meter {
			dirs++
		}
	}
	if link.Writer != nil {
		writers = append(writers, link.Writer)
		if meter {
			dirs++
		}
	}
	if dirs == 0 {
		dirs = 1
	}
	ls := newXrayLinkSession(conn, readers, writers, dirs)
	if !d.policy.skipCoreIPTag(sessionInboundTag(ctx)) {
		untrack := d.policy.sess.Track(userID, ls)
		stopAfter := context.AfterFunc(ctx, ls.finish)
		ls.setCleanup(untrack, stopAfter)
	}
	if meter {
		link.Reader, link.Writer = wrapQuotaIOSession(d.policy, userID, link.Reader, link.Writer, ls)
	}
	return ls
}

func (d *ipLimitDispatcher) trackAndMeterLinks(ctx context.Context, inLink, outLink *transport.Link) *xrayLinkSession {
	userID, meter, conn := d.resolveSessionUser(ctx)
	if userID == "" {
		return nil
	}
	var readers []buf.Reader
	var writers []buf.Writer
	dirs := int32(0)
	if inLink != nil {
		if inLink.Reader != nil {
			readers = append(readers, inLink.Reader)
		}
		if inLink.Writer != nil {
			writers = append(writers, inLink.Writer)
			dirs++
		}
	}
	if outLink != nil {
		if outLink.Reader != nil {
			readers = append(readers, outLink.Reader)
		}
		if outLink.Writer != nil {
			writers = append(writers, outLink.Writer)
			dirs++
		}
	}
	if dirs == 0 {
		dirs = 1
	}
	ls := newXrayLinkSession(conn, readers, writers, dirs)
	if !d.policy.skipCoreIPTag(sessionInboundTag(ctx)) {
		untrack := d.policy.sess.Track(userID, ls)
		stopAfter := context.AfterFunc(ctx, ls.finish)
		ls.setCleanup(untrack, stopAfter)
	}
	if meter {
		if inLink != nil {
			inLink.Writer = wrapQuotaWriterSession(d.policy, userID, trafficDirUp, inLink.Writer, ls)
		}
		if outLink != nil {
			outLink.Writer = wrapQuotaWriterSession(d.policy, userID, trafficDirDown, outLink.Writer, ls)
		}
	}
	return ls
}

func sessionInboundTag(ctx context.Context) string {
	if in := session.InboundFromContext(ctx); in != nil {
		return in.Tag
	}
	return ""
}

type quotaReader struct {
	buf.Reader
	userID   string
	dir      trafficDir
	policy   *policyEngine
	stop     <-chan struct{}
	ls       *xrayLinkSession
	doneOnce sync.Once
}

func (r *quotaReader) markDone() {
	r.doneOnce.Do(func() {
		if r.ls != nil {
			r.ls.dirDone()
		}
	})
}

func (r *quotaReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	return r.account(mb, err)
}

func (r *quotaReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	tr, ok := r.Reader.(buf.TimeoutReader)
	if !ok {
		return r.ReadMultiBuffer()
	}
	mb, err := tr.ReadMultiBufferTimeout(d)
	return r.account(mb, err)
}

func (r *quotaReader) Interrupt() {
	common.Interrupt(r.Reader)
	r.markDone()
}

func (r *quotaReader) account(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if n := int(mb.Len()); n > 0 && !r.policy.accountLinkBytesDirContext(r.userID, n, r.dir, r.stop) {
		buf.ReleaseMulti(mb)
		r.markDone()
		return nil, fmt.Errorf("quota exceeded")
	}
	if err != nil && err != buf.ErrReadTimeout {
		r.markDone()
	}
	return mb, err
}

type quotaWriter struct {
	buf.Writer
	userID    string
	dir       trafficDir
	policy    *policyEngine
	stop      <-chan struct{}
	ls        *xrayLinkSession
	closeOnce sync.Once
}

func (w *quotaWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if n := int(mb.Len()); n > 0 && !w.policy.accountLinkBytesDirContext(w.userID, n, w.dir, w.stop) {
		buf.ReleaseMulti(mb)
		w.closeOnce.Do(func() {
			if w.ls != nil {
				w.ls.dirDone()
			}
		})
		return fmt.Errorf("quota exceeded")
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *quotaWriter) Close() error {
	err := common.Close(w.Writer)
	w.closeOnce.Do(func() {
		if w.ls != nil {
			w.ls.dirDone()
		}
	})
	return err
}

func (w *quotaWriter) Interrupt() {
	common.Interrupt(w.Writer)
	w.closeOnce.Do(func() {
		if w.ls != nil {
			w.ls.dirDone()
		}
	})
}

func wrapQuotaIO(policy *policyEngine, userID string, r buf.Reader, w buf.Writer) (buf.Reader, buf.Writer) {
	return wrapQuotaIOSession(policy, userID, r, w, nil)
}

func wrapQuotaIOSession(policy *policyEngine, userID string, r buf.Reader, w buf.Writer, ls *xrayLinkSession) (buf.Reader, buf.Writer) {
	var stop <-chan struct{}
	if ls != nil {
		stop = ls.stop
	}
	if r != nil {
		r = &quotaReader{Reader: r, policy: policy, userID: userID, dir: trafficDirUp, stop: stop, ls: ls}
	}
	if w != nil {
		w = &quotaWriter{Writer: w, policy: policy, userID: userID, dir: trafficDirDown, stop: stop, ls: ls}
	}
	return r, w
}

func wrapQuotaWriterSession(policy *policyEngine, userID string, dir trafficDir, w buf.Writer, ls *xrayLinkSession) buf.Writer {
	if w == nil {
		return nil
	}
	var stop <-chan struct{}
	if ls != nil {
		stop = ls.stop
	}
	return &quotaWriter{Writer: w, policy: policy, userID: userID, dir: dir, stop: stop, ls: ls}
}

func (d *ipLimitDispatcher) hold(ctx context.Context) (func(), bool) {
	in := session.InboundFromContext(ctx)
	if in == nil || in.User == nil || in.User.Email == "" {
		return nil, true
	}
	if strings.HasPrefix(in.Tag, "nodemgt-core-") || d.policy.isLoopUser(in.User.Email) {
		return nil, true
	}
	userID := d.policy.mapStatNameForInbound(in.Tag, in.User.Email)
	if userID != "" && d.policy.userBlockedForInbound(userID, in.Tag) {
		return nil, false
	}
	if d.policy.skipCoreIPTag(in.Tag) {
		return nil, true
	}
	var releases []func()
	if in.Conn != nil && userID != "" {
		releases = append(releases, d.policy.trackCoreConn(userID, in.Conn))
	}
	ip := ""
	if in.Source.Address != nil {
		ip = in.Source.Address.String()
	}
	limit := d.policy.ipLimit(userID)
	if userID != "" {
		releaseIP, ok := d.policy.acquireIP(userID, ip, limit)
		if !ok {
			for _, release := range releases {
				release()
			}
			return nil, false
		}
		if releaseIP != nil {
			releases = append(releases, releaseIP)
		}
	}
	if len(releases) == 0 {
		return nil, true
	}
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			for _, fn := range releases {
				fn()
			}
		})
	}
	stopAfter := context.AfterFunc(ctx, cleanup)
	release := func() {
		stopAfter()
		cleanup()
	}
	return release, true
}

func unwrapXrayInbound(p proxy.Inbound) proxy.Inbound {
	for {
		rec, ok := p.(recoveringInbound)
		if !ok {
			return p
		}
		p = rec.Inbound
	}
}

func removeXrayUser(inst *xraycore.Instance, email string) {
	if inst == nil || email == "" {
		return
	}
	feat := inst.GetFeature(inbound.ManagerType())
	mgr, ok := feat.(inbound.Manager)
	if !ok || mgr == nil {
		return
	}
	ctx := context.Background()
	for _, h := range mgr.ListHandlers(ctx) {
		gi, ok := h.(proxy.GetInbound)
		if !ok {
			continue
		}
		um, ok := unwrapXrayInbound(gi.GetInbound()).(proxy.UserManager)
		if !ok {
			continue
		}
		_ = um.RemoveUser(ctx, email)
	}
}

func xraySSCipherType(method string) shadowsocks.CipherType {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm", "aead_aes_256_gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	case "none", "plain":
		return shadowsocks.CipherType_NONE
	default:
		return shadowsocks.CipherType_UNKNOWN
	}
}

func xrayMemoryUser(in InboundSpec, u UserSpec) (*protocol.MemoryUser, string, bool) {
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if proto == "" {
		proto = "socks"
	}
	switch proto {
	case "vless":
		id := vlessUUID(u)
		if id == "" {
			return nil, "", false
		}
		flow := ""
		if inboundAllowsVLESSFlow(in) {
			flow = u.Flow
			if flow == "" {
				flow = inboundFlow(in)
			}
		}
		acc, err := (&vless.Account{Id: id, Flow: flow}).AsAccount()
		if err != nil {
			return nil, "", false
		}
		return &protocol.MemoryUser{Email: u.ID, Account: acc}, "vless:" + strings.ToLower(id) + ":" + flow, true
	case "vmess":
		id := vlessUUID(u)
		if id == "" {
			return nil, "", false
		}
		acc, err := (&vmess.Account{Id: id}).AsAccount()
		if err != nil {
			return nil, "", false
		}
		return &protocol.MemoryUser{Email: u.ID, Account: acc}, "vmess:" + strings.ToLower(id), true
	case "trojan":
		_, pass, ok := socksIdentity(u)
		if !ok {
			return nil, "", false
		}
		acc, err := (&trojan.Account{Password: pass}).AsAccount()
		if err != nil {
			return nil, "", false
		}
		return &protocol.MemoryUser{Email: u.ID, Account: acc}, "trojan:" + pass, true
	case "shadowsocks":
		pass, ok := ssUserPassword(u)
		if !ok {
			return nil, "", false
		}
		method := ssMethod(in)
		if ss2022Method(method) {
			if !strings.Contains(method, "aes") {
				return nil, "", false
			}
			key := ss2022Key(pass, method)
			acc, err := (&shadowsocks_2022.Account{Key: key}).AsAccount()
			if err != nil {
				return nil, "", false
			}
			return &protocol.MemoryUser{Email: u.ID, Account: acc}, "ss2022:" + method + ":" + key, true
		}
		ct := xraySSCipherType(method)
		if ct == shadowsocks.CipherType_UNKNOWN {
			return nil, "", false
		}
		acc, err := (&shadowsocks.Account{Password: pass, CipherType: ct}).AsAccount()
		if err != nil {
			return nil, "", false
		}
		return &protocol.MemoryUser{Email: u.ID, Account: acc}, "ss:" + method + ":" + pass, true
	default:
		return nil, "", false
	}
}

func syncXrayInboundUsers(inst *xraycore.Instance, tags []string, in InboundSpec, prevGranted, nextGranted []UserSpec) bool {
	if inst == nil || len(tags) == 0 {
		return false
	}
	feat := inst.GetFeature(inbound.ManagerType())
	mgr, ok := feat.(inbound.Manager)
	if !ok || mgr == nil {
		return false
	}
	ctx := context.Background()
	ums := make([]proxy.UserManager, 0, len(tags))
	for _, tag := range tags {
		h, err := mgr.GetHandler(ctx, tag)
		if err != nil || h == nil {
			return false
		}
		gi, ok := h.(proxy.GetInbound)
		if !ok {
			return false
		}
		um, ok := unwrapXrayInbound(gi.GetInbound()).(proxy.UserManager)
		if !ok || um == nil {
			return false
		}
		ums = append(ums, um)
	}
	prevKeys := make(map[string]string, len(prevGranted))
	for _, u := range prevGranted {
		if _, key, ok := xrayMemoryUser(in, u); ok {
			prevKeys[u.ID] = key
		}
	}
	nextUsers := make([]*protocol.MemoryUser, 0, len(nextGranted))
	nextKeys := make(map[string]string, len(nextGranted))
	for _, u := range nextGranted {
		memUser, key, ok := xrayMemoryUser(in, u)
		if !ok {
			return false
		}
		nextUsers = append(nextUsers, memUser)
		nextKeys[u.ID] = key
	}
	for id, oldKey := range prevKeys {
		if newKey, stillPresent := nextKeys[id]; !stillPresent || newKey != oldKey {
			for _, um := range ums {
				_ = um.RemoveUser(ctx, id)
			}
		}
	}
	for _, memUser := range nextUsers {
		id := memUser.Email
		needAdd := prevKeys[id] != nextKeys[id]
		for _, um := range ums {
			if needAdd || um.GetUser(ctx, id) == nil {
				_ = um.RemoveUser(ctx, id)
				if err := um.AddUser(ctx, memUser); err != nil {
					return false
				}
			}
		}
	}
	return true
}

var liveXrayDialer struct {
	mu sync.Mutex
	dc dns.Client
	om outbound.Manager
}

func captureXraySystemDialer(inst *xraycore.Instance) {
	dc, _ := inst.GetFeature(dns.ClientType()).(dns.Client)
	om, _ := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	liveXrayDialer.mu.Lock()
	liveXrayDialer.dc = dc
	liveXrayDialer.om = om
	liveXrayDialer.mu.Unlock()
	internet.InitSystemDialer(dc, om)
}

func clearXraySystemDialer(inst *xraycore.Instance) {
	if inst == nil {
		return
	}
	om, _ := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	liveXrayDialer.mu.Lock()
	if om == nil || liveXrayDialer.om != om {
		liveXrayDialer.mu.Unlock()
		return
	}
	liveXrayDialer.dc = nil
	liveXrayDialer.om = nil
	liveXrayDialer.mu.Unlock()
	internet.InitSystemDialer(nil, nil)
}

func restoreXraySystemDialer() {
	liveXrayDialer.mu.Lock()
	dc, om := liveXrayDialer.dc, liveXrayDialer.om
	liveXrayDialer.mu.Unlock()
	if om == nil {
		return
	}
	internet.InitSystemDialer(dc, om)
}

var safeXrayDialerOnce sync.Once

func ensureSafeXraySystemDialer() {
	safeXrayDialerOnce.Do(func() {
		internet.UseAlternativeSystemDialer(&safeXraySystemDialer{})
	})
}

type safeXraySystemDialer struct {
	base internet.DefaultSystemDialer
}

func (d *safeXraySystemDialer) DestIpAddress() net.IP {
	return d.base.DestIpAddress()
}

func (d *safeXraySystemDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if dest.Address == nil {
		return d.dialAndWrap(ctx, src, dest, sockopt)
	}
	port := int(dest.Port)
	switch dest.Address.Family() {
	case xnet.AddressFamilyIPv4, xnet.AddressFamilyIPv6:
		ip := dest.Address.IP()
		if isBlockedIMDSIP(ip) || isAgentInternalLoopback(ip, port) {
			return nil, fmt.Errorf("destination blocked")
		}
		return d.dialAndWrap(ctx, src, dest, sockopt)
	case xnet.AddressFamilyDomain:
		host := dest.Address.Domain()
		if isBlockedDestHostPort(host, port) {
			return nil, fmt.Errorf("destination blocked")
		}
		stack := dialStackDual
		if src != nil && src != xnet.AnyIP {
			if src.Family().IsIPv4() {
				stack = dialStackIPv4
			} else if src.Family().IsIPv6() {
				stack = dialStackIPv6
			}
		}
		candidates, err := resolveSafeIPs(ctx, host, port, stack, true)
		if err != nil {
			return nil, err
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("no address for %s", host)
		}
		if dest.Network == xnet.Network_UDP {
			resolved := dest
			resolved.Address = xnet.IPAddress(candidates[0])
			return d.dialAndWrap(ctx, src, resolved, sockopt)
		}
		var lastErr error
		for _, ip := range candidates {
			resolved := dest
			resolved.Address = xnet.IPAddress(ip)
			conn, dialErr := d.dialAndWrap(ctx, src, resolved, sockopt)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	default:
		return d.dialAndWrap(ctx, src, dest, sockopt)
	}
}

func (d *safeXraySystemDialer) dialAndWrap(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	conn, err := d.base.Dial(ctx, src, dest, sockopt)
	if err != nil {
		return nil, err
	}
	if pw, ok := conn.(*internet.PacketConnWrapper); ok && pw != nil && pw.PacketConn != nil {
		if ua, ok := pw.Dest.(*net.UDPAddr); ok && ua != nil {
			if isBlockedIMDSIP(ua.IP) || isAgentInternalLoopback(ua.IP, ua.Port) {
				_ = conn.Close()
				return nil, fmt.Errorf("destination blocked")
			}
		}
		pw.PacketConn = &safePacketConn{PacketConn: pw.PacketConn}
	}
	return conn, nil
}

func startXrayInstance(ctx context.Context, raw []byte, policy *policyEngine) (*xraycore.Instance, error) {
	ensureSafeXraySystemDialer()
	config, err := xraycore.LoadConfig("json", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	inst, err := xraycore.NewWithContext(ctx, config)
	if err != nil {
		return nil, err
	}
	// Wrap the dispatcher and inbound workers before inst.Start() spawns any
	// listeners so there is neither a startup policy-bypass window nor a data
	// race on Xray's internal feature/worker fields.
	if err := wrapXrayDispatcher(inst, policy); err != nil {
		_ = inst.Close()
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	captureXraySystemDialer(inst)
	return inst, nil
}

func wrapXrayDispatcher(inst *xraycore.Instance, policy *policyEngine) error {
	feat := inst.GetFeature(routing.DispatcherType())
	inner, ok := feat.(routing.Dispatcher)
	if !ok || inner == nil {
		return fmt.Errorf("xray dispatcher feature unavailable")
	}
	if _, wrapped := inner.(*ipLimitDispatcher); wrapped {
		return nil
	}
	next := &ipLimitDispatcher{Dispatcher: inner, policy: policy}
	if err := replaceXrayFeature(inst, inner, next); err != nil {
		return err
	}
	if err := patchInboundMuxDispatchers(inst, next); err != nil {
		return err
	}
	wrapWorkerProxyRecover(inst)
	return nil
}

type recoveringInbound struct {
	proxy.Inbound
}

func (p recoveringInbound) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("inbound panic: %v", rec)
		}
	}()
	return p.Inbound.Process(ctx, network, conn, dispatcher)
}

func wrapWorkerProxyRecover(inst *xraycore.Instance) {
	feat := inst.GetFeature(inbound.ManagerType())
	mgr, ok := feat.(inbound.Manager)
	if !ok || mgr == nil {
		return
	}
	for _, h := range mgr.ListHandlers(context.Background()) {
		wrapHandlerWorkerProxy(h)
	}
}

func wrapHandlerWorkerProxy(h any) {
	v := reflect.ValueOf(h)
	if v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return
	}
	workers := v.FieldByName("workers")
	if !workers.IsValid() || workers.Kind() != reflect.Slice {
		return
	}
	for i := 0; i < workers.Len(); i++ {
		w := workers.Index(i)
		if w.Kind() == reflect.Interface {
			if w.IsNil() {
				continue
			}
			w = w.Elem()
		}
		if w.Kind() == reflect.Ptr {
			if w.IsNil() {
				continue
			}
			w = w.Elem()
		}
		if w.Kind() != reflect.Struct {
			continue
		}
		field := w.FieldByName("proxy")
		if !field.IsValid() {
			continue
		}
		cur, ok := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface().(proxy.Inbound)
		if !ok || cur == nil {
			continue
		}
		if _, already := cur.(recoveringInbound); already {
			continue
		}
		reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(recoveringInbound{Inbound: cur}))
	}
}

func patchInboundMuxDispatchers(inst *xraycore.Instance, wrap routing.Dispatcher) error {
	feat := inst.GetFeature(inbound.ManagerType())
	mgr, ok := feat.(inbound.Manager)
	if !ok || mgr == nil {
		return nil
	}
	for _, h := range mgr.ListHandlers(context.Background()) {
		if err := setMuxDispatcher(h, wrap); err != nil {
			return err
		}
	}
	return nil
}

func setMuxDispatcher(h any, wrap routing.Dispatcher) error {
	v := reflect.ValueOf(h)
	if v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	muxField := v.FieldByName("mux")
	if !muxField.IsValid() {
		if v.Type().Name() == "AlwaysOnInboundHandler" {
			return fmt.Errorf("xray inbound handler missing mux field")
		}
		return nil
	}
	if muxField.Kind() != reflect.Ptr || muxField.IsNil() {
		return nil
	}
	muxVal := reflect.NewAt(muxField.Type(), unsafe.Pointer(muxField.UnsafeAddr())).Elem()
	if muxVal.IsNil() {
		return nil
	}
	srv := muxVal.Elem()
	disp := srv.FieldByName("dispatcher")
	if !disp.IsValid() {
		return fmt.Errorf("xray mux server missing dispatcher field")
	}
	reflect.NewAt(disp.Type(), unsafe.Pointer(disp.UnsafeAddr())).Elem().Set(reflect.ValueOf(wrap))
	return nil
}

func replaceXrayFeature(inst *xraycore.Instance, old, next features.Feature) error {
	v := reflect.ValueOf(inst).Elem().FieldByName("features")
	if !v.IsValid() {
		return fmt.Errorf("xray instance missing features field")
	}
	slice := reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
	for i := 0; i < slice.Len(); i++ {
		if slice.Index(i).Interface() == old {
			slice.Index(i).Set(reflect.ValueOf(next))
			return nil
		}
	}
	return fmt.Errorf("xray dispatcher feature not found in instance")
}
