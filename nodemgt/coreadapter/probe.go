package coreadapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xraycore "github.com/xtls/xray-core/core"
	xoutbound "github.com/xtls/xray-core/features/outbound"
)

const (
	defaultOutboundProbeTimeout = 8 * time.Second
	maxOutboundProbeTimeout     = 10 * time.Second
)

var (
	// ErrCoreNotRunning reports that the target proxy core has no live instance.
	ErrCoreNotRunning = errors.New("core is not running")
	// ErrOutboundNotFound reports that the requested outbound tag is absent from a live core.
	ErrOutboundNotFound = errors.New("outbound not found")
)

type outboundNotFoundError struct {
	tag string
}

func (e outboundNotFoundError) Error() string { return fmt.Sprintf("outbound %q not found", e.tag) }
func (e outboundNotFoundError) Unwrap() error { return ErrOutboundNotFound }

// OutboundProber is implemented by linked cores that support testing a live
// outbound tag's connectivity against the fixed probe target.
type OutboundProber interface {
	ProbeOutbound(ctx context.Context, tag string) (latencyMS int64, statusCode int, err error)
}

// ReverseProber tests the active portal side of a managed reverse tunnel.
type ReverseProber interface {
	ProbeReverse(ctx context.Context, chainID, revision string) (latencyMS int64, statusCode int, exitIP string, err error)
}

func normalizeProbeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining > 0 && remaining <= maxOutboundProbeTimeout {
			return ctx, func() {}
		}
		return context.WithTimeout(ctx, maxOutboundProbeTimeout)
	}
	return context.WithTimeout(ctx, defaultOutboundProbeTimeout)
}

func probeViaDialer(
	ctx context.Context,
	probeURL string,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
) (int64, int, error) {
	return probeHTTP(ctx, http.MethodHead, probeURL, dial, nil)
}

func probeHTTP(
	ctx context.Context,
	method, probeURL string,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
	validate func(*http.Response) error,
) (int64, int, error) {
	ctx, cancel := normalizeProbeContext(ctx)
	defer cancel()

	probeURL = strings.TrimSpace(probeURL)
	if probeURL == "" {
		return 0, 0, errors.New("probe URL is empty")
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       dial,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, method, probeURL, nil)
	if err != nil {
		return 0, 0, err
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	elapsed := time.Since(start).Milliseconds()
	if elapsed < 1 {
		elapsed = 1
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return elapsed, resp.StatusCode, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if validate != nil {
		return elapsed, resp.StatusCode, validate(resp)
	}
	return elapsed, resp.StatusCode, nil
}

func (c *singBoxCore) ProbeOutbound(ctx context.Context, tag string) (int64, int, error) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return 0, 0, errors.New("outbound tag is required")
	}
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	if inst == nil {
		return 0, 0, fmt.Errorf("sing-box %w", ErrCoreNotRunning)
	}
	ob, loaded := inst.Outbound().Outbound(tag)
	if !loaded || ob == nil {
		return 0, 0, outboundNotFoundError{tag: tag}
	}
	if strings.EqualFold(ob.Type(), "block") {
		return 0, 0, errors.New("block outbound rejects traffic")
	}
	tcp, udp := outboundSupports(ob)
	if !tcp {
		if udp && strings.TrimSpace(chainProbeUDP) != "" {
			return probeSingBoxUDP(ctx, ob, chainProbeUDP)
		}
		return 0, 0, errors.New("outbound does not support TCP probe")
	}
	return probeViaDialer(ctx, chainProbeURL, func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		dest := M.ParseSocksaddr(addr)
		if !dest.IsValid() {
			return nil, fmt.Errorf("invalid probe destination %q", addr)
		}
		return ob.DialContext(dialCtx, N.NetworkTCP, dest)
	})
}

func outboundSupports(ob adapter.Outbound) (tcp, udp bool) {
	for _, network := range ob.Network() {
		switch N.NetworkName(network) {
		case N.NetworkTCP:
			tcp = true
		case N.NetworkUDP:
			udp = true
		}
	}
	if !tcp && !udp {
		return true, true
	}
	return tcp, udp
}

func udpProbe(ctx context.Context, detour adapter.Outbound, dest string) error {
	destination := M.ParseSocksaddr(dest)
	if !destination.IsValid() {
		return E.New("invalid udp probe address")
	}
	conn, err := detour.ListenPacket(ctx, destination)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	payload := []byte("lite-udp-probe")
	if _, err := conn.WriteTo(payload, destination); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		return err
	}
	if n == 0 {
		return E.New("empty udp probe reply")
	}
	return nil
}

func probeSingBoxUDP(ctx context.Context, ob adapter.Outbound, dest string) (int64, int, error) {
	ctx, cancel := normalizeProbeContext(ctx)
	defer cancel()
	start := time.Now()
	if err := udpProbe(ctx, ob, dest); err != nil {
		return 0, 0, err
	}
	elapsed := time.Since(start).Milliseconds()
	if elapsed < 1 {
		elapsed = 1
	}
	return elapsed, 204, nil
}

func (c *xrayCore) isBlackholeOutboundLocked(tag string) bool {
	if strings.EqualFold(tag, "block") {
		return true
	}
	for _, row := range c.outbounds {
		if !row.Enabled {
			continue
		}
		rowTag := strings.TrimSpace(row.Name)
		if rowTag == "" {
			rowTag = strings.TrimSpace(row.ID)
		}
		if rowTag == tag {
			proto := strings.ToLower(strings.TrimSpace(row.Protocol))
			return proto == "blackhole" || proto == "block"
		}
	}
	return false
}

func (c *xrayCore) ProbeOutbound(ctx context.Context, tag string) (int64, int, error) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return 0, 0, errors.New("outbound tag is required")
	}
	c.mu.Lock()
	inst := c.inst
	isBlackhole := c.isBlackholeOutboundLocked(tag)
	c.mu.Unlock()
	if inst == nil {
		return 0, 0, fmt.Errorf("xray %w", ErrCoreNotRunning)
	}
	omFeat := inst.GetFeature(xoutbound.ManagerType())
	if omFeat == nil {
		return 0, 0, errors.New("xray outbound manager unavailable")
	}
	om, _ := omFeat.(xoutbound.Manager)
	if om == nil || om.GetHandler(tag) == nil {
		return 0, 0, outboundNotFoundError{tag: tag}
	}
	if isBlackhole {
		return 0, 0, errors.New("blackhole outbound rejects traffic")
	}
	return probeViaDialer(ctx, chainProbeURL, xrayProbeDialer(inst, tag))
}

func xrayProbeDialer(inst *xraycore.Instance, tag string) func(context.Context, string, string) (net.Conn, error) {
	return func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		dest, err := xnet.ParseDestination(network + ":" + addr)
		if err != nil {
			return nil, err
		}
		content := &session.Content{SkipDNSResolve: true}
		dialCtx = session.ContextWithContent(dialCtx, content)
		dialCtx = session.SetForcedOutboundTagToContext(dialCtx, tag)
		return xraycore.Dial(dialCtx, inst, dest)
	}
}
