package coreadapter

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const liteFallbackType = "lite-fallback"

type probeState int

const (
	probePending probeState = iota
	probeHealthy
	probeFailed
)

type liteFallbackOptions struct {
	Outbounds     []string `json:"outbounds"`
	ProbeURL      string   `json:"probe_url,omitempty"`
	ProbeUDP      string   `json:"probe_udp,omitempty"`
	ProbeInterval string   `json:"probe_interval,omitempty"`
	Members       []string `json:"members,omitempty"`
	Failover      bool     `json:"failover,omitempty"`
}

func registerLiteFallback(registry *outbound.Registry) {
	outbound.Register[liteFallbackOptions](registry, liteFallbackType, newLiteFallback)
}

var (
	_ adapter.Outbound                = (*liteFallback)(nil)
	_ adapter.Lifecycle               = (*liteFallback)(nil)
	_ adapter.ConnectionHandler       = (*liteFallback)(nil)
	_ adapter.PacketConnectionHandler = (*liteFallback)(nil)
)

// liteFallback selects among proxy members from its own probe results.
// TCP and UDP keep separate health. Direct is used only after every
// candidate for that network has a confirmed probe failure.
// A business dial/listen error does not change probe state.
type probedMember struct {
	tag string
	ob  adapter.Outbound
	tcp bool
	udp bool
}

type memberProbe struct {
	tcp      probeState
	udp      probeState
	tcpDelay uint16
	udpDelay uint16
}

type liteFallback struct {
	outbound.Adapter
	ctx        context.Context
	cancel     context.CancelFunc
	outbound   adapter.OutboundManager
	connection adapter.ConnectionManager
	logger     log.ContextLogger
	url        string
	udpDest    string
	interval   time.Duration
	failover   bool
	memberTags []string
	directTag  string
	proxies    []probedMember
	direct     adapter.Outbound
	mu         sync.Mutex
	states     map[string]memberProbe
}

func newLiteFallback(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options liteFallbackOptions) (adapter.Outbound, error) {
	members := append([]string{}, options.Members...)
	if len(members) == 0 {
		for _, name := range options.Outbounds {
			if name != "" && name != "direct" {
				members = append(members, name)
			}
		}
	}
	if len(members) == 0 {
		return nil, E.New("lite-fallback needs proxy members")
	}
	deps := options.Outbounds
	if len(deps) == 0 {
		deps = append([]string{}, members...)
	}
	interval := parseProbeInterval(options.ProbeInterval)
	link := options.ProbeURL
	if link == "" {
		link = chainProbeURL
	}
	udpDest := strings.TrimSpace(options.ProbeUDP)
	if udpDest == "" {
		udpDest = strings.TrimSpace(chainProbeUDP)
	}
	if udpDest != "" {
		parsed, err := ParseUDPProbeAddr(udpDest)
		if err != nil {
			return nil, err
		}
		udpDest = parsed
	}
	ctx, cancel := context.WithCancel(ctx)
	return &liteFallback{
		Adapter:    outbound.NewAdapter(liteFallbackType, tag, []string{N.NetworkTCP, N.NetworkUDP}, deps),
		ctx:        ctx,
		cancel:     cancel,
		outbound:   service.FromContext[adapter.OutboundManager](ctx),
		connection: service.FromContext[adapter.ConnectionManager](ctx),
		logger:     logger,
		url:        link,
		udpDest:    udpDest,
		interval:   interval,
		failover:   options.Failover,
		memberTags: members,
		directTag:  liteFallbackDirectTag(deps, members),
		states:     map[string]memberProbe{},
	}, nil
}

func liteFallbackDirectTag(outbounds, members []string) string {
	if len(outbounds) == 0 {
		return ""
	}
	last := outbounds[len(outbounds)-1]
	if last == "" {
		return ""
	}
	for _, member := range members {
		if member == last {
			return ""
		}
	}
	return last
}

func parseProbeInterval(raw string) time.Duration {
	if raw == "" {
		return time.Minute
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return time.Minute
	}
	return d
}

func (s *liteFallback) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		proxies := make([]probedMember, 0, len(s.memberTags))
		for i, tag := range s.memberTags {
			detour, loaded := s.outbound.Outbound(tag)
			if !loaded {
				return E.New("outbound ", i, " not found: ", tag)
			}
			tcp, udp := outboundSupports(detour)
			proxies = append(proxies, probedMember{tag: tag, ob: detour, tcp: tcp, udp: udp})
			s.states[tag] = memberProbe{}
		}
		s.proxies = proxies
		if s.directTag != "" {
			direct, loaded := s.outbound.Outbound(s.directTag)
			if !loaded {
				return E.New("direct outbound not found: ", s.directTag)
			}
			s.direct = direct
		}
	case adapter.StartStateStarted:
		if s.udpDest == "" {
			s.logger.Warn("UDP probe target is not configured; UDP-only members stay pending. Set nodemgt_udp_probe / AGENT_NODEMGT_UDP_PROBE to a host:port echo address")
		}
		go s.probeLoop()
		scope.Add(s.stop)
	}
	return nil
}

func (s *liteFallback) stop() error {
	s.cancel()
	return nil
}

func (s *liteFallback) probeTimeout() time.Duration {
	timeout := 2 * s.interval
	if timeout < 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}
	if timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	return timeout
}

func (s *liteFallback) probeLoop() {
	s.probeAll()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.probeAll()
		}
	}
}

func (s *liteFallback) probeAll() {
	timeout := s.probeTimeout()
	var wg sync.WaitGroup
	for _, member := range s.proxies {
		member := member
		if member.tcp {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.probeTCP(member, timeout)
			}()
		}
		if member.udp && s.udpDest != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.probeUDPMember(member, timeout)
			}()
		}
	}
	wg.Wait()
	if s.udpDest == "" {
		s.followTCPForUDP()
	}
}

func (s *liteFallback) probeTCP(member probedMember, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	delay, err := urltest.URLTest(ctx, s.url, member.ob)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	st := s.states[member.tag]
	if err != nil {
		st.tcp = probeFailed
		st.tcpDelay = 0
		s.states[member.tag] = st
		s.logger.Debug("lite-fallback member ", member.tag, " tcp probe failed: ", err)
		return
	}
	st.tcp = probeHealthy
	st.tcpDelay = delay
	s.states[member.tag] = st
}

func (s *liteFallback) probeUDPMember(member probedMember, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	start := time.Now()
	err := udpProbe(ctx, member.ob, s.udpDest)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	st := s.states[member.tag]
	if err != nil {
		st.udp = probeFailed
		st.udpDelay = 0
		s.states[member.tag] = st
		s.logger.Debug("lite-fallback member ", member.tag, " udp probe failed: ", err)
		return
	}
	st.udp = probeHealthy
	elapsed := time.Since(start).Milliseconds()
	if elapsed < 1 {
		elapsed = 1
	}
	if elapsed > 65535 {
		elapsed = 65535
	}
	st.udpDelay = uint16(elapsed)
	s.states[member.tag] = st
}

func (s *liteFallback) followTCPForUDP() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, member := range s.proxies {
		if !member.tcp || !member.udp {
			continue
		}
		st := s.states[member.tag]
		st.udp = st.tcp
		st.udpDelay = st.tcpDelay
		s.states[member.tag] = st
	}
}

func (s *liteFallback) snapshot(network string) (healthy, pending []adapter.Outbound, allFailed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	network = N.NetworkName(network)
	if len(s.proxies) == 0 {
		return nil, nil, false
	}
	type ranked struct {
		ob    adapter.Outbound
		delay uint16
		idx   int
	}
	var good []ranked
	failed := 0
	candidates := 0
	for i, member := range s.proxies {
		if network == N.NetworkTCP && !member.tcp {
			continue
		}
		if network == N.NetworkUDP && !member.udp {
			continue
		}
		candidates++
		st := s.states[member.tag]
		state, delay := st.tcp, st.tcpDelay
		if network == N.NetworkUDP {
			state, delay = st.udp, st.udpDelay
		}
		switch state {
		case probeHealthy:
			good = append(good, ranked{ob: member.ob, delay: delay, idx: i})
		case probeFailed:
			failed++
		default:
			pending = append(pending, member.ob)
		}
	}
	if candidates == 0 {
		return nil, nil, false
	}
	if s.failover {
		for i := 0; i < len(good); i++ {
			for j := i + 1; j < len(good); j++ {
				if good[j].idx < good[i].idx {
					good[i], good[j] = good[j], good[i]
				}
			}
		}
	} else {
		for i := 0; i < len(good); i++ {
			for j := i + 1; j < len(good); j++ {
				if good[j].delay < good[i].delay || (good[j].delay == good[i].delay && good[j].idx < good[i].idx) {
					good[i], good[j] = good[j], good[i]
				}
			}
		}
	}
	healthy = make([]adapter.Outbound, 0, len(good))
	for _, item := range good {
		healthy = append(healthy, item.ob)
	}
	allFailed = failed == candidates
	return healthy, pending, allFailed
}

func (s *liteFallback) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	healthy, pending, allFailed := s.snapshot(N.NetworkTCP)
	var lastErr error
	for _, member := range healthy {
		conn, err := member.DialContext(ctx, network, destination)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		s.logger.DebugContext(ctx, "lite-fallback healthy member ", member.Tag(), " rejected destination: ", err)
	}
	if len(healthy) > 0 {
		if lastErr == nil {
			lastErr = E.New("healthy landings rejected destination")
		}
		return nil, lastErr
	}
	if allFailed {
		if s.direct == nil {
			return nil, E.New("all landings failed probes")
		}
		s.logger.DebugContext(ctx, "lite-fallback all tcp probes failed, using direct")
		return s.direct.DialContext(ctx, network, destination)
	}
	for _, member := range pending {
		conn, err := member.DialContext(ctx, network, destination)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = E.New("landings still probing")
	}
	return nil, lastErr
}

func (s *liteFallback) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	healthy, pending, allFailed := s.snapshot(N.NetworkUDP)
	var lastErr error
	for _, member := range healthy {
		conn, err := member.ListenPacket(ctx, destination)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		s.logger.DebugContext(ctx, "lite-fallback healthy member ", member.Tag(), " rejected packet destination: ", err)
	}
	if len(healthy) > 0 {
		if lastErr == nil {
			lastErr = E.New("healthy landings rejected packet destination")
		}
		return nil, lastErr
	}
	if allFailed {
		if s.direct == nil {
			return nil, E.New("all landings failed probes")
		}
		s.logger.DebugContext(ctx, "lite-fallback all udp probes failed, using direct packet")
		return s.direct.ListenPacket(ctx, destination)
	}
	for _, member := range pending {
		conn, err := member.ListenPacket(ctx, destination)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = E.New("landings still probing")
	}
	return nil, lastErr
}

func (s *liteFallback) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	s.connection.NewConnection(ctx, s, conn, metadata, onClose)
}

func (s *liteFallback) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	s.connection.NewPacketConnection(ctx, s, conn, metadata, onClose)
}
