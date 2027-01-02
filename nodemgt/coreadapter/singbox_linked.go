package coreadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func init() {
	linkedSingBox = func() Core { return newSingBoxCore() }
}

type singBoxCore struct {
	mu            sync.Mutex
	inst          *box.Box
	cancel        context.CancelFunc
	users         []UserSpec
	inbounds      []InboundSpec
	outbounds     []OutboundSpec
	routes        []RouteSpec
	denied        map[string]struct{}
	builtUsers    []UserSpec
	lastUsers     []UserSpec
	lastIn        []InboundSpec
	lastOut       []OutboundSpec
	lastRoutes    []RouteSpec
	dialStack     string
	lastDialStack string
	fronts        []*spliceFront
	policy        *policyEngine
}

func (c *singBoxCore) SetForwarding(outbounds []OutboundSpec, routes []RouteSpec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outbounds = append([]OutboundSpec(nil), outbounds...)
	c.routes = append([]RouteSpec(nil), routes...)
}

func (c *singBoxCore) SetDialStack(stack string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dialStack = NormalizeDialStack(stack)
	c.policy.setDialStack(c.dialStack)
}

func newSingBoxCore() *singBoxCore {
	return &singBoxCore{denied: map[string]struct{}{}, policy: newPolicyEngineWithRole("sing-box")}
}

func (c *singBoxCore) Name() string    { return "sing-box" }
func (c *singBoxCore) Version() string { return SingBoxVersion }
func (c *singBoxCore) Linked() bool    { return true }

func (c *singBoxCore) LiveInbounds() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inst != nil
}

func (c *singBoxCore) Start(_ context.Context, inbounds []InboundSpec) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prevIn := c.inbounds
	prevDenied := cloneDeniedSet(c.denied)
	if c.denied == nil {
		c.denied = map[string]struct{}{}
	}
	for _, u := range c.users {
		if userLive(u) {
			delete(c.denied, u.ID)
		}
	}
	c.inbounds = coreInbounds("sing-box", inbounds)
	if err := c.applyIfChangedLocked(); err != nil {
		c.denied = prevDenied
		c.users = append([]UserSpec(nil), c.lastUsers...)
		c.outbounds = append([]OutboundSpec(nil), c.lastOut...)
		c.routes = append([]RouteSpec(nil), c.lastRoutes...)
		c.dialStack = c.lastDialStack
		c.policy.setDialStack(c.dialStack)
		if c.inst != nil {
			c.inbounds = append([]InboundSpec(nil), c.lastIn...)
			c.policy.sync(liveUsers(c.users, c.denied, c.inbounds), c.denied)
		} else {
			c.inbounds = prevIn
			if len(c.lastUsers) > 0 || len(c.lastIn) > 0 {
				c.policy.sync(liveUsers(c.users, c.denied, c.inbounds), c.denied)
			} else {
				c.policy.sync(nil, c.denied)
				c.policy.resyncPeers()
			}
		}
		return err
	}
	return nil
}

func (c *singBoxCore) Stop() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	nodeExec.clearRole("sing-box", c.policy)
	return c.stopLocked()
}

func (c *singBoxCore) StageUsers(users []UserSpec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.users = append([]UserSpec(nil), users...)
}

func (c *singBoxCore) ApplyUsers(users []UserSpec) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prevUsers := c.users
	prevDenied := cloneDeniedSet(c.denied)
	c.users = append([]UserSpec(nil), users...)
	if c.denied == nil {
		c.denied = map[string]struct{}{}
	}
	for _, u := range users {
		if userLive(u) {
			delete(c.denied, u.ID)
		}
	}
	check := c.inbounds
	if len(check) == 0 {
		check = c.lastIn
	}
	c.policy.sync(liveUsers(c.users, c.denied, check), c.denied)
	if err := c.applyIfChangedLocked(); err != nil {
		c.users = prevUsers
		c.denied = prevDenied
		c.policy.sync(liveUsers(c.users, c.denied, check), c.denied)
		return err
	}
	return nil
}

func (c *singBoxCore) CloseUserSessions(userID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.denied == nil {
		c.denied = map[string]struct{}{}
	}
	c.denied[userID] = struct{}{}
	c.users = markDenied(c.users, userID)
	c.lastUsers = markDenied(c.lastUsers, userID)
	check := c.inbounds
	if len(check) == 0 {
		check = c.lastIn
	}
	c.policy.sync(liveUsers(c.users, c.denied, check), c.denied)
	c.policy.deny(userID)
	return nil
}

func (c *singBoxCore) ClearUserIPs(userID string) {
	c.policy.clearUserIPs(userID)
}

func (c *singBoxCore) TakeSnapshots() []Snapshot {
	return c.policy.snapshots()
}

func (c *singBoxCore) AcknowledgeUsage() {
	c.policy.ack()
}

func (c *singBoxCore) AcknowledgeUsageItem(userID string, maxBytes int64) int64 {
	return c.policy.ackUser(userID, maxBytes)
}

func (c *singBoxCore) AcknowledgeUsageTuple(userID string, maxBilled, maxUp, maxDown int64) (int64, int64, int64) {
	return c.policy.ackUserTuple(userID, maxBilled, maxUp, maxDown)
}

func (c *singBoxCore) DiscardUserUsage(userID string) {
	c.policy.discardUser(userID)
}

func (c *singBoxCore) Presence() []Presence {
	return c.policy.presence()
}

func (c *singBoxCore) matchesBuiltTopologyLocked(nextUsers []UserSpec) bool {
	if c.inst == nil || len(c.inbounds) == 0 {
		return true
	}
	nextLive := mergeInboundAccountUsers(nextUsers, c.inbounds)
	for _, in := range c.inbounds {
		if identityFront(in, c.builtUsers) != identityFront(in, nextLive) ||
			coreOwnedTLS(in, c.builtUsers) != coreOwnedTLS(in, nextLive) ||
			policyExitNeededForRoutes(in, c.builtUsers, c.lastOut, c.lastRoutes) != policyExitNeededForRoutes(in, nextLive, c.outbounds, c.routes) ||
			inboundHasActiveUsers(in, c.builtUsers, false) != inboundHasActiveUsers(in, nextLive, false) {
			return false
		}
	}
	return true
}

func (c *singBoxCore) applyIfChangedLocked() error {
	nextUsers := applyDenied(c.users, c.denied)
	if !coreShouldRestart(c.inst != nil, c.inbounds, c.lastIn, nextUsers, c.lastUsers, c.outbounds, c.lastOut, c.routes, c.lastRoutes) &&
		c.dialStack == c.lastDialStack &&
		c.matchesBuiltTopologyLocked(nextUsers) {
		if c.inst != nil {
			c.policy.sync(liveUsers(c.users, c.denied, c.inbounds), c.denied)
			c.lastUsers = append([]UserSpec(nil), nextUsers...)
		} else if len(c.inbounds) == 0 {
			c.rememberGood()
		}
		return nil
	}
	if c.tryDynamicUserSyncLocked(nextUsers) {
		return nil
	}
	return c.restartLocked()
}

func (c *singBoxCore) tryDynamicUserSyncLocked(nextUsers []UserSpec) bool {
	if c.inst == nil || len(c.inbounds) == 0 {
		return false
	}
	if !inboundSpecsEqual(c.inbounds, c.lastIn) ||
		!outboundSpecsEqual(c.outbounds, c.lastOut) ||
		!routeSpecsEqual(c.routes, c.lastRoutes) ||
		c.dialStack != c.lastDialStack {
		return false
	}
	builtLive := c.builtUsers
	prevLive := mergeInboundAccountUsers(c.lastUsers, c.lastIn)
	nextLive := mergeInboundAccountUsers(nextUsers, c.inbounds)
	for _, in := range c.inbounds {
		if identityFront(in, builtLive) != identityFront(in, nextLive) ||
			coreOwnedTLS(in, builtLive) != coreOwnedTLS(in, nextLive) ||
			policyExitNeededForRoutes(in, builtLive, c.lastOut, c.lastRoutes) != policyExitNeededForRoutes(in, nextLive, c.outbounds, c.routes) {
			return false
		}
		wasActive := inboundHasActiveUsers(in, builtLive, false)
		nowActive := inboundHasActiveUsers(in, nextLive, false)
		if wasActive != nowActive {
			return false
		}
		if identityFrontNeedsCoreUsers(in, c.routes, nextLive) {
			return false
		}
		if inboundUserRouteChanged(c.routes, in, builtLive, nextLive) {
			return false
		}
		if !nowActive || identityFront(in, nextLive) {
			continue
		}
		if !singBoxInboundUsersCoveredByBuilt(in, usersForInbound(nextLive, in.ID), c.builtUsers) {
			return false
		}
	}
	c.policy.sync(nextLive, c.denied)
	evictChangedOrDeadUsers(c.policy, prevLive, nextLive)
	c.rememberGood()
	return true
}

func (c *singBoxCore) stopLocked() error {
	for _, front := range c.fronts {
		front.close()
	}
	c.fronts = nil
	if c.cancel != nil {
		c.cancel()
		c.cancel = nil
	}
	if c.inst == nil {
		return nil
	}
	err := c.inst.Close()
	c.inst = nil
	return err
}

func (c *singBoxCore) restartLocked() error {
	live := liveUsers(c.users, c.denied, c.inbounds)
	raw, n, fronts, err := c.buildConfig(live, c.inbounds, c.outbounds, c.routes)
	if err != nil {
		c.dialStack = c.lastDialStack
		c.policy.setDialStack(c.dialStack)
		return err
	}
	_ = c.stopLocked()
	if n == 0 {
		c.builtUsers = nil
		c.rememberGood()
		return nil
	}
	c.policy.sync(live, c.denied)
	c.policy.setDialStack(c.dialStack)
	releasePreReg := preRegisterFrontLoopbackPorts(fronts)
	defer releasePreReg()
	inst, cancel, err := startSingBox(raw, c.policy)
	if err != nil {
		c.restoreLastGood()
		return err
	}
	c.inst = inst
	c.cancel = cancel
	c.builtUsers = append([]UserSpec(nil), live...)
	started, err := startPolicyFronts(c.policy, fronts)
	if err != nil {
		_ = c.stopLocked()
		c.restoreLastGood()
		return err
	}
	c.fronts = started
	c.rememberGood()
	return nil
}

func (c *singBoxCore) rememberGood() {
	c.lastUsers = applyDenied(c.users, c.denied)
	c.lastIn = append([]InboundSpec(nil), c.inbounds...)
	c.lastOut = append([]OutboundSpec(nil), c.outbounds...)
	c.lastRoutes = append([]RouteSpec(nil), c.routes...)
	c.lastDialStack = c.dialStack
}

func (c *singBoxCore) restoreLastGood() {
	if len(c.lastIn) == 0 && len(c.lastUsers) == 0 {
		return
	}
	live := liveUsers(c.lastUsers, c.denied, c.lastIn)
	attempted := c.dialStack
	c.dialStack = c.lastDialStack
	raw, n, fronts, err := c.buildConfig(live, c.lastIn, c.lastOut, c.lastRoutes)
	if err != nil || n == 0 {
		c.dialStack = attempted
		c.policy.setDialStack(c.dialStack)
		return
	}
	c.policy.sync(live, c.denied)
	c.policy.setDialStack(c.dialStack)
	releasePreReg := preRegisterFrontLoopbackPorts(fronts)
	defer releasePreReg()
	inst, cancel, err := startSingBox(raw, c.policy)
	if err != nil {
		c.dialStack = attempted
		c.policy.setDialStack(c.dialStack)
		return
	}
	c.inst = inst
	c.cancel = cancel
	c.builtUsers = append([]UserSpec(nil), live...)
	started, ferr := startPolicyFronts(c.policy, fronts)
	if ferr != nil {
		_ = c.stopLocked()
		c.dialStack = attempted
		c.policy.setDialStack(c.dialStack)
		return
	}
	c.fronts = started
	c.inbounds = append([]InboundSpec(nil), c.lastIn...)
}

func attachSingBoxTrackers(inst *box.Box, policy *policyEngine) {
	if inst == nil || policy == nil {
		return
	}
	inst.Router().AppendTracker(newIPLimitTracker(policy))
	inst.Router().AppendTracker(newQuotaTracker(policy))
}

func startSingBox(raw []byte, policy *policyEngine) (*box.Box, context.CancelFunc, error) {
	ctx, cancel := context.WithCancel(singBoxContextWithPolicy(context.Background(), policy))
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return nil, nil, err
	}
	// Attach trackers before inst.Start() spawns any listeners so there is
	// neither a startup policy-bypass window nor a race on Router.trackers.
	attachSingBoxTrackers(inst, policy)
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		cancel()
		return nil, nil, err
	}
	return inst, cancel, nil
}

func (c *singBoxCore) configJSON() ([]byte, error) {
	raw, _, _, err := c.buildConfig(liveUsers(c.users, c.denied, c.inbounds), c.inbounds, c.outbounds, c.routes)
	return raw, err
}

func (c *singBoxCore) buildConfig(users []UserSpec, inbounds []InboundSpec, outbounds []OutboundSpec, routes []RouteSpec) ([]byte, int, []frontSpec, error) {
	var items []map[string]any
	var fronts []frontSpec
	var policyTags []string
	var skipIP []string
	var meterTags []string
	var loopUsers []string
	listenTags := map[string][]string{}
	for i, in := range inbounds {
		tag := in.ID
		if tag == "" {
			tag = fmt.Sprintf("nodemgt-singbox-%d", i)
		}
		proto := strings.ToLower(in.Protocol)
		if proto == "" {
			proto = "socks"
		}
		switch proto {
		case "socks", "mixed", "http", "vless", "vmess", "trojan", "hysteria2", "tuic", "shadowsocks", "anytls":
		default:
			continue
		}
		granted := usersForInbound(users, in.ID)
		hosts := FrontListenHosts(inboundStack(in), in.Listen)
		if len(hosts) == 0 {
			continue
		}
		listenAddr := hosts[0]
		listenPort := in.Port
		var pendingFronts []frontSpec
		// SOCKS/HTTP/VLESS TCP+WS authenticate on the policy front and hold
		// IP from conn.RemoteAddr. Everything else authenticates inside
		// sing-box. Inbound PROXY protocol was removed in 1.6.0, so those
		// protocols must bind the public address or device limits see 127.0.0.1.
		public := singBoxPublicCore(in, users)
		isIdentity := !public && identityFront(in, users)
		preserveIdentity := isIdentity && inboundHasUserRoutes(routes, in.ID)
		var loopUser, loopPass, loopUUID string
		if isIdentity && !preserveIdentity {
			var err error
			switch proto {
			case "vless":
				if loopUUID, err = randomLoopbackUUID(); err != nil {
					return nil, 0, nil, err
				}
			case "http", "socks":
				if loopUser, err = randomHex16(); err != nil {
					return nil, 0, nil, err
				}
				if loopPass, err = randomHex16(); err != nil {
					return nil, 0, nil, err
				}
				loopUsers = append(loopUsers, loopUser)
			}
		}
		if !public {
			internalPort, err := reserveLoopbackPort()
			if err != nil {
				return nil, 0, nil, err
			}
			listenAddr = "127.0.0.1"
			listenPort = internalPort
			pendingFronts = inboundPublicFronts(
				in,
				net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", internalPort)),
				proto,
				users,
				false,
			)
			if isIdentity {
				pendingFronts = withFrontLoopbackAuth(pendingFronts, loopUser, loopPass, loopUUID)
				if preserveIdentity {
					pendingFronts = withFrontPreserveIdentity(pendingFronts, true)
				}
			}
		}
		item := map[string]any{
			"type":        proto,
			"tag":         tag,
			"listen":      listenAddr,
			"listen_port": listenPort,
		}
		if proto != "shadowsocks" && !identityFront(in, users) {
			if tls := singBoxTLS(in); tls != nil {
				item["tls"] = tls
			}
			if transport := singBoxTransport(in); transport != nil {
				item["transport"] = transport
			}
		}
		switch proto {
		case "socks", "mixed":
			authUsers := make([]map[string]string, 0, len(granted)+1)
			for _, u := range granted {
				authUsers = append(authUsers, proxyAuthUsers(u)...)
			}
			if len(authUsers) == 0 {
				continue
			}
			if isIdentity && !preserveIdentity && loopUser != "" {
				authUsers = []map[string]string{{"username": loopUser, "password": loopPass}}
			}
			item["users"] = authUsers
		case "http":
			authUsers := make([]map[string]string, 0, len(granted)+1)
			for _, u := range granted {
				authUsers = append(authUsers, proxyAuthUsers(u)...)
			}
			if len(authUsers) == 0 && (isIdentity || !inboundAllowTransparent(in)) {
				continue
			}
			if isIdentity && !preserveIdentity && loopUser != "" {
				authUsers = []map[string]string{{"username": loopUser, "password": loopPass}}
			}
			if len(authUsers) > 0 {
				item["users"] = authUsers
			}
		case "vless", "vmess":
			clients := make([]map[string]string, 0, len(granted)+1)
			for _, u := range granted {
				id := vlessUUID(u)
				if id == "" {
					continue
				}
				client := map[string]string{"uuid": id, "name": u.ID}
				if proto == "vless" {
					if flow := singBoxNormalizeFlow(u.Flow); flow != "" && inboundAllowsVLESSFlow(in) {
						client["flow"] = flow
					}
				}
				clients = append(clients, client)
			}
			if len(clients) == 0 {
				continue
			}
			if proto == "vless" && inboundAllowsVLESSFlow(in) {
				if flow := singBoxNormalizeFlow(inboundFlow(in)); flow != "" {
					clients = applyClientFlow(clients, flow)
				}
			}
			if proto == "vless" && isIdentity && !preserveIdentity && loopUUID != "" {
				clients = []map[string]string{{"uuid": loopUUID}}
			}
			item["users"] = clients
		case "trojan", "hysteria2", "anytls":
			pwds := make([]map[string]string, 0, len(granted))
			for _, u := range granted {
				if _, pass, ok := socksIdentity(u); ok {
					pwds = append(pwds, map[string]string{"name": u.ID, "password": pass})
				}
			}
			if len(pwds) == 0 {
				continue
			}
			item["users"] = pwds
			if proto == "anytls" {
				if scheme := settingString(in.SettingsJSON, "padding_scheme"); scheme != "" {
					item["padding_scheme"] = splitPaddingScheme(scheme)
				}
			}
			if proto == "hysteria2" {
				if obfs := singBoxHysteria2Obfs(settingString(in.SettingsJSON, "obfs_type"), settingString(in.SettingsJSON, "obfs_password")); obfs != nil {
					item["obfs"] = obfs
				}
			}
		case "tuic":
			tuicUsers := make([]map[string]string, 0, len(granted))
			for _, u := range granted {
				id := vlessUUID(u)
				if id == "" {
					id = strings.TrimSpace(u.UUID)
				}
				if id == "" {
					continue
				}
				entry := map[string]string{"name": u.ID, "uuid": id}
				if _, pass, ok := socksIdentity(u); ok {
					entry["password"] = pass
				}
				tuicUsers = append(tuicUsers, entry)
			}
			if len(tuicUsers) == 0 {
				continue
			}
			item["users"] = tuicUsers
		case "shadowsocks":
			ssItem, ok := ssSingBoxInbound(in, granted)
			if !ok {
				continue
			}
			for key, value := range ssItem {
				item[key] = value
			}
		}
		applySingBoxUDPFragment(item, in)
		listenHosts := []string{listenAddr}
		if public {
			listenHosts = publicListenHostsForProtocol(hosts, inboundListensTCP(in), inboundListensUDP(in))
		}
		for hi, host := range listenHosts {
			cloned := cloneAnyMap(item)
			cloned["listen"] = host
			useTag := tag
			if hi > 0 {
				useTag = fmt.Sprintf("%s-%d", tag, hi)
				cloned["tag"] = useTag
			}
			items = append(items, cloned)
			if in.ID != "" {
				listenTags[in.ID] = append(listenTags[in.ID], useTag)
			}
			if identityFront(in, users) {
				skipIP = append(skipIP, useTag)
			}
			if public && !policyExitNeededForRoutes(in, users, outbounds, routes) {
				meterTags = append(meterTags, useTag)
			}
		}
		if policyExitNeededForRoutes(in, users, outbounds, routes) {
			if extra := listenTags[in.ID]; len(extra) > 0 {
				policyTags = append(policyTags, extra...)
			} else {
				policyTags = append(policyTags, tag)
			}
		}
		if len(pendingFronts) > 0 {
			fronts = append(fronts, pendingFronts...)
		}
	}
	obs := singBoxOutbounds(outbounds)
	sniffRules := singBoxSniffRules(inbounds, listenTags)
	routeRules := singBoxRouteRules(routes, outbounds, listenTags, inbounds, users)
	if len(policyTags) > 0 {
		var extra []frontSpec
		var coreIn []map[string]any
		var err error
		obs, routeRules, extra, coreIn, err = attachPolicyExit(obs, routeRules, users, policyTags, outbounds)
		if err != nil {
			return nil, 0, nil, err
		}
		for _, ci := range coreIn {
			if t, _ := ci["tag"].(string); t != "" {
				skipIP = append(skipIP, t)
			}
		}
		loopUsers = append(loopUsers, loopUsersFromCoreIn(coreIn)...)
		items = append(items, coreIn...)
		fronts = append(fronts, extra...)
	}
	tagToIn := make(map[string]string, len(items))
	for inID, tags := range listenTags {
		for _, t := range tags {
			tagToIn[t] = inID
		}
	}
	c.policy.setInboundTags(tagToIn)
	c.policy.setLoopUsers(loopUsers)
	c.policy.setSkipCoreIP(skipIP)
	c.policy.setMeterCore(meterTags)
	cfg := map[string]any{
		"log":       map[string]any{"level": "error", "timestamp": false},
		"inbounds":  items,
		"outbounds": obs,
	}
	var route map[string]any
	var rules []map[string]any
	if len(items) > 0 {
		// Sniff runs first, then literal IMDS rules block immediately without
		// forcing local DNS resolution on transit proxy hops. Full DNS-resolved
		// IMDS + cross-core internal-loopback enforcement runs inside
		// safeDirectOutbound (covering direct, lite-fallback -> direct, and UDP).
		guarded := make([]map[string]any, 0, len(sniffRules)+len(routeRules)+2)
		guarded = append(guarded, sniffRules...)
		guarded = append(guarded,
			map[string]any{"domain_suffix": imdsBlockedDomains, "outbound": "block"},
			map[string]any{"ip_cidr": imdsBlockedCIDRs, "outbound": "block"},
		)
		guarded = append(guarded, routeRules...)
		rules = guarded
	} else {
		rules = append(sniffRules, routeRules...)
	}
	if len(rules) > 0 {
		route = map[string]any{"rules": rules, "final": "direct"}
		if sets := singBoxRuleSets(routes); len(sets) > 0 {
			route["rule_set"] = sets
		}
		cfg["route"] = route
	}
	applySingBoxDialStack(cfg, route, c.dialStack)
	raw, err := json.Marshal(cfg)
	return raw, len(items), fronts, err
}

func singBoxTransport(in InboundSpec) map[string]any {
	var stream map[string]any
	if strings.TrimSpace(in.StreamJSON) != "" {
		_ = json.Unmarshal([]byte(in.StreamJSON), &stream)
	}
	if stream == nil {
		return nil
	}
	network, _ := stream["network"].(string)
	switch strings.ToLower(network) {
	case "ws", "websocket":
		ws, _ := stream["wsSettings"].(map[string]any)
		item := map[string]any{"type": "ws"}
		if ws != nil {
			if path, _ := ws["path"].(string); path != "" {
				item["path"] = path
			}
			if host, _ := ws["host"].(string); host != "" {
				item["headers"] = map[string]any{"Host": host}
			}
			if headers, ok := ws["headers"].(map[string]any); ok {
				item["headers"] = headers
			}
		}
		return item
	case "grpc":
		grpc, _ := stream["grpcSettings"].(map[string]any)
		item := map[string]any{"type": "grpc"}
		if grpc != nil {
			if name, _ := grpc["serviceName"].(string); name != "" {
				item["service_name"] = name
			}
		}
		return item
	case "httpupgrade":
		httpUp, _ := stream["httpupgradeSettings"].(map[string]any)
		item := map[string]any{"type": "httpupgrade"}
		if httpUp != nil {
			if path, _ := httpUp["path"].(string); path != "" {
				item["path"] = path
			}
			if host, _ := httpUp["host"].(string); host != "" {
				item["host"] = host
			}
		}
		return item
	default:
		return nil
	}
}

func singBoxTLS(in InboundSpec) map[string]any {
	var stream map[string]any
	if strings.TrimSpace(in.StreamJSON) != "" {
		_ = json.Unmarshal([]byte(in.StreamJSON), &stream)
	}
	security, _ := stream["security"].(string)
	tls := map[string]any{}
	if in.CertPEM != "" && in.KeyPEM != "" {
		tls["enabled"] = true
		tls["certificate"] = []string{in.CertPEM}
		tls["key"] = []string{in.KeyPEM}
	}
	if tlsSettings, ok := stream["tlsSettings"].(map[string]any); ok {
		if name, _ := tlsSettings["serverName"].(string); name != "" {
			tls["server_name"] = name
		}
		if alpn, ok := tlsSettings["alpn"].([]any); ok {
			tls["alpn"] = alpn
		}
		tls["enabled"] = true
	}
	if strings.EqualFold(security, "reality") {
		tls["enabled"] = true
		reality, _ := stream["realitySettings"].(map[string]any)
		item := map[string]any{"enabled": true}
		if reality != nil {
			if dest, _ := reality["dest"].(string); dest != "" {
				item["handshake"] = singBoxHandshake(dest)
			}
			if key, _ := reality["privateKey"].(string); key != "" {
				item["private_key"] = key
			}
			if ids, ok := reality["shortIds"].([]any); ok {
				var shorts []string
				for _, id := range ids {
					if s, ok := id.(string); ok && s != "" {
						shorts = append(shorts, s)
					}
				}
				item["short_id"] = shorts
			}
			if name := firstString(reality["serverNames"]); name != "" {
				tls["server_name"] = name
			}
		}
		tls["reality"] = item
	}
	if len(tls) == 0 {
		return nil
	}
	if _, ok := tls["enabled"]; !ok {
		return nil
	}
	return tls
}

func singBoxOutbounds(rows []OutboundSpec) []map[string]any {
	out := []map[string]any{{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}}
	tags := outboundTagIndex(rows)
	for _, row := range rows {
		if !row.Enabled {
			continue
		}
		tag := outboundTag(row)
		switch strings.ToLower(row.Protocol) {
		case "freedom", "direct":
			out = append(out, map[string]any{"type": "direct", "tag": tag})
		case "blackhole", "block":
			out = append(out, map[string]any{"type": "block", "tag": tag})
		case "urltest", "failover":
			out = append(out, singBoxGroupOutbounds(row, tag, tags)...)
		default:
			out = append(out, singBoxProxyOutbound(row, tag, tags))
		}
	}
	return out
}

func outboundTag(row OutboundSpec) string {
	if row.Name != "" {
		return row.Name
	}
	return row.ID
}

func outboundTagIndex(rows []OutboundSpec) map[string]string {
	idx := map[string]string{}
	for _, row := range rows {
		tag := outboundTag(row)
		if row.ID != "" {
			idx[row.ID] = tag
		}
		if row.Name != "" {
			idx[row.Name] = tag
		}
	}
	return idx
}

func singBoxGroupOutbounds(row OutboundSpec, tag string, tags map[string]string) []map[string]any {
	spec := parseChainGroup(row)
	members := resolveMemberTags(spec.Members, tags)
	if len(members) == 0 {
		return nil
	}
	failover := spec.Strategy == "failover" || strings.EqualFold(row.Protocol, "failover")
	useDirect := spec.BackupDirect || spec.Fallback || (failover && len(members) == 1)
	outbounds := append([]string{}, members...)
	if useDirect {
		outbounds = append(outbounds, "direct")
	}
	item := map[string]any{
		"type":           liteFallbackType,
		"tag":            tag,
		"outbounds":      outbounds,
		"probe_url":      chainProbeURL,
		"probe_interval": spec.Interval,
		"members":        members,
	}
	if chainProbeUDP != "" {
		item["probe_udp"] = chainProbeUDP
	}
	if failover {
		item["failover"] = true
	}
	return []map[string]any{item}
}

func singBoxProxyOutbound(row OutboundSpec, tag string, tags map[string]string) map[string]any {
	var settings map[string]any
	_ = json.Unmarshal([]byte(row.SettingsJSON), &settings)
	if settings == nil {
		settings = map[string]any{}
	}
	proto := strings.ToLower(row.Protocol)
	item := map[string]any{"type": proto, "tag": tag}
	if addr, _ := settings["address"].(string); addr != "" {
		item["server"] = addr
	}
	if port := jsonPort(settings["port"]); port > 0 {
		item["server_port"] = port
	}
	switch proto {
	case "shadowsocks":
		method, _ := settings["ss_method"].(string)
		if method == "" {
			method = "2022-blake3-aes-128-gcm"
		}
		item["method"] = method
		if pass, _ := settings["password"].(string); pass != "" {
			item["password"] = pass
		}
		if network := ssOutboundNetwork(settings); network == "tcp" || network == "udp" {
			item["network"] = network
		}
	case "vless", "vmess":
		if uuid, _ := settings["uuid"].(string); uuid != "" {
			item["uuid"] = uuid
		}
		if proto == "vless" {
			if flow, _ := settings["flow"].(string); flow != "" {
				if flow = singBoxNormalizeFlow(flow); flow != "" {
					item["flow"] = flow
				}
			}
		}
	case "trojan", "anytls", "hysteria2":
		if pass, _ := settings["password"].(string); pass != "" {
			item["password"] = pass
		}
		if proto == "hysteria2" {
			obfsType, _ := settings["obfs_type"].(string)
			obfsPass, _ := settings["obfs_password"].(string)
			if obfs := singBoxHysteria2Obfs(obfsType, obfsPass); obfs != nil {
				item["obfs"] = obfs
			}
		}
	case "tuic":
		if uuid, _ := settings["uuid"].(string); uuid != "" {
			item["uuid"] = uuid
		}
		if pass, _ := settings["password"].(string); pass != "" {
			item["password"] = pass
		}
	case "socks", "http":
		if user, _ := settings["username"].(string); user != "" {
			item["username"] = user
		}
		if pass, _ := settings["password"].(string); pass != "" {
			item["password"] = pass
		}
	}
	if via, _ := settings["via_outbound"].(string); via != "" {
		if detour := tags[via]; detour != "" {
			item["detour"] = detour
		} else {
			item["detour"] = via
		}
	}
	if proto != "hysteria2" && proto != "tuic" {
		if transport := singBoxOutboundTransport(settings); transport != nil {
			item["transport"] = transport
		}
	}
	if tls := singBoxOutboundTLSForProto(proto, settings); tls != nil {
		item["tls"] = tls
	}
	return item
}

func singBoxRouteRules(routes []RouteSpec, outbounds []OutboundSpec, inboundTags map[string][]string, inbounds []InboundSpec, users []UserSpec) []map[string]any {
	tags := outboundTagIndex(outbounds)
	sorted := append([]RouteSpec(nil), routes...)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j].Priority < sorted[i].Priority {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	inboundByID := inboundSpecByID(inbounds)
	var rules []map[string]any
	for _, row := range sorted {
		if !row.Enabled {
			continue
		}
		rule, err := parseCompiledRouteRule(row.RuleJSON)
		if err != nil {
			continue
		}
		authUsers, ok := compileRouteAuthUsers(rule, inboundByID, users)
		if !ok {
			continue
		}
		item := map[string]any{}
		tag := tags[rule.OutboundID]
		if tag == "" {
			tag = strings.TrimSpace(rule.OutboundID)
		}
		if tag == "" {
			continue
		}
		item["outbound"] = tag
		if nets := splitCSV(rule.Network); len(nets) > 0 {
			item["network"] = nets
		}
		if rule.Protocol != "" {
			item["protocol"] = splitCSV(rule.Protocol)
		}
		ports, ranges := singBoxRulePorts(rule.Port)
		if len(ports) > 0 {
			item["port"] = ports
		}
		if len(ranges) > 0 {
			item["port_range"] = ranges
		}
		if sources := splitCSV(rule.Source); len(sources) > 0 {
			item["source_ip_cidr"] = sources
		}
		if tags := inboundAliasTags(rule.InboundID, inboundTags); len(tags) > 0 {
			item["inbound"] = tags
		}
		if len(authUsers) > 0 {
			item["auth_user"] = authUsers
		}
		geo := parseGeoMatch(splitCSV(rule.Domain), splitCSV(rule.IP))
		if geo.collapsed() {
			continue
		}
		rules = append(rules, mergeSingBoxGeo(item, geo))
	}
	return rules
}

func singBoxRulePorts(raw string) (ports []int, ranges []string) {
	for _, part := range splitCSV(raw) {
		if strings.ContainsAny(part, "-:") {
			ranges = append(ranges, strings.ReplaceAll(part, "-", ":"))
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n <= 0 || n > 65535 {
			continue
		}
		ports = append(ports, n)
	}
	return
}

func singBoxOutboundTLSForProto(proto string, settings map[string]any) map[string]any {
	if settings == nil {
		return nil
	}
	security := strings.ToLower(strings.TrimSpace(firstString(settings["security"])))
	if security != "tls" && security != "reality" {
		return nil
	}
	tls := map[string]any{"enabled": true}
	if sni := strings.TrimSpace(firstString(settings["sni"])); sni != "" {
		tls["server_name"] = sni
	}
	quicProto := strings.EqualFold(proto, "hysteria2") || strings.EqualFold(proto, "tuic")
	if !quicProto {
		fp := strings.TrimSpace(firstString(settings["fingerprint"]))
		if fp == "" && security == "reality" {
			fp = "chrome"
		}
		if fp != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
	}
	if insecure, ok := settings["insecure"].(bool); ok && insecure {
		tls["insecure"] = true
	}
	if pem := currentHopTLSRootPEM(); pem != "" {
		tls["certificate"] = []string{pem}
	}
	if alpn := splitCSV(firstString(settings["alpn"])); len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if security == "reality" {
		reality := map[string]any{"enabled": true}
		if pk := strings.TrimSpace(firstString(settings["reality_public_key"])); pk != "" {
			reality["public_key"] = pk
		}
		if sid := strings.TrimSpace(firstString(settings["reality_short_id"])); sid != "" {
			reality["short_id"] = sid
		}
		tls["reality"] = reality
	}
	return tls
}

func splitPaddingScheme(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	parts := strings.Split(raw, "\n")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func singBoxOutboundTransport(settings map[string]any) map[string]any {
	if settings == nil {
		return nil
	}
	transport, _ := settings["transport"].(string)
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "ws", "websocket":
		item := map[string]any{"type": "ws"}
		if path, _ := settings["ws_path"].(string); path != "" {
			item["path"] = path
		}
		if host, _ := settings["ws_host"].(string); host != "" {
			item["headers"] = map[string]any{"Host": host}
		}
		return item
	case "grpc":
		item := map[string]any{"type": "grpc"}
		name, _ := settings["grpc_service"].(string)
		if name == "" {
			name = "gun"
		}
		item["service_name"] = name
		return item
	case "httpupgrade":
		item := map[string]any{"type": "httpupgrade"}
		path := firstString(settings["http_path"])
		if path == "" {
			path = firstString(settings["ws_path"])
		}
		if path != "" {
			item["path"] = path
		}
		host := firstString(settings["http_host"])
		if host == "" {
			host = firstString(settings["ws_host"])
		}
		if host != "" {
			item["host"] = host
		}
		return item
	default:
		return nil
	}
}

func singBoxHandshake(dest string) map[string]any {
	host, port, err := net.SplitHostPort(dest)
	if err != nil {
		return map[string]any{"server": dest, "server_port": 443}
	}
	item := map[string]any{"server": host}
	if n, convErr := strconv.Atoi(port); convErr == nil && n > 0 {
		item["server_port"] = n
	} else {
		item["server_port"] = 443
	}
	return item
}

func singBoxSniffRules(inbounds []InboundSpec, inboundTags map[string][]string) []map[string]any {
	var out []map[string]any
	for _, in := range inbounds {
		var s struct {
			Sniffing bool `json:"sniffing"`
		}
		if strings.TrimSpace(in.SettingsJSON) == "" {
			continue
		}
		_ = json.Unmarshal([]byte(in.SettingsJSON), &s)
		if !s.Sniffing || strings.TrimSpace(in.ID) == "" {
			continue
		}
		tags := inboundAliasTags(in.ID, inboundTags)
		if len(tags) == 0 {
			continue
		}
		out = append(out, map[string]any{
			"inbound": tags,
			"action":  "sniff",
		})
	}
	return out
}

func firstString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []string:
		if len(t) > 0 {
			return t[0]
		}
	case []any:
		if len(t) > 0 {
			if s, ok := t[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

func singBoxHysteria2Obfs(obfsType, obfsPassword string) map[string]any {
	if !strings.EqualFold(strings.TrimSpace(obfsType), "salamander") {
		return nil
	}
	pass := strings.TrimSpace(obfsPassword)
	if pass == "" {
		return nil
	}
	return map[string]any{
		"type":     "salamander",
		"password": pass,
	}
}

func applySingBoxUDPFragment(item map[string]any, in InboundSpec) {
	if !inboundListensUDP(in) {
		return
	}
	v := settingBool(in.SettingsJSON, "udp_fragment")
	if v == nil {
		return
	}
	item["udp_fragment"] = *v
}

func inboundListensUDP(in InboundSpec) bool {
	switch strings.ToLower(strings.TrimSpace(in.Protocol)) {
	case "hysteria2", "tuic":
		return true
	case "shadowsocks":
		return ssListenNetwork(in) != "tcp"
	default:
		return false
	}
}

func inboundListensTCP(in InboundSpec) bool {
	switch strings.ToLower(strings.TrimSpace(in.Protocol)) {
	case "hysteria2", "tuic":
		return false
	case "shadowsocks":
		return ssListenNetwork(in) != "udp"
	default:
		return true
	}
}

func udpInbound(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "hysteria2", "tuic", "shadowsocks":
		return true
	default:
		return false
	}
}

func singBoxPublicCore(in InboundSpec, users []UserSpec) bool {
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if proto == "" {
		proto = "socks"
	}
	return udpInbound(proto) || coreOwnedTLS(in, users) || !identityFront(in, users)
}
