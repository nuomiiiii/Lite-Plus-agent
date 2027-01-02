package coreadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
)

func init() {
	linkedXray = func() Core { return newXrayCore() }
}

type xrayCore struct {
	mu              sync.Mutex
	inst            *xraycore.Instance
	cancelInstance  context.CancelFunc
	users           []UserSpec
	inbounds        []InboundSpec
	outbounds       []OutboundSpec
	routes          []RouteSpec
	reverse         []v2.ReverseForward
	denied          map[string]struct{}
	builtUsers      []UserSpec
	lastUsers       []UserSpec
	lastIn          []InboundSpec
	lastOut         []OutboundSpec
	lastRoutes      []RouteSpec
	lastReverse     []v2.ReverseForward
	lastInboundTags map[string][]string
	dialStack       string
	lastDialStack   string
	dohServers      []string
	lastDoHServers  []string
	fronts          []*spliceFront
	policy          *policyEngine
}

func (c *xrayCore) SetReverseForwarding(rows []v2.ReverseForward) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reverse = slices.Clone(rows)
}

func (c *xrayCore) SetForwarding(outbounds []OutboundSpec, routes []RouteSpec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outbounds = append([]OutboundSpec(nil), outbounds...)
	c.routes = append([]RouteSpec(nil), routes...)
}

func (c *xrayCore) SetDialStack(stack string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dialStack = NormalizeDialStack(stack)
	c.policy.setDialStack(c.dialStack)
}

func (c *xrayCore) SetXrayDoH(servers []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dohServers = slices.Clone(servers)
}

func newXrayCore() *xrayCore {
	return &xrayCore{denied: map[string]struct{}{}, policy: newPolicyEngineWithRole("xray")}
}

func (c *xrayCore) Name() string    { return "xray" }
func (c *xrayCore) Version() string { return XrayVersion }
func (c *xrayCore) Linked() bool    { return true }

func (c *xrayCore) LiveInbounds() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inst != nil && len(c.lastInboundTags) > 0
}

func (c *xrayCore) Start(_ context.Context, inbounds []InboundSpec) error {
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
	c.inbounds = coreInbounds("xray", inbounds)
	if err := c.applyIfChangedLocked(); err != nil {
		c.denied = prevDenied
		c.users = append([]UserSpec(nil), c.lastUsers...)
		c.outbounds = append([]OutboundSpec(nil), c.lastOut...)
		c.routes = append([]RouteSpec(nil), c.lastRoutes...)
		c.reverse = slices.Clone(c.lastReverse)
		c.dohServers = slices.Clone(c.lastDoHServers)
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

func (c *xrayCore) Stop() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	nodeExec.clearRole("xray", c.policy)
	c.lastInboundTags = nil
	return c.stopLocked()
}

func (c *xrayCore) StageUsers(users []UserSpec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.users = append([]UserSpec(nil), users...)
}

func (c *xrayCore) ApplyUsers(users []UserSpec) error {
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

func (c *xrayCore) CloseUserSessions(userID string) error {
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
	if c.inst != nil {
		removeXrayUser(c.inst, userID)
	}
	return nil
}

func (c *xrayCore) ClearUserIPs(userID string) {
	c.policy.clearUserIPs(userID)
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	if inst == nil {
		return
	}
	if feat := inst.GetFeature(stats.ManagerType()); feat != nil {
		if mgr, ok := feat.(stats.Manager); ok && mgr != nil {
			mgr.VisitOnlineMaps(func(name string, om stats.OnlineMap) bool {
				parts := strings.Split(name, ">>>")
				if len(parts) != 3 || parts[0] != "user" || parts[2] != "online" {
					return true
				}
				rawUser := strings.TrimSpace(parts[1])
				if rawUser == "" || c.policy.isLoopUser(rawUser) {
					return true
				}
				if c.policy.mapStatName(rawUser) != strings.TrimSpace(userID) {
					return true
				}
				var drop []string
				om.ForEach(func(ip string, _ int64) bool {
					drop = append(drop, ip)
					return true
				})
				for _, ip := range drop {
					om.RemoveIP(ip)
				}
				return true
			})
		}
	}
}

const presenceFresh = 45 * time.Second

func (c *xrayCore) TakeSnapshots() []Snapshot {
	return c.policy.snapshots()
}

func (c *xrayCore) AcknowledgeUsage() {
	c.policy.ack()
}

func (c *xrayCore) AcknowledgeUsageItem(userID string, maxBytes int64) int64 {
	return c.policy.ackUser(userID, maxBytes)
}

func (c *xrayCore) AcknowledgeUsageTuple(userID string, maxBilled, maxUp, maxDown int64) (int64, int64, int64) {
	return c.policy.ackUserTuple(userID, maxBilled, maxUp, maxDown)
}

func (c *xrayCore) DiscardUserUsage(userID string) {
	c.policy.discardUser(userID)
}

func (c *xrayCore) Presence() []Presence {
	out := c.policy.presence()
	unacked := c.policy.unackedActivityUsers()
	c.mu.Lock()
	defer c.mu.Unlock()
	byID := map[string]Presence{}
	for _, row := range out {
		byID[row.UserID] = row
	}
	now := time.Now().UTC()
	if c.inst != nil {
		if feat := c.inst.GetFeature(stats.ManagerType()); feat != nil {
			if mgr, ok := feat.(stats.Manager); ok && mgr != nil {
				mgr.VisitOnlineMaps(func(name string, om stats.OnlineMap) bool {
					parts := strings.Split(name, ">>>")
					if len(parts) != 3 || parts[0] != "user" || parts[2] != "online" {
						return true
					}
					rawUser := strings.TrimSpace(parts[1])
					if rawUser == "" || c.policy.isLoopUser(rawUser) {
						return true
					}
					id := c.policy.mapStatName(rawUser)
					clearedAt := c.policy.ipClearedAt(id)
					row := byID[id]
					row.UserID = id
					om.ForEach(func(ip string, unix int64) bool {
						ip = publicPresenceIP(ip)
						if ip == "" {
							return true
						}
						seen := presenceIPAt(ip, unix, now)
						if !clearedAt.IsZero() && !seen.SeenAt.After(clearedAt) {
							return true
						}
						if now.Sub(seen.SeenAt) > presenceFresh {
							return true
						}
						row.Online = true
						row.IPs = mergePresenceIP(row.IPs, seen)
						return true
					})
					byID[id] = row
					return true
				})
			}
		}
	}
	for id := range unacked {
		row := byID[id]
		row.UserID = id
		row.Online = true
		byID[id] = row
	}
	rows := make([]Presence, 0, len(byID))
	for _, row := range byID {
		rows = append(rows, row)
	}
	return rows
}

// A reverse credential keeps the VLESS listener alive with zero ordinary users.
// The last removal still needs to reach Xray's UserManager.
func (c *xrayCore) inboundActiveLocked(in InboundSpec, users []UserSpec) bool {
	if inboundHasActiveUsers(in, users, true) {
		return true
	}
	return in.ID != "" && slices.ContainsFunc(c.reverse, func(row v2.ReverseForward) bool {
		return row.InboundID == in.ID && row.Enabled && row.UUID != ""
	})
}

func (c *xrayCore) matchesBuiltTopologyLocked(nextUsers []UserSpec) bool {
	if c.inst == nil || len(c.inbounds) == 0 {
		return true
	}
	nextLive := mergeInboundAccountUsers(nextUsers, c.inbounds)
	for _, in := range c.inbounds {
		if identityFront(in, c.builtUsers) != identityFront(in, nextLive) ||
			coreOwnedTLS(in, c.builtUsers) != coreOwnedTLS(in, nextLive) ||
			c.inboundActiveLocked(in, c.builtUsers) != c.inboundActiveLocked(in, nextLive) {
			return false
		}
	}
	return true
}

func (c *xrayCore) applyIfChangedLocked() error {
	nextUsers := applyDenied(c.users, c.denied)
	if !coreShouldRestart(c.inst != nil, c.inbounds, c.lastIn, nextUsers, c.lastUsers, c.outbounds, c.lastOut, c.routes, c.lastRoutes) &&
		slices.Equal(c.reverse, c.lastReverse) &&
		(c.inst != nil || !reverseHomeActive(c.reverse)) &&
		c.dialStack == c.lastDialStack &&
		slices.Equal(c.dohServers, c.lastDoHServers) &&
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

func (c *xrayCore) tryDynamicUserSyncLocked(nextUsers []UserSpec) bool {
	if c.inst == nil || len(c.inbounds) == 0 {
		return false
	}
	if !inboundSpecsEqual(c.inbounds, c.lastIn) ||
		!slices.Equal(c.reverse, c.lastReverse) ||
		!outboundSpecsEqual(c.outbounds, c.lastOut) ||
		!routeSpecsEqual(c.routes, c.lastRoutes) ||
		c.dialStack != c.lastDialStack ||
		!slices.Equal(c.dohServers, c.lastDoHServers) {
		return false
	}
	builtLive := c.builtUsers
	prevLive := mergeInboundAccountUsers(c.lastUsers, c.lastIn)
	nextLive := mergeInboundAccountUsers(nextUsers, c.inbounds)
	seenKeys := make(map[string]struct{}, len(c.inbounds))
	for _, in := range c.inbounds {
		specKey := inboundSpecKey(in)
		if _, dup := seenKeys[specKey]; dup {
			return false
		}
		seenKeys[specKey] = struct{}{}
		if identityFront(in, builtLive) != identityFront(in, nextLive) ||
			coreOwnedTLS(in, builtLive) != coreOwnedTLS(in, nextLive) {
			return false
		}
		wasActive := c.inboundActiveLocked(in, builtLive)
		nowActive := c.inboundActiveLocked(in, nextLive)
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
		if len(c.lastInboundTags[specKey]) == 0 {
			return false
		}
		for _, u := range usersForInbound(nextLive, in.ID) {
			if _, _, ok := xrayMemoryUser(in, u); !ok {
				return false
			}
		}
	}
	for _, in := range c.inbounds {
		if !c.inboundActiveLocked(in, nextLive) || identityFront(in, nextLive) {
			continue
		}
		specKey := inboundSpecKey(in)
		prevGranted := usersForInbound(prevLive, in.ID)
		nextGranted := usersForInbound(nextLive, in.ID)
		if !syncXrayInboundUsers(c.inst, c.lastInboundTags[specKey], in, prevGranted, nextGranted) {
			return false
		}
	}
	c.policy.sync(nextLive, c.denied)
	evictChangedOrDeadUsers(c.policy, prevLive, nextLive)
	c.rememberGood()
	return true
}

func (c *xrayCore) stopLocked() error {
	if c.cancelInstance != nil {
		c.cancelInstance()
		c.cancelInstance = nil
	}
	for _, front := range c.fronts {
		front.close()
	}
	c.fronts = nil
	if c.inst == nil {
		return nil
	}
	inst := c.inst
	c.inst = nil
	err := inst.Close()
	clearXraySystemDialer(inst)
	return err
}

func (c *xrayCore) startInstanceLocked(raw []byte) error {
	// Closing Xray stops Reverse's scheduler. Cancel its context as well
	// to end VLESS streams that have already been established.
	ctx, cancel := context.WithCancel(context.Background())
	inst, err := startXrayInstance(ctx, raw, c.policy)
	if err != nil {
		cancel()
		return err
	}
	c.inst, c.cancelInstance = inst, cancel
	return nil
}

func (c *xrayCore) restartLocked() error {
	live := liveUsers(c.users, c.denied, c.inbounds)
	raw, n, fronts, err := c.buildConfigWithReverse(live, c.inbounds, c.outbounds, c.routes, c.reverse)
	if err != nil {
		c.dialStack = c.lastDialStack
		c.policy.setDialStack(c.dialStack)
		return err
	}
	_ = c.stopLocked()
	if n == 0 && !reverseHomeActive(c.reverse) {
		c.builtUsers = nil
		c.lastInboundTags = nil
		c.rememberGood()
		return nil
	}
	c.policy.sync(live, c.denied)
	c.policy.setDialStack(c.dialStack)
	releasePreReg := preRegisterFrontLoopbackPorts(fronts)
	defer releasePreReg()
	if err := c.startInstanceLocked(raw); err != nil {
		c.restoreLastGood()
		return err
	}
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

func (c *xrayCore) rememberGood() {
	c.lastUsers = applyDenied(c.users, c.denied)
	c.lastIn = append([]InboundSpec(nil), c.inbounds...)
	c.lastOut = append([]OutboundSpec(nil), c.outbounds...)
	c.lastRoutes = append([]RouteSpec(nil), c.routes...)
	c.lastReverse = slices.Clone(c.reverse)
	c.lastDialStack = c.dialStack
	c.lastDoHServers = slices.Clone(c.dohServers)
}

func (c *xrayCore) restoreLastGood() {
	if len(c.lastIn) == 0 && !reverseHomeActive(c.lastReverse) {
		return
	}
	live := liveUsers(c.lastUsers, c.denied, c.lastIn)
	attempted := c.dialStack
	c.dialStack = c.lastDialStack
	attemptedDoH := c.dohServers
	c.dohServers = slices.Clone(c.lastDoHServers)
	raw, n, fronts, err := c.buildConfigWithReverse(live, c.lastIn, c.lastOut, c.lastRoutes, c.lastReverse)
	if err != nil || (n == 0 && !reverseHomeActive(c.lastReverse)) {
		c.dohServers = attemptedDoH
		c.dialStack = attempted
		c.policy.setDialStack(c.dialStack)
		return
	}
	c.policy.sync(live, c.denied)
	c.policy.setDialStack(c.dialStack)
	releasePreReg := preRegisterFrontLoopbackPorts(fronts)
	defer releasePreReg()
	if err := c.startInstanceLocked(raw); err != nil {
		c.dohServers = attemptedDoH
		c.dialStack = attempted
		c.policy.setDialStack(c.dialStack)
		return
	}
	c.builtUsers = append([]UserSpec(nil), live...)
	started, ferr := startPolicyFronts(c.policy, fronts)
	if ferr != nil {
		_ = c.stopLocked()
		c.dohServers = attemptedDoH
		c.dialStack = attempted
		c.policy.setDialStack(c.dialStack)
		return
	}
	c.fronts = started
	c.inbounds = append([]InboundSpec(nil), c.lastIn...)
}

func (c *xrayCore) configJSON() ([]byte, error) {
	raw, _, _, err := c.buildConfigWithReverse(liveUsers(c.users, c.denied, c.inbounds), c.inbounds, c.outbounds, c.routes, c.reverse)
	return raw, err
}

func reserveLoopbackPort() (int, error) {
	for i := 0; i < 16; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		if !isInternalLoopbackPort(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("failed to reserve unused loopback port")
}

func (c *xrayCore) buildConfig(users []UserSpec, inbounds []InboundSpec, outbounds []OutboundSpec, routes []RouteSpec) ([]byte, int, []frontSpec, error) {
	return c.buildConfigWithReverse(users, inbounds, outbounds, routes, nil)
}

func (c *xrayCore) buildConfigWithReverse(users []UserSpec, inbounds []InboundSpec, outbounds []OutboundSpec, routes []RouteSpec, reverse []v2.ReverseForward) ([]byte, int, []frontSpec, error) {
	var items []map[string]any
	var fronts []frontSpec
	var skipIP []string
	var meterTags []string
	var loopUsers []string
	var internalPorts []int
	listenTags := map[string][]string{}
	builtTags := map[string][]string{}
	for i, in := range inbounds {
		specKey := inboundSpecKey(in)
		tag := in.ID
		if tag == "" {
			tag = fmt.Sprintf("nodemgt-xray-%d", i)
		}
		proto := strings.ToLower(in.Protocol)
		if proto == "" {
			proto = "socks"
		}
		granted := usersForInbound(users, in.ID)
		accounts := make([]map[string]string, 0, len(granted)+1)
		clients := make([]map[string]string, 0, len(granted)+1)
		allowsFlow := proto == "vless" && inboundAllowsVLESSFlow(in)
		for _, u := range granted {
			accounts = append(accounts, proxyAccounts(u)...)
			if id := vlessUUID(u); id != "" {
				client := map[string]string{"id": id, "email": u.ID}
				if allowsFlow && u.Flow != "" {
					client["flow"] = u.Flow
				}
				clients = append(clients, client)
			}
		}
		liveClients := clients
		if allowsFlow {
			if flow := inboundFlow(in); flow != "" {
				liveClients = applyClientFlow(clients, flow)
			}
		}
		public := coreOwnedTLS(in, users) || udpInbound(proto)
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
		var listenHosts []string
		var listenPort int
		if public {
			listenHosts = publicCoreListenHosts(FrontListenHosts(inboundStack(in), in.Listen), "tcp")
			if len(listenHosts) == 0 {
				continue
			}
			listenPort = in.Port
		} else {
			internalPort, err := reserveLoopbackPort()
			if err != nil {
				return nil, 0, nil, err
			}
			listenHosts = []string{"127.0.0.1"}
			listenPort = internalPort
			internalPorts = append(internalPorts, internalPort)
		}
		item := map[string]any{}
		if sniff := xraySniffing(in); sniff != nil {
			item["sniffing"] = sniff
		}
		switch proto {
		case "vless":
			coreClients := make([]any, 0, len(liveClients)+1)
			for _, client := range liveClients {
				coreClients = append(coreClients, client)
			}
			for _, tunnel := range reverse {
				if tunnel.InboundID != in.ID || !tunnel.Enabled {
					continue
				}
				if !public || !inboundReality(in) || tunnel.UUID == "" {
					return nil, 0, nil, fmt.Errorf("invalid VLESS reverse inbound %s", in.ID)
				}
				coreClients = append(coreClients, map[string]any{
					"id": tunnel.UUID, "flow": tunnel.Flow,
					"reverse": map[string]any{"tag": reverseTag(tunnel.ID)},
				})
			}
			if len(coreClients) == 0 {
				continue
			}
			if isIdentity && !preserveIdentity && loopUUID != "" {
				coreClients = []any{map[string]string{"id": loopUUID}}
			}
			item["protocol"] = "vless"
			item["settings"] = map[string]any{"clients": coreClients, "decryption": "none"}
		case "vmess":
			if len(liveClients) == 0 {
				continue
			}
			item["protocol"] = "vmess"
			item["settings"] = map[string]any{"clients": liveClients}
		case "trojan":
			trojanUsers := make([]map[string]string, 0, len(granted))
			for _, u := range granted {
				if _, pass, ok := socksIdentity(u); ok {
					trojanUsers = append(trojanUsers, map[string]string{"password": pass, "email": u.ID})
				}
			}
			if len(trojanUsers) == 0 {
				continue
			}
			item["protocol"] = "trojan"
			item["settings"] = map[string]any{"clients": trojanUsers}
		case "shadowsocks":
			_, ssSettings, ok := ssXrayClients(in, granted)
			if !ok {
				continue
			}
			item["protocol"] = "shadowsocks"
			item["settings"] = ssSettings
		case "http":
			httpAccounts := make([]map[string]string, 0, len(granted)+1)
			for _, u := range granted {
				httpAccounts = append(httpAccounts, proxyAccounts(u)...)
			}
			if len(httpAccounts) == 0 && (isIdentity || !inboundAllowTransparent(in)) {
				continue
			}
			if isIdentity && !preserveIdentity && loopUser != "" {
				httpAccounts = []map[string]string{{"user": loopUser, "pass": loopPass}}
			}
			item["protocol"] = "http"
			httpSettings := map[string]any{"accounts": httpAccounts}
			if inboundAllowTransparent(in) {
				httpSettings["allowTransparent"] = true
			}
			item["settings"] = httpSettings
		case "socks":
			if len(accounts) == 0 {
				continue
			}
			coreAccounts := accounts
			if isIdentity && !preserveIdentity && loopUser != "" {
				coreAccounts = []map[string]string{{"user": loopUser, "pass": loopPass}}
			}
			item["protocol"] = "socks"
			item["settings"] = map[string]any{"auth": "password", "accounts": coreAccounts, "udp": false}
		default:
			continue
		}
		if proto == "shadowsocks" {
			prevCount := len(items)
			var err error
			var ssPort int
			items, meterTags, fronts, ssPort, err = appendXrayShadowsocks(in, tag, item, users, listenTags, items, meterTags, fronts)
			if err != nil {
				return nil, 0, nil, err
			}
			if ssPort > 0 {
				internalPorts = append(internalPorts, ssPort)
			}
			for _, added := range items[prevCount:] {
				if t, _ := added["tag"].(string); t != "" {
					builtTags[specKey] = append(builtTags[specKey], t)
				}
			}
			continue
		}
		for hi, host := range listenHosts {
			cloned := cloneAnyMap(item)
			useTag := tag
			if hi > 0 {
				useTag = fmt.Sprintf("%s-%d", tag, hi)
			}
			cloned["tag"] = useTag
			cloned["listen"] = host
			cloned["port"] = listenPort
			if proto != "shadowsocks" && !identityFront(in, users) {
				stream := xrayStreamSettings(in)
				if !public {
					stream = enableXrayProxyProtocol(stream)
				}
				if stream != nil {
					cloned["streamSettings"] = stream
				}
			}
			items = append(items, cloned)
			builtTags[specKey] = append(builtTags[specKey], useTag)
			if in.ID != "" {
				listenTags[in.ID] = append(listenTags[in.ID], useTag)
			}
			if identityFront(in, users) {
				skipIP = append(skipIP, useTag)
			} else {
				meterTags = append(meterTags, useTag)
			}
		}
		if !public {
			inFronts := inboundPublicFronts(
				in,
				net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", listenPort)),
				proto,
				users,
				true,
			)
			if isIdentity {
				inFronts = withFrontLoopbackAuth(inFronts, loopUser, loopPass, loopUUID)
				if preserveIdentity {
					inFronts = withFrontPreserveIdentity(inFronts, true)
				}
			}
			fronts = append(fronts, inFronts...)
		}
	}
	allInternalPorts := snapshotInternalLoopbackPorts(internalPorts...)
	obs := xrayOutbounds(outbounds, allInternalPorts)
	rules := xrayRouteRules(routes, outbounds, listenTags, inbounds, users)
	applyXrayDialStack(obs, c.dialStack)
	reverseOut, reverseRules, err := xrayReverseForwarding(reverse, listenTags, c.dialStack)
	if err != nil {
		return nil, 0, nil, err
	}
	obs = append(obs, reverseOut...)
	rules = mergeXrayReverseRules(reverse, listenTags, reverseRules, rules)
	c.lastInboundTags = builtTags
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
		"log":   map[string]any{"loglevel": "error"},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{"statsUserOnline": true},
			},
		},
		"inbounds":  items,
		"outbounds": obs,
	}
	if len(c.dohServers) > 0 {
		const dnsTag = "nodemgt-doh"
		servers := make([]any, 0, len(c.dohServers)+1)
		routedDoH := false
		for _, address := range c.dohServers {
			// Xray gives localhost priority for local hostnames. Match those
			// names with the configured DoH servers first as well.
			servers = append(servers, map[string]any{
				"address": address,
				"domains": []string{"regexp:^.+$"},
			})
			routedDoH = routedDoH || strings.HasPrefix(address, "https://")
		}
		cfg["dns"] = map[string]any{"servers": append(servers, "localhost"), "tag": dnsTag}
		if routedDoH {
			directTag := dnsTag + "-direct"
			for slices.ContainsFunc(obs, func(ob map[string]any) bool { return ob["tag"] == directTag }) {
				directTag += "-"
			}
			// Keep configured routing precedence. The default path resolves
			// the resolver hostname with system DNS to avoid a recursive lookup.
			cfg["outbounds"] = append(obs, map[string]any{
				"tag":      directTag,
				"protocol": "freedom",
				"settings": map[string]any{
					"domainStrategy": "AsIs",
					"finalRules":     xrayFreedomFinalRules(allInternalPorts),
				},
			})
			rules = append(rules, map[string]any{
				"type": "field", "inboundTag": []string{dnsTag}, "outboundTag": directTag,
			})
		}
	}
	balancers, observatory := xrayBalancers(outbounds)
	if len(items) > 0 {
		rules = append([]map[string]any{{
			"type":        "field",
			"domain":      imdsBlockedDomains,
			"outboundTag": "block",
		}}, rules...)
	}
	if len(rules) > 0 || len(balancers) > 0 {
		routing := map[string]any{"domainStrategy": "AsIs"}
		if len(rules) > 0 {
			routing["rules"] = rules
		}
		if len(balancers) > 0 {
			routing["balancers"] = balancers
		}
		cfg["routing"] = routing
	}
	if observatory != nil {
		cfg["observatory"] = observatory
	}
	raw, err := json.Marshal(cfg)
	return raw, len(items), fronts, err
}

// appendXrayShadowsocks splits SS so TCP is spliced in front of a loopback
// inbound (PROXY protocol keeps the client IP) while UDP stays on the core.
// xray-core SS 2022 CopyConn never closes the public TCP socket, which left
// inbound connections in CLOSE-WAIT; the splice front half-closes and reaps
// them. UDP has no CLOSE-WAIT and cannot use PROXY.
func appendXrayShadowsocks(in InboundSpec, tag string, item map[string]any, users []UserSpec, listenTags map[string][]string, items []map[string]any, meterTags []string, fronts []frontSpec) ([]map[string]any, []string, []frontSpec, int, error) {
	record := func(useTag string) {
		if in.ID != "" {
			listenTags[in.ID] = append(listenTags[in.ID], useTag)
		}
		meterTags = append(meterTags, useTag)
	}
	wantTCP := ssWantsTCP(in)
	var ssInternalPort int
	if wantTCP {
		internalPort, err := reserveLoopbackPort()
		if err != nil {
			return items, meterTags, fronts, 0, err
		}
		ssInternalPort = internalPort
		cloned := withSSNetwork(item, "tcp")
		cloned["tag"] = tag
		cloned["listen"] = "127.0.0.1"
		cloned["port"] = internalPort
		cloned["streamSettings"] = enableXrayProxyProtocol(map[string]any{"network": "tcp"})
		items = append(items, cloned)
		record(tag)
		fronts = append(fronts, inboundPublicFronts(
			in,
			net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", internalPort)),
			"shadowsocks",
			users,
			true,
		)...)
	}
	if ssWantsUDP(in) {
		udpTag := tag
		if wantTCP {
			udpTag = tag + "-udp"
		}
		hosts := publicCoreListenHosts(FrontListenHosts(inboundStack(in), in.Listen), "udp")
		if len(hosts) == 0 {
			return items, meterTags, fronts, ssInternalPort, nil
		}
		for hi, host := range hosts {
			cloned := withSSNetwork(item, "udp")
			useTag := udpTag
			if hi > 0 {
				useTag = fmt.Sprintf("%s-%d", udpTag, hi)
			}
			cloned["tag"] = useTag
			cloned["listen"] = host
			cloned["port"] = in.Port
			items = append(items, cloned)
			record(useTag)
		}
	}
	return items, meterTags, fronts, ssInternalPort, nil
}

func withSSNetwork(item map[string]any, network string) map[string]any {
	cloned := cloneAnyMap(item)
	settings, _ := cloned["settings"].(map[string]any)
	if settings == nil {
		settings = map[string]any{}
		cloned["settings"] = settings
	}
	settings["network"] = network
	return cloned
}

func xrayStreamSettings(in InboundSpec) map[string]any {
	var stream map[string]any
	if strings.TrimSpace(in.StreamJSON) != "" {
		_ = json.Unmarshal([]byte(in.StreamJSON), &stream)
	}
	if stream == nil {
		if in.CertPEM == "" || in.KeyPEM == "" {
			return nil
		}
		stream = map[string]any{"network": "tcp", "security": "tls"}
	}
	delete(stream, "stack")
	if sockopt, ok := stream["sockopt"].(map[string]any); ok {
		delete(sockopt, "v6only")
		if len(sockopt) == 0 {
			delete(stream, "sockopt")
		} else {
			stream["sockopt"] = sockopt
		}
	}
	if in.CertPEM != "" && in.KeyPEM != "" {
		tls, _ := stream["tlsSettings"].(map[string]any)
		if tls == nil {
			tls = map[string]any{}
		}
		tls["certificates"] = []map[string]any{{
			"certificate": splitPEM(in.CertPEM),
			"key":         splitPEM(in.KeyPEM),
		}}
		stream["tlsSettings"] = tls
		if _, ok := stream["security"]; !ok || stream["security"] == "" || stream["security"] == "none" {
			stream["security"] = "tls"
		}
	}
	if len(stream) == 0 {
		return nil
	}
	return stream
}

func enableXrayProxyProtocol(stream map[string]any) map[string]any {
	if stream == nil {
		stream = map[string]any{}
	}
	network := strings.ToLower(strings.TrimSpace(fmt.Sprint(stream["network"])))
	if network == "<nil>" {
		network = ""
	}
	switch network {
	case "ws", "websocket":
		ws, _ := stream["wsSettings"].(map[string]any)
		if ws == nil {
			ws = map[string]any{}
		}
		ws["acceptProxyProtocol"] = true
		stream["wsSettings"] = ws
	case "httpupgrade":
		hu, _ := stream["httpupgradeSettings"].(map[string]any)
		if hu == nil {
			hu = map[string]any{}
		}
		hu["acceptProxyProtocol"] = true
		stream["httpupgradeSettings"] = hu
	case "grpc", "gun", "xhttp", "splithttp":
		sock, _ := stream["sockopt"].(map[string]any)
		if sock == nil {
			sock = map[string]any{}
		}
		sock["acceptProxyProtocol"] = true
		stream["sockopt"] = sock
	default:
		if network == "" {
			stream["network"] = "tcp"
		}
		tcp, _ := stream["tcpSettings"].(map[string]any)
		if tcp == nil {
			tcp = map[string]any{}
		}
		tcp["acceptProxyProtocol"] = true
		stream["tcpSettings"] = tcp
	}
	return stream
}

func xraySniffing(in InboundSpec) map[string]any {
	var s struct {
		Sniffing     bool   `json:"sniffing"`
		DestOverride string `json:"dest_override"`
		RouteOnly    bool   `json:"route_only"`
		Security     string `json:"security"`
		Flow         string `json:"flow"`
	}
	if strings.TrimSpace(in.SettingsJSON) == "" {
		return nil
	}
	_ = json.Unmarshal([]byte(in.SettingsJSON), &s)
	if !s.Sniffing {
		return nil
	}
	dest := splitCSV(s.DestOverride)
	if len(dest) == 0 {
		dest = []string{"http", "tls", "quic"}
	}
	routeOnly := s.RouteOnly
	flow := inboundFlow(in)
	if flow == "" {
		flow = s.Flow
	}
	if strings.EqualFold(strings.TrimSpace(s.Security), "reality") || strings.Contains(strings.ToLower(flow), "vision") {
		routeOnly = true
	}
	return map[string]any{"enabled": true, "destOverride": dest, "routeOnly": routeOnly}
}

func inboundFlow(in InboundSpec) string {
	if in.Flow != "" {
		return in.Flow
	}
	return settingString(in.SettingsJSON, "flow")
}

func applyClientFlow(clients []map[string]string, flow string) []map[string]string {
	out := make([]map[string]string, 0, len(clients))
	for _, client := range clients {
		next := map[string]string{}
		for k, v := range client {
			next[k] = v
		}
		if next["flow"] == "" {
			next["flow"] = flow
		}
		out = append(out, next)
	}
	return out
}

func settingString(raw, key string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return ""
	}
	got, _ := obj[key].(string)
	return got
}

func settingBool(raw, key string) *bool {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return nil
	}
	got, ok := obj[key]
	if !ok || got == nil {
		return nil
	}
	switch t := got.(type) {
	case bool:
		v := t
		return &v
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		if s == "true" {
			v := true
			return &v
		}
		if s == "false" {
			v := false
			return &v
		}
	}
	return nil
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func xrayFreedomFinalRules(internalPorts []int) []map[string]any {
	rules := []map[string]any{
		{"action": "block", "ip": imdsBlockedCIDRs, "blockDelay": 0},
	}
	if len(internalPorts) > 0 {
		parts := make([]string, 0, len(internalPorts))
		seen := make(map[int]struct{}, len(internalPorts))
		for _, p := range internalPorts {
			if p <= 0 {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			parts = append(parts, fmt.Sprintf("%d", p))
		}
		if len(parts) > 0 {
			rules = append(rules, map[string]any{
				"action":     "block",
				"ip":         loopbackBlockedCIDRs,
				"port":       strings.Join(parts, ","),
				"blockDelay": 0,
			})
		}
	}
	return append(rules, map[string]any{"action": "allow"})
}

func xrayOutbounds(rows []OutboundSpec, internalPorts []int) []map[string]any {
	finalRules := xrayFreedomFinalRules(internalPorts)
	direct := map[string]any{
		"protocol": "freedom",
		"tag":      "direct",
		"settings": map[string]any{
			"domainStrategy": "UseIP",
			"finalRules":     finalRules,
		},
	}
	block := map[string]any{
		"protocol": "blackhole",
		"tag":      "block",
		"settings": map[string]any{"response": map[string]any{"type": "http"}},
	}
	out := []map[string]any{direct, block}
	seen := map[string]bool{"direct": true, "block": true}
	for _, row := range rows {
		if !row.Enabled {
			continue
		}
		tag := row.Name
		if tag == "" {
			tag = row.ID
		}
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		item := xrayOutboundItem(row, tag, finalRules)
		if item != nil {
			out = append(out, item)
		}
	}
	return out
}

func xrayOutboundItem(row OutboundSpec, tag string, finalRules []map[string]any) map[string]any {
	var s struct {
		Address          string `json:"address"`
		Port             int    `json:"port"`
		Username         string `json:"username"`
		Password         string `json:"password"`
		UUID             string `json:"uuid"`
		Flow             string `json:"flow"`
		DomainStrategy   string `json:"domain_strategy"`
		Transport        string `json:"transport"`
		Security         string `json:"security"`
		SNI              string `json:"sni"`
		Fingerprint      string `json:"fingerprint"`
		WSPath           string `json:"ws_path"`
		WSHost           string `json:"ws_host"`
		GRPCService      string `json:"grpc_service"`
		SSMethod         string `json:"ss_method"`
		ViaOutbound      string `json:"via_outbound"`
		RealityPublicKey string `json:"reality_public_key"`
		RealityShortID   string `json:"reality_short_id"`
		SpiderX          string `json:"spider_x"`
		PinnedCertSHA256 string `json:"pinned_peer_cert_sha256"`
	}
	_ = json.Unmarshal([]byte(row.SettingsJSON), &s)
	proto := strings.ToLower(row.Protocol)
	if proto == "" {
		proto = "freedom"
	}
	item := map[string]any{"protocol": proto, "tag": tag}
	switch proto {
	case "freedom":
		settings := map[string]any{
			"domainStrategy": "UseIP",
			"finalRules":     finalRules,
		}
		if s.DomainStrategy != "" && !strings.EqualFold(strings.TrimSpace(s.DomainStrategy), "asis") {
			settings["domainStrategy"] = s.DomainStrategy
		}
		item["settings"] = settings
	case "blackhole":
		item["settings"] = map[string]any{"response": map[string]any{"type": "http"}}
	case "vless", "vmess":
		user := map[string]any{"id": s.UUID, "encryption": "none"}
		if proto == "vmess" {
			user = map[string]any{"id": s.UUID, "security": "auto"}
		}
		if s.Flow != "" {
			user["flow"] = s.Flow
		}
		item["settings"] = map[string]any{"vnext": []map[string]any{{
			"address": s.Address, "port": s.Port, "users": []map[string]any{user},
		}}}
	case "trojan":
		item["settings"] = map[string]any{"servers": []map[string]any{{
			"address": s.Address, "port": s.Port, "password": s.Password,
		}}}
	case "shadowsocks":
		method := s.SSMethod
		if method == "" {
			method = "2022-blake3-aes-128-gcm"
		}
		item["settings"] = map[string]any{"servers": []map[string]any{{
			"address": s.Address, "port": s.Port, "password": s.Password, "method": method,
		}}}
	case "socks", "http":
		server := map[string]any{"address": s.Address, "port": s.Port}
		if s.Username != "" {
			server["users"] = []map[string]any{{"user": s.Username, "pass": s.Password}}
		}
		item["settings"] = map[string]any{"servers": []map[string]any{server}}
	default:
		return nil
	}
	if stream := outboundStream(s.Transport, s.Security, s.SNI, s.Fingerprint, s.WSPath, s.WSHost, s.GRPCService, s.ViaOutbound, s.RealityPublicKey, s.RealityShortID, s.SpiderX, s.PinnedCertSHA256); stream != nil {
		item["streamSettings"] = stream
	} else if s.ViaOutbound != "" {
		item["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": s.ViaOutbound}}
	}
	return item
}

func xrayStreamNetwork(transport string) string {
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp", "http":
		return strings.ToLower(strings.TrimSpace(transport))
	default:
		return ""
	}
}

func outboundStream(transport, security, sni, fingerprint, wsPath, wsHost, grpcService, via, realityPublicKey, realityShortID, spiderX, pinnedCertSHA256 string) map[string]any {
	transport = xrayStreamNetwork(transport)
	if transport == "" && security == "" && via == "" {
		return nil
	}
	if (transport == "" || transport == "tcp") && (security == "" || security == "none") && via == "" {
		return nil
	}
	stream := map[string]any{}
	if transport != "" {
		stream["network"] = transport
	}
	if security != "" && security != "none" {
		stream["security"] = security
	}
	if security == "tls" || security == "reality" {
		tls := map[string]any{}
		if sni != "" {
			tls["serverName"] = sni
		}
		if fingerprint != "" {
			tls["fingerprint"] = fingerprint
		}
		if security == "tls" {
			if pinnedCertSHA256 != "" {
				tls["pinnedPeerCertSha256"] = pinnedCertSHA256
			}
			stream["tlsSettings"] = tls
		} else {
			if realityPublicKey != "" {
				tls["publicKey"] = realityPublicKey
			}
			if realityShortID != "" {
				tls["shortId"] = realityShortID
			}
			if spiderX != "" {
				tls["spiderX"] = spiderX
			}
			stream["realitySettings"] = tls
		}
	}
	if transport == "ws" {
		path := wsPath
		if path == "" {
			path = "/"
		}
		ws := map[string]any{"path": path}
		if wsHost != "" {
			ws["host"] = wsHost
		}
		stream["wsSettings"] = ws
	}
	if transport == "grpc" {
		svc := grpcService
		if svc == "" {
			svc = "gun"
		}
		stream["grpcSettings"] = map[string]any{"serviceName": svc}
	}
	if via != "" {
		stream["sockopt"] = map[string]any{"dialerProxy": via}
	}
	if len(stream) == 0 {
		return nil
	}
	return stream
}

func xrayRouteRules(routes []RouteSpec, outbounds []OutboundSpec, inboundTags map[string][]string, inbounds []InboundSpec, users []UserSpec) []map[string]any {
	byID := map[string]string{}
	for _, row := range outbounds {
		if row.ID != "" && row.Name != "" {
			byID[row.ID] = row.Name
		}
	}
	sorted := append([]RouteSpec(nil), routes...)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j].Priority < sorted[i].Priority {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	groups := groupOutboundTags(outbounds)
	inboundByID := inboundSpecByID(inbounds)
	var rules []map[string]any
	for _, row := range sorted {
		if !row.Enabled {
			continue
		}
		s, err := parseCompiledRouteRule(row.RuleJSON)
		if err != nil {
			continue
		}
		authUsers, ok := compileRouteAuthUsers(s, inboundByID, users)
		if !ok {
			continue
		}
		tag := byID[s.OutboundID]
		if tag == "" {
			tag = s.OutboundID
		}
		if tag == "" {
			continue
		}
		rule := map[string]any{"type": "field"}
		if groups[tag] || groups[s.OutboundID] {
			rule["balancerTag"] = tag
		} else {
			rule["outboundTag"] = tag
		}
		if tags := inboundAliasTags(s.InboundID, inboundTags); len(tags) > 0 {
			rule["inboundTag"] = tags
		}
		if len(authUsers) > 0 {
			rule["user"] = xrayUserMatchValues(authUsers)
		}
		if domains := splitCSV(s.Domain); len(domains) > 0 {
			rule["domain"] = domains
		}
		if ips := splitCSV(s.IP); len(ips) > 0 {
			rule["ip"] = ips
		}
		if s.Network != "" {
			rule["network"] = s.Network
		}
		if protocols := splitCSV(s.Protocol); len(protocols) > 0 {
			rule["protocol"] = protocols
		}
		if s.Port != "" {
			rule["port"] = s.Port
		}
		if sources := splitCSV(s.Source); len(sources) > 0 {
			rule["source"] = sources
		}
		rules = append(rules, rule)
	}
	return rules
}

func groupOutboundTags(rows []OutboundSpec) map[string]bool {
	out := map[string]bool{}
	for _, row := range rows {
		if !chainGroupProtocol(row.Protocol) {
			continue
		}
		tag := outboundTag(row)
		if tag != "" {
			out[tag] = true
		}
		if row.ID != "" {
			out[row.ID] = true
		}
	}
	return out
}

func xrayBalancers(rows []OutboundSpec) ([]map[string]any, map[string]any) {
	tags := outboundTagIndex(rows)
	var balancers []map[string]any
	var selectors []string
	probeInterval := "1m"
	for _, row := range rows {
		if !row.Enabled || !chainGroupProtocol(row.Protocol) {
			continue
		}
		spec := parseChainGroup(row)
		if spec.Interval != "" {
			probeInterval = spec.Interval
		}
		members := resolveMemberTags(spec.Members, tags)
		if len(members) == 0 {
			continue
		}
		item := map[string]any{
			"tag":      outboundTag(row),
			"strategy": map[string]any{"type": "leastPing"},
		}
		if spec.Strategy == "failover" || strings.EqualFold(row.Protocol, "failover") {
			item["selector"] = []string{members[0]}
			if spec.BackupDirect || len(members) == 1 {
				item["fallbackTag"] = "direct"
				selectors = append(selectors, members[0])
			} else if spec.Fallback {
				item["selector"] = members
				item["fallbackTag"] = "direct"
				item["strategy"] = map[string]any{
					"type": "leastLoad",
					"settings": map[string]any{
						"expected": 1,
						"costs": []map[string]any{{
							"match": members[1],
							"value": 1e12,
						}},
					},
				}
				selectors = append(selectors, members...)
			} else {
				item["fallbackTag"] = members[1]
				selectors = append(selectors, members[0], members[1])
			}
		} else {
			item["selector"] = members
			if spec.Fallback {
				item["fallbackTag"] = "direct"
			}
			selectors = append(selectors, members...)
		}
		balancers = append(balancers, item)
	}
	if len(balancers) == 0 {
		return nil, nil
	}
	return balancers, map[string]any{
		"subjectSelector": uniqueStrings(selectors),
		"probeUrl":        chainProbeURL,
		"probeInterval":   probeInterval,
	}
}
