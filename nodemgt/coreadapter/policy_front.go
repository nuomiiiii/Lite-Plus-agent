package coreadapter

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nuomiiiii/lite-agent/nodemgt/limiter"
	"github.com/nuomiiiii/lite-agent/nodemgt/quota"
	"github.com/nuomiiiii/lite-agent/nodemgt/sessions"
)

const frontMaxConns = 4096

type spliceFront struct {
	ln            net.Listener
	mu            sync.Mutex
	closed        bool
	srv           *http.Server
	internalPorts []int
	sem           chan struct{}
	conns         map[net.Conn]struct{}
	wg            sync.WaitGroup
}

func (s *spliceFront) isClosed() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *spliceFront) setHTTPServer(srv *http.Server) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if srv != nil {
			_ = srv.Close()
		}
		return
	}
	s.srv = srv
	s.mu.Unlock()
}

func (s *spliceFront) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	srv := s.srv
	s.srv = nil
	conns := s.conns
	s.conns = nil
	ports := s.internalPorts
	s.internalPorts = nil
	s.mu.Unlock()
	for _, port := range ports {
		unregisterInternalLoopbackPort(port)
	}
	if srv != nil {
		_ = srv.Close()
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
}

func (s *spliceFront) track(c net.Conn) bool {
	if s == nil || c == nil {
		return false
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *spliceFront) drop(c net.Conn) {
	if s == nil || c == nil {
		return
	}
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *spliceFront) tracked() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

func (s *spliceFront) spawnTracked(c net.Conn, fn func()) {
	if s == nil {
		if c != nil {
			_ = c.Close()
		}
		return
	}
	if s.sem != nil {
		select {
		case s.sem <- struct{}{}:
		default:
			if c != nil {
				_ = c.Close()
			}
			return
		}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if s.sem != nil {
			<-s.sem
		}
		if c != nil {
			_ = c.Close()
		}
		return
	}
	if c != nil {
		if s.conns == nil {
			s.conns = make(map[net.Conn]struct{})
		}
		s.conns[c] = struct{}{}
	}
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		if s.sem != nil {
			defer func() { <-s.sem }()
		}
		if c != nil {
			defer s.drop(c)
		}
		fn()
	}()
}

func acceptFrontConn(front *spliceFront, ln net.Listener) (net.Conn, bool) {
	backoff := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err == nil {
			return c, true
		}
		if errors.Is(err, net.ErrClosed) || front.isClosed() {
			return nil, false
		}
		time.Sleep(backoff)
		if backoff < 100*time.Millisecond {
			backoff *= 2
			if backoff > 100*time.Millisecond {
				backoff = 100 * time.Millisecond
			}
		}
	}
}

type egressHop struct {
	Protocol  string
	Addr      string
	User      string
	Pass      string
	UUID      string
	Transport string
	Security  string
	SNI       string
	WSPath    string
	WSHost    string
}

var (
	hopTLSMu            sync.Mutex
	hopTLSRootCAs       *x509.CertPool
	hopTLSRootPEM       string
	spliceHalfCloseWait = 5 * time.Second
	nextFrontSessionID  atomic.Uint64
	copyBufPool         = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
)

func newFrontSessionID(userID string) string {
	return fmt.Sprintf("%s-%d", userID, nextFrontSessionID.Add(1))
}

func secretEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func currentHopTLSRootPEM() string {
	hopTLSMu.Lock()
	pem := hopTLSRootPEM
	hopTLSMu.Unlock()
	return pem
}

type frontSpec struct {
	InboundID        string
	Addr             string
	Dest             string
	Protocol         string
	Identity         bool
	Exit             bool
	ProxyProtocol    bool
	LoopUser         string
	LoopPass         string
	LoopUUID         string
	PreserveIdentity bool
	Egress           []egressHop
	TLS              *tls.Config
	Network          string
	WSPath           string
	DualStack        bool
}

func randomHex16() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func randomLoopbackUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return formatUUID(b[:]), nil
}

func withFrontLoopbackAuth(fronts []frontSpec, loopUser, loopPass, loopUUID string) []frontSpec {
	for i := range fronts {
		fronts[i].LoopUser = loopUser
		fronts[i].LoopPass = loopPass
		fronts[i].LoopUUID = loopUUID
	}
	return fronts
}

func withFrontPreserveIdentity(fronts []frontSpec, preserve bool) []frontSpec {
	for i := range fronts {
		fronts[i].PreserveIdentity = preserve
	}
	return fronts
}

func loopUsersFromCoreIn(coreIn []map[string]any) []string {
	var out []string
	for _, ci := range coreIn {
		if users, ok := ci["users"].([]map[string]string); ok {
			for _, u := range users {
				if name := strings.TrimSpace(u["username"]); name != "" {
					out = append(out, name)
				}
			}
		}
	}
	return out
}

type usageCounter struct {
	billed atomic.Int64
	up     atomic.Int64
	down   atomic.Int64
}

type usageTriple struct {
	billed int64
	up     int64
	down   int64
}

func (c *usageCounter) load() usageTriple {
	if c == nil {
		return usageTriple{}
	}
	return usageTriple{
		billed: c.billed.Load(),
		up:     c.up.Load(),
		down:   c.down.Load(),
	}
}

func (t usageTriple) sub(acked usageTriple) usageTriple {
	return usageTriple{
		billed: max(t.billed-acked.billed, 0),
		up:     max(t.up-acked.up, 0),
		down:   max(t.down-acked.down, 0),
	}
}

func (t usageTriple) add(other usageTriple) usageTriple {
	return usageTriple{
		billed: quota.SatAdd(t.billed, other.billed),
		up:     quota.SatAdd(t.up, other.up),
		down:   quota.SatAdd(t.down, other.down),
	}
}

func (t usageTriple) effectiveForMode(mode string) int64 {
	if t.up > 0 || t.down > 0 {
		switch NormalizeTrafficMode(mode) {
		case TrafficModeDown:
			return max(t.down, 0)
		case TrafficModeUp:
			return max(t.up, 0)
		default:
			return quota.SatAdd(t.up, t.down)
		}
	}
	return max(t.billed, 0)
}

func (t usageTriple) hasAny() bool {
	return t.billed > 0 || t.up > 0 || t.down > 0
}

// recordServerUsage records forwarded proxy payload from the server NIC
// perspective: every forwarded payload byte enters the server once (down/RX)
// and leaves the server once (up/TX), while billed tracks payloadBytes*factor
// (2*payload in both mode, 1*payload in up or down mode).
func recordServerUsage(ctr *usageCounter, payloadBytes, factor int64) {
	if ctr == nil || payloadBytes <= 0 {
		return
	}
	if factor <= 0 {
		factor = 1
	}
	billedBytes := int64(math.MaxInt64)
	if payloadBytes <= math.MaxInt64/factor {
		billedBytes = payloadBytes * factor
	}
	ctr.billed.Add(billedBytes)
	ctr.up.Add(payloadBytes)
	ctr.down.Add(payloadBytes)
}

type policyUserState struct {
	spec       UserSpec
	staticAcct bool
	blocked    atomic.Bool
	hasExpiry  bool
	expAt      time.Time
	used       *usageCounter
	inboundSet map[string]struct{} // nil means granted on all inbounds
}

func (e *policyUserState) isBlocked() bool {
	if e == nil {
		return true
	}
	if e.blocked.Load() {
		return true
	}
	if e.hasExpiry && !time.Now().Before(e.expAt) {
		e.blocked.Store(true)
		return true
	}
	return false
}

func earliestExpiry(u UserSpec) (time.Time, bool) {
	var minAt time.Time
	has := false
	if u.ExpiresAt != nil {
		minAt = *u.ExpiresAt
		has = true
	}
	if u.CredExpiresAt != nil {
		if !has || u.CredExpiresAt.Before(minAt) {
			minAt = *u.CredExpiresAt
			has = true
		}
	}
	return minAt, has
}

type policyEngine struct {
	mu         sync.Mutex
	exec       *sharedExec
	users      []UserSpec
	denied     map[string]struct{}
	byLogin    map[string]UserSpec
	byUUID     map[string]UserSpec
	idx        atomic.Pointer[map[string]*policyUserState]
	usedCtr    map[string]*usageCounter
	quota      *quota.Ledger
	limit      *limiter.Set
	sess       *sessions.Set
	acked      map[string]usageTriple
	captured   map[string]usageTriple
	loopUsers  atomic.Pointer[map[string]struct{}]
	ips        *ipGuard
	seen       map[string]map[string]time.Time
	clearedAt  map[string]time.Time
	skipCoreIP atomic.Pointer[map[string]struct{}]
	meterCore  atomic.Pointer[map[string]struct{}]
	tagToIn    atomic.Pointer[map[string]string]
	coreConns  map[string]map[io.Closer]struct{}
	dialStack  string
}

type sharedExec struct {
	mu     sync.Mutex
	byRole map[string]*policyEngine
	quota  *quota.Ledger
	limit  *limiter.Set
	sess   *sessions.Set
	ips    *ipGuard
}

var nodeExec = &sharedExec{
	byRole: map[string]*policyEngine{},
	quota:  quota.New(),
	limit:  limiter.New(),
	sess:   sessions.New(),
	ips:    newIPGuard(),
}

func (s *sharedExec) setRole(role string, p *policyEngine) {
	if s == nil || role == "" {
		return
	}
	s.mu.Lock()
	if s.byRole == nil {
		s.byRole = map[string]*policyEngine{}
	}
	s.byRole[role] = p
	s.mu.Unlock()
}

func (s *sharedExec) clearRole(role string, p *policyEngine) {
	if s == nil || role == "" {
		return
	}
	s.mu.Lock()
	if s.byRole[role] == p {
		delete(s.byRole, role)
	}
	s.mu.Unlock()
}

func (s *sharedExec) peerUnackedMapLocked(self *policyEngine) map[string]usageTriple {
	if s == nil {
		return nil
	}
	var total map[string]usageTriple
	for _, peer := range s.byRole {
		if peer == nil || peer == self {
			continue
		}
		for id, d := range peer.unackedTripleMap() {
			if !d.hasAny() {
				continue
			}
			if total == nil {
				total = map[string]usageTriple{}
			}
			total[id] = total[id].add(d)
		}
	}
	return total
}

func newPolicyEngine() *policyEngine {
	return newPolicyEngineWithRole("")
}

func newPolicyEngineWithRole(role string) *policyEngine {
	p := &policyEngine{
		exec:      nodeExec,
		denied:    map[string]struct{}{},
		byLogin:   map[string]UserSpec{},
		byUUID:    map[string]UserSpec{},
		usedCtr:   map[string]*usageCounter{},
		quota:     nodeExec.quota,
		limit:     nodeExec.limit,
		sess:      nodeExec.sess,
		acked:     map[string]usageTriple{},
		ips:       nodeExec.ips,
		seen:      map[string]map[string]time.Time{},
		clearedAt: map[string]time.Time{},
	}
	emptyIdx := map[string]*policyUserState{}
	p.idx.Store(&emptyIdx)
	emptySet := map[string]struct{}{}
	p.loopUsers.Store(&emptySet)
	p.skipCoreIP.Store(&emptySet)
	p.meterCore.Store(&emptySet)
	emptyTags := map[string]string{}
	p.tagToIn.Store(&emptyTags)
	if role != "" {
		nodeExec.setRole(role, p)
	}
	return p
}

func (p *policyEngine) setInboundTags(tagMap map[string]string) {
	if p == nil {
		return
	}
	next := make(map[string]string, len(tagMap))
	for k, v := range tagMap {
		if k != "" && v != "" {
			next[k] = v
		}
	}
	p.tagToIn.Store(&next)
}

func (p *policyEngine) inboundIDForTag(tag string) string {
	if p == nil || tag == "" {
		return ""
	}
	if m := p.tagToIn.Load(); m != nil {
		if id, ok := (*m)[tag]; ok {
			return id
		}
	}
	return tag
}

func (p *policyEngine) userBlockedForInbound(userID, inboundTag string) bool {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return false
	}
	st := p.lookupState(userID)
	if st == nil || st.isBlocked() {
		return true
	}
	if st.inboundSet == nil || strings.TrimSpace(inboundTag) == "" {
		return false
	}
	inID := p.inboundIDForTag(inboundTag)
	if inID == "" {
		return false
	}
	_, allowed := st.inboundSet[inID]
	return !allowed
}

func (p *policyEngine) setLoopUsers(users []string) {
	if p == nil {
		return
	}
	next := make(map[string]struct{}, len(users))
	for _, u := range users {
		u = strings.TrimSpace(u)
		if u != "" {
			next[u] = struct{}{}
		}
	}
	p.loopUsers.Store(&next)
}

func (p *policyEngine) isLoopUser(name string) bool {
	if p == nil {
		return false
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	m := p.loopUsers.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[name]
	return ok
}

func (p *policyEngine) counterLocked(userID string) *usageCounter {
	if p.usedCtr == nil {
		p.usedCtr = map[string]*usageCounter{}
	}
	ctr := p.usedCtr[userID]
	if ctr == nil {
		ctr = &usageCounter{}
		p.usedCtr[userID] = ctr
	}
	return ctr
}

func (p *policyEngine) lookupState(userID string) *policyUserState {
	if p == nil || userID == "" {
		return nil
	}
	m := p.idx.Load()
	if m == nil {
		return nil
	}
	return (*m)[userID]
}

func (p *policyEngine) setDialStack(stack string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.dialStack = NormalizeDialStack(stack)
	p.mu.Unlock()
}

func (p *policyEngine) currentDialStack() string {
	if p == nil {
		return dialStackDual
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dialStack == "" {
		return dialStackDual
	}
	return p.dialStack
}

func (p *policyEngine) unackedTripleLocked(userID string) usageTriple {
	if p == nil || userID == "" {
		return usageTriple{}
	}
	ctr := p.usedCtr[userID]
	if ctr == nil {
		return usageTriple{}
	}
	return ctr.load().sub(p.acked[userID])
}

func (p *policyEngine) unackedTripleMap() map[string]usageTriple {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]usageTriple{}
	for id := range p.usedCtr {
		if IsInboundAccountID(id) {
			continue
		}
		if d := p.unackedTripleLocked(id); d.hasAny() {
			out[id] = d
		}
	}
	return out
}

func (p *policyEngine) unackedActivityUsers() map[string]struct{} {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]struct{}{}
	for id, ctr := range p.usedCtr {
		if IsInboundAccountID(id) || ctr == nil {
			continue
		}
		if ctr.load().sub(p.acked[id]).hasAny() {
			out[id] = struct{}{}
		}
	}
	return out
}

func (p *policyEngine) resyncPeers() {
	if p == nil || p.exec == nil {
		return
	}
	p.exec.mu.Lock()
	var peers []*policyEngine
	for _, peer := range p.exec.byRole {
		if peer != nil && peer != p {
			peers = append(peers, peer)
		}
	}
	p.exec.mu.Unlock()
	for _, peer := range peers {
		peer.mu.Lock()
		users := append([]UserSpec(nil), peer.users...)
		denied := cloneDeniedSet(peer.denied)
		peer.mu.Unlock()
		if len(users) > 0 {
			peer.sync(users, denied)
		}
	}
}

func (p *policyEngine) sync(users []UserSpec, denied map[string]struct{}) {
	if p == nil {
		return
	}
	if p.exec != nil {
		p.exec.mu.Lock()
		defer p.exec.mu.Unlock()
	}
	var peerUnacked map[string]usageTriple
	if p.exec != nil {
		peerUnacked = p.exec.peerUnackedMapLocked(p)
	}
	p.mu.Lock()
	prevIdx := p.idx.Load()
	prevUsers := p.users
	p.users = append([]UserSpec(nil), users...)
	p.denied = map[string]struct{}{}
	for id := range denied {
		p.denied[id] = struct{}{}
	}
	p.byLogin = map[string]UserSpec{}
	p.byUUID = map[string]UserSpec{}
	nextIdx := make(map[string]*policyUserState, len(users))
	activeIDs := make(map[string]struct{}, len(users))
	for _, u := range users {
		activeIDs[u.ID] = struct{}{}
		indexLoginNames(u, p.byLogin)
		if id := vlessUUID(u); id != "" {
			p.byUUID[strings.ToLower(id)] = u
		}
		mult := u.EffectiveTrafficMultiplier()
		unacked := p.unackedTripleLocked(u.ID).add(peerUnacked[u.ID]).effectiveForMode(u.EffectiveTrafficMode())
		effectiveUsed := quota.SatAdd(u.UsedBytes, quota.ScaleBytes(unacked, mult))
		p.quota.ConfigureWithMultiplier(u.ID, u.QuotaBytes, effectiveUsed, mult)
		p.limit.Configure(u.ID, u.RateLimitBps)
		ctr := p.counterLocked(u.ID)
		expAt, hasExp := earliestExpiry(u)
		var inSet map[string]struct{}
		if u.InboundIDs != nil {
			inSet = make(map[string]struct{}, len(u.InboundIDs))
			for _, id := range u.InboundIDs {
				inSet[id] = struct{}{}
			}
		}
		st := &policyUserState{
			spec:       u,
			staticAcct: IsInboundAccountID(u.ID),
			hasExpiry:  hasExp,
			expAt:      expAt,
			used:       ctr,
			inboundSet: inSet,
		}
		quotaFull := u.QuotaBytes > 0 && p.quota.RoomUnits(u.ID, u.ServerTrafficFactor()) == 0
		if quotaFull {
			p.denied[u.ID] = struct{}{}
		}
		_, isDenied := p.denied[u.ID]
		if isDenied || !userLive(u) {
			st.blocked.Store(true)
		}
		nextIdx[u.ID] = st
	}
	p.idx.Store(&nextIdx)
	if prevIdx != nil {
		for id, oldSt := range *prevIdx {
			if _, ok := activeIDs[id]; !ok && oldSt != nil {
				oldSt.blocked.Store(true)
			}
		}
	}
	// Prune stale per-engine state for deleted users with zero pending usage.
	for id := range p.clearedAt {
		if _, ok := activeIDs[id]; !ok {
			delete(p.clearedAt, id)
		}
	}
	for id := range p.seen {
		if _, ok := activeIDs[id]; !ok {
			delete(p.seen, id)
		}
	}
	var removedIDs []string
	for _, prev := range prevUsers {
		if _, ok := activeIDs[prev.ID]; !ok {
			removedIDs = append(removedIDs, prev.ID)
		}
	}
	for id := range p.usedCtr {
		if _, ok := activeIDs[id]; ok {
			continue
		}
		if IsInboundAccountID(id) {
			delete(p.usedCtr, id)
			delete(p.acked, id)
			continue
		}
		if p.captured != nil {
			if _, inCap := p.captured[id]; inCap {
				continue
			}
		}
		if !p.usedCtr[id].load().sub(p.acked[id]).hasAny() {
			delete(p.usedCtr, id)
			delete(p.acked, id)
		}
	}
	p.mu.Unlock()
	if len(removedIDs) > 0 && p.exec != nil {
		registered := false
		for _, peer := range p.exec.byRole {
			if peer == p {
				registered = true
				break
			}
		}
		if registered {
			keep := make(map[string]struct{}, len(activeIDs))
			for id := range activeIDs {
				keep[id] = struct{}{}
			}
			for _, peer := range p.exec.byRole {
				if peer == nil || peer == p {
					continue
				}
				if pm := peer.idx.Load(); pm != nil {
					for id := range *pm {
						keep[id] = struct{}{}
					}
				}
			}
			p.quota.Prune(keep)
			p.limit.Prune(keep)
		}
	}
}

func (p *policyEngine) evictSessions(userID string) {
	if p == nil || userID == "" {
		return
	}
	p.sess.CloseUser(userID)
	p.ips.clear(userID)
	p.dropCoreConns(userID)
}

func (p *policyEngine) denyLocal(userID string) {
	p.mu.Lock()
	if p.denied == nil {
		p.denied = map[string]struct{}{}
	}
	p.denied[userID] = struct{}{}
	if st := p.lookupState(userID); st != nil {
		st.blocked.Store(true)
	}
	for i := range p.users {
		if p.users[i].ID == userID {
			p.users[i].Disabled = true
			indexLoginNames(p.users[i], p.byLogin)
		}
	}
	p.mu.Unlock()
	p.evictSessions(userID)
}

func (p *policyEngine) deny(userID string) {
	p.denyLocal(userID)
	if p.exec == nil {
		return
	}
	p.exec.mu.Lock()
	var peers []*policyEngine
	for _, peer := range p.exec.byRole {
		if peer != nil && peer != p {
			peers = append(peers, peer)
		}
	}
	p.exec.mu.Unlock()
	for _, peer := range peers {
		peer.denyLocal(userID)
	}
}

func (p *policyEngine) userBlocked(userID string) bool {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return false
	}
	st := p.lookupState(userID)
	if st == nil {
		return true
	}
	return st.isBlocked()
}

func (p *policyEngine) trackCoreConn(userID string, conn io.Closer) func() {
	if userID == "" || conn == nil {
		return func() {}
	}
	p.mu.Lock()
	if p.coreConns == nil {
		p.coreConns = map[string]map[io.Closer]struct{}{}
	}
	if p.coreConns[userID] == nil {
		p.coreConns[userID] = map[io.Closer]struct{}{}
	}
	p.coreConns[userID][conn] = struct{}{}
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			delete(p.coreConns[userID], conn)
			if len(p.coreConns[userID]) == 0 {
				delete(p.coreConns, userID)
			}
			p.mu.Unlock()
		})
	}
}

func (p *policyEngine) dropCoreConns(userID string) {
	p.mu.Lock()
	conns := p.coreConns[userID]
	delete(p.coreConns, userID)
	p.mu.Unlock()
	for conn := range conns {
		_ = conn.Close()
	}
}

func (p *policyEngine) lookup(user, pass string) (UserSpec, bool) {
	return p.lookupForInbound("", user, pass)
}

func userPasswordMatches(spec UserSpec, pass string) bool {
	if spec.Password != "" && secretEqual(spec.Password, pass) {
		return true
	}
	if spec.UUID != "" && secretEqual(spec.UUID, pass) {
		return true
	}
	return false
}

func (p *policyEngine) lookupForInbound(inboundID, user, pass string) (UserSpec, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if inboundID == "" {
		spec, ok := p.byLogin[user]
		if !ok {
			return UserSpec{}, false
		}
		if _, denied := p.denied[spec.ID]; denied {
			return UserSpec{}, false
		}
		if !userLive(spec) {
			return UserSpec{}, false
		}
		if !userPasswordMatches(spec, pass) {
			return UserSpec{}, false
		}
		return spec, true
	}
	for _, spec := range p.users {
		if !grantedOn(spec, inboundID) {
			continue
		}
		matched := false
		if sUser, _, ok := socksIdentity(spec); ok && sUser == user {
			matched = true
		}
		if strings.TrimSpace(spec.Username) != "" && strings.TrimSpace(spec.Username) == user {
			matched = true
		}
		if !matched {
			continue
		}
		if _, denied := p.denied[spec.ID]; denied {
			continue
		}
		if !userLive(spec) {
			continue
		}
		if !userPasswordMatches(spec, pass) {
			continue
		}
		return spec, true
	}
	return UserSpec{}, false
}

func (p *policyEngine) trackSession(sess *sessions.Session) {
	if sess == nil {
		return
	}
	p.sess.Add(sess)
	if sess.IP != "" {
		p.noteIP(sess.UserID, sess.IP)
	}
}

func (p *policyEngine) noteIP(userID, ip string) {
	userID = strings.TrimSpace(userID)
	ip = strings.TrimSpace(ip)
	if userID == "" || ip == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = map[string]map[string]time.Time{}
	}
	if p.seen[userID] == nil {
		p.seen[userID] = map[string]time.Time{}
	}
	p.seen[userID][ip] = time.Now().UTC()
}

func (p *policyEngine) presence() []Presence {
	live := p.sess.LiveIPs()
	coreIPs := map[string][]string{}
	if p.ips != nil {
		coreIPs = p.ips.liveIPs()
	}
	counts := p.sess.OnlineCounts()
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := map[string]struct{}{}
	for id := range p.seen {
		ids[id] = struct{}{}
	}
	for id := range live {
		ids[id] = struct{}{}
	}
	for id := range coreIPs {
		ids[id] = struct{}{}
	}
	for id := range counts {
		ids[id] = struct{}{}
	}
	out := make([]Presence, 0, len(ids))
	now := time.Now().UTC()
	nextSeen := map[string]map[string]time.Time{}
	for id := range ids {
		row := Presence{UserID: id, Online: counts[id] > 0 || len(live[id]) > 0 || len(coreIPs[id]) > 0}
		held := map[string]time.Time{}
		for _, ip := range live[id] {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			held[ip] = now
			row.Online = true
		}
		for _, ip := range coreIPs[id] {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			held[ip] = now
			row.Online = true
		}
		for ip, at := range held {
			row.IPs = append(row.IPs, PresenceIP{IP: ip, SeenAt: at})
		}
		sort.Slice(row.IPs, func(i, j int) bool {
			if row.IPs[i].SeenAt.Equal(row.IPs[j].SeenAt) {
				return row.IPs[i].IP < row.IPs[j].IP
			}
			return row.IPs[i].SeenAt.After(row.IPs[j].SeenAt)
		})
		if len(held) > 0 {
			nextSeen[id] = held
		}
		out = append(out, row)
	}
	p.seen = nextSeen
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out
}

func (p *policyEngine) takeBytes(userID string, n int, stop <-chan struct{}) (int, bool) {
	got, _, ok := p.takeBytesEx(userID, n, stop)
	return got, ok
}

func (p *policyEngine) quotaExhausted(userID string) bool {
	st := p.lookupState(userID)
	factor := int64(2)
	if st != nil {
		if st.staticAcct {
			return p.quota.Room(userID) == 0
		}
		factor = st.spec.ServerTrafficFactor()
	}
	return p.quota.RoomUnits(userID, factor) == 0
}

func (p *policyEngine) takeBytesEx(userID string, n int, stop <-chan struct{}) (int, bool, bool) {
	if n <= 0 {
		return 0, false, true
	}
	st := p.lookupState(userID)
	if st == nil || st.isBlocked() {
		return 0, false, false
	}
	if st.staticAcct {
		if p.quota.Room(userID) == 0 {
			return 0, true, false
		}
		if !p.limit.Has(userID) {
			return n, false, true
		}
		got := p.limit.Wait(userID, n, stop)
		if got <= 0 {
			return 0, false, false
		}
		cur := p.lookupState(userID)
		if cur == nil || cur.isBlocked() {
			return 0, false, false
		}
		if p.quota.Room(userID) == 0 {
			return 0, true, false
		}
		return got, false, true
	}
	factor := st.spec.ServerTrafficFactor()
	if !p.limit.Has(userID) {
		allowed, exhausted, ok := p.quota.ConsumeUnits(userID, int64(n), factor)
		if !ok || allowed <= 0 {
			return 0, exhausted, false
		}
		recordServerUsage(st.used, allowed, factor)
		return int(allowed), exhausted, true
	}
	roomUnits := p.quota.RoomUnits(userID, factor)
	if roomUnits == 0 {
		return 0, true, false
	}
	want := n
	if roomUnits > 0 && int64(want) > roomUnits {
		want = int(roomUnits)
	}
	got := p.limit.Wait(userID, want, stop)
	if got <= 0 {
		return 0, false, false
	}
	cur := p.lookupState(userID)
	if cur == nil || cur.isBlocked() {
		return 0, false, false
	}
	factor = cur.spec.ServerTrafficFactor()
	allowed, exhausted, ok := p.quota.ConsumeUnits(userID, int64(got), factor)
	if !ok || allowed <= 0 {
		return 0, exhausted, false
	}
	recordServerUsage(cur.used, allowed, factor)
	return int(allowed), exhausted, true
}

func (p *policyEngine) snapshots() []Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.captured != nil {
		out := make([]Snapshot, 0, len(p.captured))
		for id, target := range p.captured {
			if IsInboundAccountID(id) {
				continue
			}
			delta := target.sub(p.acked[id])
			if delta.hasAny() {
				out = append(out, Snapshot{
					UserID:    id,
					Bytes:     delta.billed,
					UpBytes:   delta.up,
					DownBytes: delta.down,
				})
			}
		}
		return out
	}
	out := make([]Snapshot, 0, len(p.usedCtr))
	captured := map[string]usageTriple{}
	for id, ctr := range p.usedCtr {
		if IsInboundAccountID(id) || ctr == nil {
			continue
		}
		cur := ctr.load()
		delta := cur.sub(p.acked[id])
		if delta.hasAny() {
			out = append(out, Snapshot{
				UserID:    id,
				Bytes:     delta.billed,
				UpBytes:   delta.up,
				DownBytes: delta.down,
			})
			captured[id] = cur
		}
	}
	if len(out) == 0 {
		return nil
	}
	p.captured = captured
	return out
}

func (p *policyEngine) ack() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.captured == nil {
		return
	}
	if p.acked == nil {
		p.acked = map[string]usageTriple{}
	}
	for id, target := range p.captured {
		p.acked[id] = target
	}
	p.captured = nil
}

func (p *policyEngine) ackUser(userID string, maxBytes int64) int64 {
	if p == nil || userID == "" || maxBytes <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var maxUp, maxDown int64
	if p.captured != nil {
		if target, ok := p.captured[userID]; ok {
			avail := target.sub(p.acked[userID])
			if avail.billed > 0 && maxBytes >= avail.billed {
				maxUp = avail.up
				maxDown = avail.down
			}
		}
	}
	ackedBilled, _, _ := p.ackUserTupleLocked(userID, maxBytes, maxUp, maxDown)
	return ackedBilled
}

func (p *policyEngine) ackUserTuple(userID string, maxBilled, maxUp, maxDown int64) (int64, int64, int64) {
	if p == nil || userID == "" || (maxBilled <= 0 && maxUp <= 0 && maxDown <= 0) {
		return 0, 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ackUserTupleLocked(userID, maxBilled, maxUp, maxDown)
}

func (p *policyEngine) ackUserTupleLocked(userID string, maxBilled, maxUp, maxDown int64) (int64, int64, int64) {
	if p.captured == nil {
		return 0, 0, 0
	}
	if p.acked == nil {
		p.acked = map[string]usageTriple{}
	}
	target, ok := p.captured[userID]
	if !ok {
		return 0, 0, 0
	}
	avail := target.sub(p.acked[userID])
	if !avail.hasAny() {
		delete(p.captured, userID)
		if len(p.captured) == 0 {
			p.captured = nil
		}
		return 0, 0, 0
	}
	takeBilled := min(avail.billed, max(maxBilled, 0))
	takeUp := min(avail.up, max(maxUp, 0))
	takeDown := min(avail.down, max(maxDown, 0))
	curAcked := p.acked[userID]
	curAcked.billed += takeBilled
	curAcked.up += takeUp
	curAcked.down += takeDown
	p.acked[userID] = curAcked
	if !target.sub(curAcked).hasAny() {
		delete(p.captured, userID)
		if len(p.captured) == 0 {
			p.captured = nil
		}
	}
	return takeBilled, takeUp, takeDown
}

func (p *policyEngine) discardUser(userID string) {
	if p == nil || userID == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.acked == nil {
		p.acked = map[string]usageTriple{}
	}
	if ctr := p.usedCtr[userID]; ctr != nil {
		cur := ctr.load()
		prev := p.acked[userID]
		p.acked[userID] = usageTriple{
			billed: max(cur.billed, prev.billed),
			up:     max(cur.up, prev.up),
			down:   max(cur.down, prev.down),
		}
	}
	if p.captured != nil {
		delete(p.captured, userID)
		if len(p.captured) == 0 {
			p.captured = nil
		}
	}
}

func (p *policyEngine) lookupUUIDForInbound(inboundID, id string) (UserSpec, bool) {
	want := strings.ToLower(strings.TrimSpace(id))
	if want == "" {
		return UserSpec{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if inboundID == "" {
		spec, ok := p.byUUID[want]
		if !ok {
			return UserSpec{}, false
		}
		if _, denied := p.denied[spec.ID]; denied {
			return UserSpec{}, false
		}
		if !userLive(spec) {
			return UserSpec{}, false
		}
		return spec, true
	}
	for _, spec := range p.users {
		if !grantedOn(spec, inboundID) {
			continue
		}
		if strings.ToLower(vlessUUID(spec)) != want {
			continue
		}
		if _, denied := p.denied[spec.ID]; denied {
			return UserSpec{}, false
		}
		if !userLive(spec) {
			return UserSpec{}, false
		}
		return spec, true
	}
	return UserSpec{}, false
}

func (p *policyEngine) mapStatName(name string) string {
	return p.mapStatNameForInbound("", name)
}

func (p *policyEngine) mapStatNameForInbound(inboundTag, name string) string {
	if id := p.knownUserIDForInbound(inboundTag, name); id != "" {
		return id
	}
	return strings.TrimSpace(name)
}

func (p *policyEngine) knownUserIDForInbound(inboundTag, name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if p.lookupState(name) != nil {
		return name
	}
	inID := ""
	if inboundTag != "" {
		inID = p.inboundIDForTag(inboundTag)
	}
	lower := strings.ToLower(name)
	p.mu.Lock()
	defer p.mu.Unlock()
	if inID != "" {
		for _, u := range p.users {
			if !grantedOn(u, inID) {
				continue
			}
			if user, _, ok := socksIdentity(u); ok && user == name {
				return u.ID
			}
			if strings.TrimSpace(u.Username) == name {
				return u.ID
			}
			if id := vlessUUID(u); id != "" && strings.ToLower(id) == lower {
				return u.ID
			}
		}
	}
	if spec, ok := p.byLogin[name]; ok {
		return spec.ID
	}
	if spec, ok := p.byUUID[lower]; ok {
		return spec.ID
	}
	for _, u := range p.users {
		if u.ID == name {
			return u.ID
		}
	}
	return ""
}

func identityFront(in InboundSpec, users []UserSpec) bool {
	p := strings.ToLower(strings.TrimSpace(in.Protocol))
	if p == "" || p == "socks" || p == "http" {
		return true
	}
	if p != "vless" || coreOwnedTLS(in, users) {
		return false
	}
	switch inboundNetwork(in) {
	case "", "tcp", "raw", "ws", "websocket":
		return true
	default:
		return false
	}
}

func inboundVision(in InboundSpec) bool {
	return strings.Contains(strings.ToLower(inboundFlow(in)), "vision")
}

func inboundAllowsVLESSFlow(in InboundSpec) bool {
	if strings.ToLower(strings.TrimSpace(in.Protocol)) != "vless" {
		return false
	}
	switch inboundNetwork(in) {
	case "", "tcp", "raw":
	default:
		return false
	}
	return inboundPresentsTLS(in)
}

func singBoxNormalizeFlow(flow string) string {
	if strings.Contains(strings.ToLower(flow), "vision") {
		return "xtls-rprx-vision"
	}
	return ""
}

func flowHasVision(flow string) bool {
	return strings.Contains(strings.ToLower(flow), "vision")
}

func userFlowVision(users []UserSpec, inboundID string) bool {
	for _, u := range usersForInbound(users, inboundID) {
		if flowHasVision(u.Flow) {
			return true
		}
	}
	return false
}

func inboundPresentsTLS(in InboundSpec) bool {
	switch streamSecurity(in) {
	case "tls", "reality":
		return true
	}
	return strings.TrimSpace(in.CertPEM) != "" && strings.TrimSpace(in.KeyPEM) != ""
}

func coreOwnedTLS(in InboundSpec, users []UserSpec) bool {
	p := strings.ToLower(strings.TrimSpace(in.Protocol))
	if p == "anytls" {
		return inboundPresentsTLS(in)
	}
	if p != "vless" {
		return false
	}
	if inboundReality(in) || inboundVision(in) {
		return true
	}
	netw := inboundNetwork(in)
	if netw != "" && netw != "tcp" && netw != "raw" {
		return false
	}
	return inboundPresentsTLS(in) && userFlowVision(users, in.ID)
}

func outboundUsesWSQuery(tag string, outbounds []OutboundSpec, seen map[string]bool) bool {
	if tag == "" || tag == "direct" || tag == "block" || seen[tag] {
		return false
	}
	spec, ok := findOutboundSpec(tag, outbounds)
	if !ok || !spec.Enabled {
		return false
	}
	seen[tag] = true
	if chainGroupProtocol(spec.Protocol) {
		for _, member := range parseChainGroup(spec).Members {
			if outboundUsesWSQuery(member, outbounds, seen) {
				return true
			}
		}
	}
	if via := outboundViaTag(spec.SettingsJSON); via != "" {
		if outboundUsesWSQuery(via, outbounds, seen) {
			return true
		}
	}
	if hop, ok := hopFromOutbound(spec); ok && hop.Protocol == "vless" && hop.Transport == "ws" && strings.Contains(hop.WSPath, "?") {
		return true
	}
	return false
}

// policyExitNeededForRoutes handles the sole remaining sing-box policy-exit
// fallback: VLESS WebSocket outbounds with a query string in ws_path (upstream
// sing-box v2raywebsocket percent-encodes '?' into the URL path).
func policyExitNeededForRoutes(in InboundSpec, users []UserSpec, outbounds []OutboundSpec, routes []RouteSpec) bool {
	if !coreOwnedTLS(in, users) || len(routes) == 0 || len(outbounds) == 0 {
		return false
	}
	for _, row := range routes {
		if !row.Enabled {
			continue
		}
		rule, err := parseCompiledRouteRule(row.RuleJSON)
		if err != nil {
			continue
		}
		if rule.InboundID != "" && rule.InboundID != in.ID {
			continue
		}
		if outboundUsesWSQuery(rule.OutboundID, outbounds, map[string]bool{}) {
			return true
		}
	}
	return false
}

func policyExitTag(userID string) string {
	return "nodemgt-policy-" + userID
}

func policyUsers(users []UserSpec) []UserSpec {
	out := make([]UserSpec, 0, len(users))
	for _, u := range users {
		if !userLive(u) {
			continue
		}
		if _, _, ok := socksIdentity(u); ok {
			out = append(out, u)
		}
	}
	return out
}

func newExitFront(port int, hops []egressHop) frontSpec {
	return frontSpec{Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), Exit: true, Egress: hops}
}

func policyRouteTag(userID, outTag string) string {
	if outTag == "" || outTag == "direct" {
		return policyExitTag(userID)
	}
	return policyExitTag(userID) + "-" + outTag
}

func findOutboundSpec(tag string, specs []OutboundSpec) (OutboundSpec, bool) {
	for _, spec := range specs {
		name := spec.Name
		if name == "" {
			name = spec.ID
		}
		if spec.ID == tag || name == tag {
			return spec, true
		}
	}
	return OutboundSpec{}, false
}

func outboundViaTag(settings string) string {
	var s struct {
		Via string `json:"via_outbound"`
	}
	_ = json.Unmarshal([]byte(settings), &s)
	return strings.TrimSpace(s.Via)
}

func hopFromOutbound(spec OutboundSpec) (egressHop, bool) {
	proto := strings.ToLower(spec.Protocol)
	if proto != "socks" && proto != "http" && proto != "vless" {
		return egressHop{}, false
	}
	var s struct {
		Address   string `json:"address"`
		Port      any    `json:"port"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		UUID      string `json:"uuid"`
		Flow      string `json:"flow"`
		Transport string `json:"transport"`
		Security  string `json:"security"`
		SNI       string `json:"sni"`
		WSPath    string `json:"ws_path"`
		WSHost    string `json:"ws_host"`
	}
	_ = json.Unmarshal([]byte(spec.SettingsJSON), &s)
	port := jsonPort(s.Port)
	if s.Address == "" || port <= 0 {
		return egressHop{}, false
	}
	if proto == "vless" {
		if strings.TrimSpace(s.UUID) == "" || strings.TrimSpace(s.Flow) != "" {
			return egressHop{}, false
		}
		transport := strings.ToLower(strings.TrimSpace(s.Transport))
		if transport == "websocket" {
			transport = "ws"
		}
		security := strings.ToLower(strings.TrimSpace(s.Security))
		if transport != "" && transport != "tcp" && transport != "ws" {
			return egressHop{}, false
		}
		if security != "" && security != "none" && security != "tls" {
			return egressHop{}, false
		}
		return egressHop{
			Protocol:  proto,
			Addr:      net.JoinHostPort(s.Address, strconv.Itoa(port)),
			UUID:      strings.TrimSpace(s.UUID),
			Transport: transport,
			Security:  security,
			SNI:       strings.TrimSpace(s.SNI),
			WSPath:    strings.TrimSpace(s.WSPath),
			WSHost:    strings.TrimSpace(s.WSHost),
		}, true
	}
	return egressHop{Protocol: proto, Addr: net.JoinHostPort(s.Address, strconv.Itoa(port)), User: s.Username, Pass: s.Password}, true
}

func jsonPort(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case json.Number:
		p, _ := n.Int64()
		return int(p)
	case string:
		p, _ := strconv.Atoi(n)
		return p
	case int:
		return n
	default:
		return 0
	}
}

func egressChain(tag string, specs []OutboundSpec, seen map[string]bool) ([]egressHop, bool) {
	if tag == "" || tag == "direct" || tag == "block" || seen[tag] {
		return nil, true
	}
	spec, ok := findOutboundSpec(tag, specs)
	if !ok {
		return nil, false
	}
	proto := strings.ToLower(spec.Protocol)
	if proto == "" || proto == "freedom" || proto == "direct" || proto == "blackhole" || proto == "block" {
		return nil, true
	}
	seen[tag] = true
	var hops []egressHop
	if via := outboundViaTag(spec.SettingsJSON); via != "" {
		viaHops, viaOK := egressChain(via, specs, seen)
		if !viaOK {
			return nil, false
		}
		hops = append(hops, viaHops...)
	}
	hop, hopOK := hopFromOutbound(spec)
	if !hopOK {
		return nil, false
	}
	return append(hops, hop), true
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func outboundByTag(obs []map[string]any, tag string) map[string]any {
	for _, ob := range obs {
		if t, _ := ob["tag"].(string); t == tag {
			return ob
		}
	}
	return nil
}

func ruleStringList(v any) []string {
	switch t := v.(type) {
	case string:
		if t != "" {
			return []string{t}
		}
	case []string:
		return append([]string(nil), t...)
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func intersectTags(tags, policy []string) []string {
	if len(tags) == 0 {
		return append([]string(nil), policy...)
	}
	set := map[string]struct{}{}
	for _, t := range policy {
		set[t] = struct{}{}
	}
	var out []string
	for _, t := range tags {
		if _, ok := set[t]; ok {
			out = append(out, t)
		}
	}
	return out
}

func isLogicalRule(rule map[string]any) bool {
	return rule != nil && strings.EqualFold(fmt.Sprint(rule["type"]), "logical")
}

func collectRuleUsers(rule map[string]any, userKey string) []string {
	if rule == nil {
		return nil
	}
	names := ruleStringList(rule[userKey])
	if isLogicalRule(rule) {
		for _, kid := range anyMaps(rule["rules"]) {
			names = append(names, collectRuleUsers(kid, userKey)...)
		}
	}
	out := make([]string, 0, len(names))
	seen := map[string]struct{}{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func stripRuleScope(rule map[string]any, inboundKey, userKey string) map[string]any {
	wr := cloneAnyMap(rule)
	if wr == nil {
		return map[string]any{}
	}
	delete(wr, inboundKey)
	delete(wr, userKey)
	if kids := anyMaps(wr["rules"]); len(kids) > 0 {
		out := make([]map[string]any, 0, len(kids))
		for _, kid := range kids {
			stripped := stripRuleScope(kid, inboundKey, userKey)
			if len(stripped) == 0 {
				continue
			}
			out = append(out, stripped)
		}
		if len(out) == 0 {
			delete(wr, "rules")
		} else {
			wr["rules"] = out
		}
	}
	return wr
}

func constrainPolicyRule(rule map[string]any, inboundKey, userKey, outboundKey string, inTags, userNames []string, outTag string) map[string]any {
	match := map[string]any{}
	if len(inTags) > 0 {
		match[inboundKey] = inTags
	}
	if len(userNames) > 0 {
		match[userKey] = userNames
	}
	wr := cloneAnyMap(rule)
	if wr == nil {
		wr = map[string]any{}
	}
	if !isLogicalRule(wr) {
		if len(inTags) > 0 {
			wr[inboundKey] = inTags
		}
		if len(userNames) > 0 {
			wr[userKey] = userNames
		} else {
			delete(wr, userKey)
		}
		wr[outboundKey] = outTag
		return wr
	}
	dest := stripRuleScope(wr, inboundKey, userKey)
	delete(dest, outboundKey)
	groups := make([]map[string]any, 0, 2)
	if len(match) > 0 {
		groups = append(groups, match)
	}
	if len(dest) > 0 {
		groups = append(groups, dest)
	}
	merged := flattenAND(groups)
	if merged == nil {
		merged = map[string]any{}
	}
	merged[outboundKey] = outTag
	return merged
}

func ruleHasDestFilter(rule map[string]any) bool {
	if rule == nil {
		return false
	}
	if strings.EqualFold(fmt.Sprint(rule["type"]), "logical") {
		for _, child := range anyMaps(rule["rules"]) {
			if ruleHasDestFilter(child) {
				return true
			}
		}
	}
	if v, ok := rule["ip_is_private"].(bool); ok && v {
		return true
	}
	for _, key := range []string{
		"domain", "domain_suffix", "domain_keyword", "domain_regex",
		"ip", "ip_cidr", "rule_set", "protocol", "port", "port_range",
		"source", "source_ip", "source_ip_cidr", "network",
	} {
		if ruleHasValue(rule[key]) {
			return true
		}
	}
	return false
}

func ruleHasValue(v any) bool {
	if len(ruleStringList(v)) > 0 {
		return true
	}
	switch t := v.(type) {
	case []int:
		return len(t) > 0
	case []any:
		return len(t) > 0
	case bool:
		return t
	}
	return false
}

func anyMaps(v any) []map[string]any {
	switch t := v.(type) {
	case []map[string]any:
		return t
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, x := range t {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func outboundKind(ob map[string]any) string {
	if ob == nil {
		return "direct"
	}
	kind, _ := ob["protocol"].(string)
	if kind == "" {
		kind, _ = ob["type"].(string)
	}
	return strings.ToLower(kind)
}

func outboundIsDirect(ob map[string]any) bool {
	switch outboundKind(ob) {
	case "", "freedom", "direct":
		return true
	default:
		return false
	}
}

func outboundIsBlock(ob map[string]any, tag string) bool {
	if tag == "block" {
		return true
	}
	switch outboundKind(ob) {
	case "blackhole", "block":
		return true
	default:
		return false
	}
}

func attachPolicyExit(obs, rules []map[string]any, users []UserSpec, policyTags []string, specs []OutboundSpec) ([]map[string]any, []map[string]any, []frontSpec, []map[string]any, error) {
	if len(policyTags) == 0 {
		return obs, rules, nil, nil, nil
	}
	const (
		inboundKey  = "inbound"
		outboundKey = "outbound"
		userKey     = "auth_user"
	)
	type chainListen struct {
		hops []egressHop
		port int
	}
	chains := map[string]*chainListen{}
	added := map[string]struct{}{}
	live := policyUsers(users)
	byID := map[string]UserSpec{}
	for _, u := range live {
		byID[u.ID] = u
	}
	ensureChain := func(key string, hops []egressHop) (int, error) {
		if c, ok := chains[key]; ok {
			return c.port, nil
		}
		port, err := reserveLoopbackPort()
		if err != nil {
			return 0, err
		}
		chains[key] = &chainListen{hops: append([]egressHop(nil), hops...), port: port}
		return port, nil
	}
	addUserSocks := func(userID, key string, port int) {
		tag := policyRouteTag(userID, key)
		if _, ok := added[tag]; ok {
			return
		}
		u, ok := byID[userID]
		if !ok {
			return
		}
		user, pass, ok := socksIdentity(u)
		if !ok {
			return
		}
		obs = append(obs, map[string]any{
			"type":        "socks",
			"tag":         tag,
			"server":      "127.0.0.1",
			"server_port": port,
			"username":    user,
			"password":    pass,
		})
		added[tag] = struct{}{}
	}
	var coreIn []map[string]any
	var detourRules []map[string]any
	detours := map[string][]egressHop{}
	ensureFallback := func(outTag string) ([]egressHop, error) {
		if hops, ok := detours[outTag]; ok {
			return hops, nil
		}
		port, err := reserveLoopbackPort()
		if err != nil {
			return nil, err
		}
		loopUser, err := randomHex16()
		if err != nil {
			return nil, err
		}
		loopPass, err := randomHex16()
		if err != nil {
			return nil, err
		}
		tag := "nodemgt-core-" + outTag
		coreIn = append(coreIn, map[string]any{
			"type":        "socks",
			"tag":         tag,
			"listen":      "127.0.0.1",
			"listen_port": port,
			"users":       []map[string]string{{"username": loopUser, "password": loopPass}},
		})
		detourRules = append(detourRules, map[string]any{
			"inbound":  []string{tag},
			"outbound": outTag,
		})
		hops := []egressHop{{
			Protocol: "socks",
			Addr:     net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			User:     loopUser,
			Pass:     loopPass,
		}}
		detours[outTag] = hops
		return hops, nil
	}
	var chainErr error
	ensureVia := func(outTag, userID string) string {
		if chainErr != nil {
			return policyExitTag(userID)
		}
		base := outboundByTag(obs, outTag)
		if outboundIsBlock(base, outTag) {
			if outTag != "" {
				return outTag
			}
			return "block"
		}
		hops, complete := egressChain(outTag, specs, map[string]bool{})
		key := "direct"
		if complete && len(hops) > 0 {
			key = outTag
		} else if !complete && !outboundIsDirect(base) && outTag != "" && outTag != "direct" {
			key = outTag
			hops, err := ensureFallback(outTag)
			if err != nil {
				chainErr = err
				return policyExitTag(userID)
			}
			port, err := ensureChain(key, hops)
			if err != nil {
				chainErr = err
				return policyExitTag(userID)
			}
			addUserSocks(userID, key, port)
			return policyRouteTag(userID, key)
		}
		port, err := ensureChain(key, hops)
		if err != nil {
			chainErr = err
			return policyExitTag(userID)
		}
		addUserSocks(userID, key, port)
		return policyRouteTag(userID, key)
	}
	covered := map[string]struct{}{}
	var wrapped []map[string]any
	for _, rule := range rules {
		outTag, _ := rule[outboundKey].(string)
		inTags := ruleStringList(rule[inboundKey])
		policyIn := intersectTags(inTags, policyTags)
		if outTag == "" || strings.HasPrefix(outTag, "nodemgt-") || len(policyIn) == 0 {
			wrapped = append(wrapped, rule)
			continue
		}
		origUsers := collectRuleUsers(rule, userKey)
		hadUsers := len(origUsers) > 0
		targets := policyRuleMatchUsers(rule, userKey, live)
		for _, u := range targets {
			names := policyUserMatchNames(u, origUsers)
			wrapped = append(wrapped, constrainPolicyRule(rule, inboundKey, userKey, outboundKey, policyIn, names, ensureVia(outTag, u.ID)))
		}
		if !ruleHasDestFilter(rule) && !hadUsers {
			for _, tag := range policyIn {
				covered[tag] = struct{}{}
			}
		}
		if !hadUsers {
			wrapped = append(wrapped, rule)
		}
	}
	var uncovered []string
	for _, tag := range policyTags {
		if _, ok := covered[tag]; !ok {
			uncovered = append(uncovered, tag)
		}
	}
	if len(uncovered) > 0 {
		for _, u := range live {
			wrapped = append(wrapped, map[string]any{
				inboundKey:  uncovered,
				userKey:     []string{u.ID},
				outboundKey: ensureVia("direct", u.ID),
			})
		}
	}
	if chainErr != nil {
		return obs, wrapped, nil, nil, chainErr
	}
	extra := make([]frontSpec, 0, len(chains))
	for _, c := range chains {
		extra = append(extra, newExitFront(c.port, c.hops))
	}
	return obs, append(detourRules, wrapped...), extra, coreIn, nil
}

func inboundReality(in InboundSpec) bool {
	return strings.EqualFold(streamSecurity(in), "reality")
}

func streamSecurity(in InboundSpec) string {
	var stream struct {
		Security string `json:"security"`
	}
	if strings.TrimSpace(in.StreamJSON) != "" {
		_ = json.Unmarshal([]byte(in.StreamJSON), &stream)
	}
	return strings.ToLower(stream.Security)
}

func inboundNetwork(in InboundSpec) string {
	var stream struct {
		Network string `json:"network"`
	}
	if strings.TrimSpace(in.StreamJSON) != "" {
		_ = json.Unmarshal([]byte(in.StreamJSON), &stream)
	}
	n := strings.ToLower(strings.TrimSpace(stream.Network))
	if n == "websocket" {
		return "ws"
	}
	return n
}

func inboundWSPath(in InboundSpec) string {
	var stream struct {
		WSSettings struct {
			Path string `json:"path"`
		} `json:"wsSettings"`
	}
	if strings.TrimSpace(in.StreamJSON) != "" {
		_ = json.Unmarshal([]byte(in.StreamJSON), &stream)
	}
	path := strings.TrimSpace(stream.WSSettings.Path)
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

func inboundServerTLS(in InboundSpec) *tls.Config {
	if in.TLS != nil {
		return in.TLS.Clone()
	}
	if strings.TrimSpace(in.CertPEM) == "" || strings.TrimSpace(in.KeyPEM) == "" {
		return nil
	}
	cert, err := tls.X509KeyPair([]byte(in.CertPEM), []byte(in.KeyPEM))
	if err != nil {
		return nil
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func newFrontSpec(listen, dest, proto string, in InboundSpec, users []UserSpec, sendProxy bool) frontSpec {
	network := inboundNetwork(in)
	if network == "websocket" {
		network = "ws"
	}
	identity := identityFront(in, users)
	return frontSpec{
		InboundID:     in.ID,
		Addr:          listen,
		Dest:          dest,
		Protocol:      proto,
		Identity:      identity,
		ProxyProtocol: sendProxy && !identity,
		TLS:           inboundServerTLS(in),
		Network:       network,
		WSPath:        inboundWSPath(in),
	}
}

func loopbackPortFromAddr(addr string) int {
	if addr == "" {
		return 0
	}
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return 0
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 {
		return 0
	}
	return p
}

func preRegisterFrontLoopbackPorts(fronts []frontSpec) func() {
	var registered []int
	add := func(addr string) {
		if p := loopbackPortFromAddr(addr); p > 0 {
			registerInternalLoopbackPort(p)
			registered = append(registered, p)
		}
	}
	for _, spec := range fronts {
		add(spec.Dest)
		if spec.Exit {
			add(spec.Addr)
			for _, hop := range spec.Egress {
				add(hop.Addr)
			}
		}
	}
	return func() {
		for _, p := range registered {
			unregisterInternalLoopbackPort(p)
		}
	}
}

func startPolicyFronts(policy *policyEngine, specs []frontSpec) ([]*spliceFront, error) {
	var started []*spliceFront
	for _, spec := range specs {
		spec := spec
		ln, err := listenFrontSpec(spec.Addr, spec.DualStack)
		if err != nil {
			for _, f := range started {
				f.close()
			}
			return nil, err
		}
		front := &spliceFront{ln: ln, sem: make(chan struct{}, frontMaxConns)}
		regPort := func(addr string) {
			if p := loopbackPortFromAddr(addr); p > 0 {
				front.internalPorts = append(front.internalPorts, p)
				registerInternalLoopbackPort(p)
			}
		}
		regPort(spec.Dest)
		if spec.Exit {
			regPort(spec.Addr)
			for _, hop := range spec.Egress {
				regPort(hop.Addr)
			}
		}
		switch {
		case spec.Exit:
			go servePolicyExit(front, spec, policy)
		case spec.Identity && strings.EqualFold(spec.Protocol, "vless"):
			go serveVLESSFront(front, spec, policy)
		case spec.Identity && strings.EqualFold(spec.Protocol, "http"):
			go serveIdentityHTTP(front, spec, policy)
		case spec.Identity:
			go serveIdentitySpliceSpec(front, spec, policy)
		default:
			go serveSplice(front, spec)
		}
		started = append(started, front)
	}
	return started, nil
}

func serveSplice(front *spliceFront, spec frontSpec) {
	for {
		client, ok := acceptFrontConn(front, front.ln)
		if !ok {
			return
		}
		front.spawnTracked(client, func() {
			backend, err := net.DialTimeout("tcp", spec.Dest, 2*time.Second)
			if err != nil {
				_ = client.Close()
				return
			}
			if !front.track(backend) {
				_ = client.Close()
				return
			}
			defer front.drop(backend)
			defer client.Close()
			defer backend.Close()
			if spec.ProxyProtocol {
				if err := writeProxyProtocolV1(backend, client, backend); err != nil {
					return
				}
			}
			spliceHalfClose(client, backend)
		})
	}
}

func closeWrite(c net.Conn) {
	if c == nil {
		return
	}
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func spliceHalfClose(client, backend net.Conn) {
	wait := spliceHalfCloseWait
	var idleUp, idleDown atomic.Int64
	upDone := make(chan struct{})
	downDone := make(chan struct{})
	go func() {
		defer close(upDone)
		copyIdle(backend, client, &idleUp)
		closeWrite(backend)
		armSpliceIdle(backend, &idleDown, wait)
	}()
	go func() {
		defer close(downDone)
		copyIdle(client, backend, &idleDown)
		closeWrite(client)
		armSpliceIdle(client, &idleUp, wait)
	}()
	<-upDone
	<-downDone
}

func copyIdle(dst, src net.Conn, idle *atomic.Int64) {
	bp := copyBufPool.Get().(*[]byte)
	buf := *bp
	defer copyBufPool.Put(bp)
	for {
		if d := time.Duration(idle.Load()); d > 0 {
			_ = src.SetReadDeadline(time.Now().Add(d))
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func armSpliceIdle(src net.Conn, idle *atomic.Int64, wait time.Duration) {
	if src == nil {
		return
	}
	if wait <= 0 {
		_ = src.SetReadDeadline(time.Now())
		idle.Store(1)
		return
	}
	idle.Store(wait.Nanoseconds())
	_ = src.SetReadDeadline(time.Now().Add(wait))
}

func serveIdentitySpliceSpec(front *spliceFront, spec frontSpec, policy *policyEngine) {
	for {
		client, ok := acceptFrontConn(front, front.ln)
		if !ok {
			return
		}
		front.spawnTracked(client, func() { handleIdentitySOCKSSpec(front, client, spec, policy) })
	}
}

func serveIdentityHTTP(front *spliceFront, spec frontSpec, policy *policyEngine) {
	ln := net.Listener(front.ln)
	if spec.TLS != nil {
		ln = tls.NewListener(ln, spec.TLS)
	}
	for {
		client, ok := acceptFrontConn(front, ln)
		if !ok {
			return
		}
		front.spawnTracked(client, func() { handleIdentityHTTPSpec(front, client, spec, policy) })
	}
}

const maxProxyHeaderBytes = 64 << 10

type headerLimitReader struct {
	r      io.Reader
	rem    int64
	active bool
}

func (h *headerLimitReader) Read(p []byte) (int, error) {
	if !h.active {
		return h.r.Read(p)
	}
	if h.rem <= 0 {
		return 0, fmt.Errorf("proxy request headers too large")
	}
	if int64(len(p)) > h.rem {
		p = p[:h.rem]
	}
	n, err := h.r.Read(p)
	h.rem -= int64(n)
	return n, err
}

func handleIdentityHTTPSpec(front *spliceFront, client net.Conn, fspec frontSpec, policy *policyEngine) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	hr := &headerLimitReader{r: client, rem: maxProxyHeaderBytes, active: true}
	cr := bufio.NewReader(hr)
	req, err := http.ReadRequest(cr)
	if err != nil {
		return
	}
	hr.active = false
	user, pass, ok := proxyBasicAuth(req)
	if !ok {
		writeProxyStatus(client, http.StatusProxyAuthRequired, map[string]string{"Proxy-Authenticate": `Basic realm="nodemgt"`})
		return
	}
	spec, ok := policy.lookupForInbound(fspec.InboundID, user, pass)
	if !ok {
		writeProxyStatus(client, http.StatusProxyAuthRequired, map[string]string{"Proxy-Authenticate": `Basic realm="nodemgt"`})
		return
	}
	ip := connClientIP(client)
	releaseIP, ok := policy.acquireIP(spec.ID, ip, spec.DeviceLimit)
	if !ok {
		writeProxyStatus(client, http.StatusForbidden, nil)
		return
	}
	defer releaseIP()
	sessID := newFrontSessionID(spec.ID)
	policy.trackSession(&sessions.Session{ID: sessID, UserID: spec.ID, Conn: client})
	defer policy.sess.Remove(sessID)
	backend, err := net.DialTimeout("tcp", fspec.Dest, 2*time.Second)
	if err != nil {
		writeProxyStatus(client, http.StatusBadGateway, nil)
		return
	}
	if !front.track(backend) {
		writeProxyStatus(client, http.StatusServiceUnavailable, nil)
		return
	}
	defer front.drop(backend)
	defer backend.Close()
	_ = backend.SetDeadline(time.Now().Add(3 * time.Second))
	if !fspec.PreserveIdentity && fspec.LoopUser != "" {
		token := base64.StdEncoding.EncodeToString([]byte(fspec.LoopUser + ":" + fspec.LoopPass))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	var untrackReq func()
	var reqWriter *policyMeterWriter
	if req.Method != http.MethodConnect && strings.EqualFold(req.Method, http.MethodConnect) {
		writeProxyStatus(client, http.StatusBadRequest, nil)
		return
	}
	isConnect := req.Method == http.MethodConnect
	var writeDst io.Writer = backend
	if isConnect {
		if req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
			writeProxyStatus(client, http.StatusBadRequest, nil)
			return
		}
		req.Body = http.NoBody
		req.ContentLength = 0
		req.TransferEncoding = nil
		req.Header.Del("Content-Length")
		req.Header.Del("Transfer-Encoding")
	} else {
		// Prevent HTTP keep-alive reuse across the spliced socket so every
		// subsequent HTTP proxy request must re-authenticate on a fresh session.
		req.Close = true
		req.Header.Set("Connection", "close")
		req.Header.Set("Proxy-Connection", "close")
		if policy != nil {
			_ = backend.SetDeadline(time.Time{})
			if req.Body != nil && req.Body != http.NoBody {
				_ = client.SetDeadline(time.Time{})
			}
			reqStop := make(chan struct{})
			var reqStopOnce sync.Once
			closeReqStop := func() { reqStopOnce.Do(func() { close(reqStop) }) }
			if policy.sess != nil {
				untrackReq = policy.sess.Track(spec.ID, spliceAbortCloser{
					closeStop: closeReqStop,
					client:    client,
					backend:   backend,
				})
			}
			reqWriter = &policyMeterWriter{
				w:      backend,
				userID: spec.ID,
				policy: policy,
				stop:   reqStop,
			}
			writeDst = reqWriter
		}
	}
	writeErr := req.WriteProxy(writeDst)
	if untrackReq != nil {
		untrackReq()
	}
	if reqWriter != nil && reqWriter.exhausted {
		policy.deny(spec.ID)
		return
	}
	if writeErr != nil {
		return
	}
	br := bufio.NewReader(backend)
	if isConnect {
		head, status, err := readHTTPHead(br)
		if err != nil {
			return
		}
		if _, err := client.Write(head); err != nil {
			return
		}
		if status != http.StatusOK {
			return
		}
		_ = client.SetDeadline(time.Time{})
		_ = backend.SetDeadline(time.Time{})
		splicePolicy(client, backend, cr, br, spec.ID, policy)
		return
	}
	// For non-CONNECT requests, close client->backend half so pipelined HTTP
	// requests cannot bypass Proxy-Authorization re-checking on this socket.
	closeWrite(backend)
	_ = client.SetDeadline(time.Time{})
	_ = backend.SetDeadline(time.Time{})
	stop := make(chan struct{})
	var stopOnce sync.Once
	closeStop := func() { stopOnce.Do(func() { close(stop) }) }
	if policy != nil && policy.sess != nil {
		untrackResp := policy.sess.Track(spec.ID, spliceAbortCloser{
			closeStop: closeStop,
			client:    client,
			backend:   backend,
		})
		defer untrackResp()
	}
	policyCopy(client, br, spec.ID, policy, stop)
	closeStop()
}

type policyMeterWriter struct {
	w         io.Writer
	userID    string
	policy    *policyEngine
	stop      <-chan struct{}
	exhausted bool
}

func (w *policyMeterWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if w.exhausted {
			w.policy.deny(w.userID)
			return total, io.ErrShortWrite
		}
		allowed, exhausted, ok := w.policy.takeBytesEx(w.userID, len(p), w.stop)
		if !ok || allowed <= 0 {
			if exhausted {
				w.policy.deny(w.userID)
			}
			return total, io.ErrShortWrite
		}
		n, err := w.w.Write(p[:allowed])
		total += n
		if err != nil {
			if exhausted {
				w.exhausted = true
			}
			return total, err
		}
		if n < allowed {
			if exhausted {
				w.exhausted = true
			}
			return total, io.ErrShortWrite
		}
		p = p[allowed:]
		if exhausted {
			w.exhausted = true
			if len(p) > 0 {
				w.policy.deny(w.userID)
				return total, io.ErrShortWrite
			}
		}
	}
	return total, nil
}

func readHTTPHead(r *bufio.Reader) ([]byte, int, error) {
	const maxHead = 8192
	var buf []byte
	for len(buf) < maxHead {
		line, err := r.ReadSlice('\n')
		if len(buf)+len(line) > maxHead {
			return nil, 0, fmt.Errorf("http head")
		}
		buf = append(buf, line...)
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			return nil, 0, err
		}
		if bytes.HasSuffix(buf, []byte("\r\n\r\n")) {
			status := string(buf)
			if i := strings.Index(status, "\r\n"); i > 0 {
				status = status[:i]
			}
			parts := strings.SplitN(status, " ", 3)
			if len(parts) < 2 {
				return buf, 0, fmt.Errorf("http status")
			}
			code, err := strconv.Atoi(parts[1])
			if err != nil {
				return buf, 0, err
			}
			return buf, code, nil
		}
	}
	return nil, 0, fmt.Errorf("http head")
}

func proxyBasicAuth(req *http.Request) (user, pass string, ok bool) {
	if req == nil {
		return "", "", false
	}
	raw := strings.TrimSpace(req.Header.Get("Proxy-Authorization"))
	const prefix = "Basic "
	if !strings.HasPrefix(raw, prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(decoded), ":")
	return strings.TrimSpace(user), pass, ok && strings.TrimSpace(user) != ""
}

func writeProxyStatus(w io.Writer, status int, extra map[string]string) {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for key, value := range extra {
		fmt.Fprintf(&b, "%s: %s\r\n", key, value)
	}
	b.WriteString("Content-Length: 0\r\nConnection: close\r\n\r\n")
	_, _ = io.WriteString(w, b.String())
}

func servePolicyExit(front *spliceFront, spec frontSpec, policy *policyEngine) {
	for {
		client, ok := acceptFrontConn(front, front.ln)
		if !ok {
			return
		}
		front.spawnTracked(client, func() { handlePolicyExitSOCKS(front, client, policy, spec.Egress) })
	}
}

func handlePolicyExitSOCKS(front *spliceFront, client net.Conn, policy *policyEngine, hops []egressHop) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	cr := bufio.NewReader(client)
	greeting, err := readSOCKS5Greeting(cr)
	if err != nil {
		return
	}
	if !socks5HasUserPass(greeting) {
		_, _ = client.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x02}); err != nil {
		return
	}
	user, pass, _, err := readSOCKS5UserPass(cr)
	if err != nil {
		return
	}
	spec, ok := policy.lookup(user, pass)
	if !ok {
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	if _, err := client.Write([]byte{0x01, 0x00}); err != nil {
		return
	}
	req, err := readSOCKS5AddrHead(cr)
	if err != nil {
		return
	}
	sessID := newFrontSessionID(spec.ID)
	policy.trackSession(&sessions.Session{ID: sessID, UserID: spec.ID, Conn: client, HideIP: true})
	defer policy.sess.Remove(sessID)
	if socks5Cmd(req) == 0x03 {
		handlePolicyExitUDP(front, client, policy, spec, hops)
		return
	}
	dest, err := socks5Dest(req)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	backend, err := dialThroughEgress(hops, dest, policy.currentDialStack())
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if !front.track(backend) {
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer front.drop(backend)
	defer backend.Close()
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = backend.SetDeadline(time.Time{})
	splicePolicy(client, backend, cr, backend, spec.ID, policy)
}

func dialThroughEgress(hops []egressHop, dest, stack string) (net.Conn, error) {
	if isBlockedDestAddr(dest) {
		return nil, fmt.Errorf("blocked destination")
	}
	if len(hops) == 0 {
		return dialTCPWithStack(dest, stack, 2*time.Second)
	}
	conn, err := net.DialTimeout("tcp", hops[0].Addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	for i, hop := range hops {
		next := dest
		if i+1 < len(hops) {
			next = hops[i+1].Addr
		}
		nextConn, err := hopConnect(conn, hop, next)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = nextConn
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func hopConnect(conn net.Conn, hop egressHop, dest string) (net.Conn, error) {
	switch strings.ToLower(hop.Protocol) {
	case "http":
		return httpProxyConnect(conn, hop, dest)
	case "vless":
		stream, err := wrapHopSecurity(conn, hop)
		if err != nil {
			return nil, err
		}
		stream, err = wrapHopWS(stream, hop)
		if err != nil {
			return nil, err
		}
		if err := vlessClientConnect(stream, hop.UUID, dest); err != nil {
			return nil, err
		}
		return newVLESSStreamConn(stream), nil
	default:
		if err := socks5ClientConnect(conn, hop.User, hop.Pass, dest); err != nil {
			return nil, err
		}
		return conn, nil
	}
}

func wrapHopSecurity(conn net.Conn, hop egressHop) (net.Conn, error) {
	switch strings.ToLower(strings.TrimSpace(hop.Security)) {
	case "", "none":
		return conn, nil
	case "tls":
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: hopTLSServerName(hop)}
		hopTLSMu.Lock()
		if hopTLSRootCAs != nil {
			cfg.RootCAs = hopTLSRootCAs
		}
		hopTLSMu.Unlock()
		inner := tls.Client(conn, cfg)
		if err := inner.Handshake(); err != nil {
			return nil, err
		}
		return inner, nil
	default:
		return nil, fmt.Errorf("hop security")
	}
}

func hopTLSServerName(hop egressHop) string {
	if sni := strings.TrimSpace(hop.SNI); sni != "" {
		return sni
	}
	host, _, err := net.SplitHostPort(hop.Addr)
	if err == nil && host != "" {
		return host
	}
	if hop.Addr != "" {
		return hop.Addr
	}
	return "localhost"
}

func wsRequestURL(addr, rawPath string) url.URL {
	if rawPath == "" {
		rawPath = "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	path, query, _ := strings.Cut(rawPath, "?")
	decoded, err := url.PathUnescape(path)
	if err != nil {
		decoded = path
	}
	u := url.URL{Scheme: "ws", Host: addr, Path: decoded, RawQuery: query}
	if path != decoded {
		u.RawPath = path
	}
	return u
}

func wrapHopWS(conn net.Conn, hop egressHop) (net.Conn, error) {
	if hop.Transport != "ws" {
		return conn, nil
	}
	u := wsRequestURL(hop.Addr, hop.WSPath)
	hdr := http.Header{}
	if hop.WSHost != "" {
		hdr.Set("Host", hop.WSHost)
	}
	dialer := websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			return conn, nil
		},
		HandshakeTimeout: 3 * time.Second,
	}
	ws, _, err := dialer.Dial(u.String(), hdr)
	if err != nil {
		return nil, err
	}
	return newWSConn(ws), nil
}

func newVLESSStreamConn(conn net.Conn) net.Conn {
	return &vlessStreamConn{Conn: conn, skipper: vlessReplySkipper{r: conn}}
}

type vlessStreamConn struct {
	net.Conn
	skipper vlessReplySkipper
}

func (c *vlessStreamConn) Read(p []byte) (int, error) {
	return c.skipper.Read(p)
}

func vlessClientConnect(conn net.Conn, uuid, dest string) error {
	id, err := parseUUIDBytes(uuid)
	if err != nil {
		return err
	}
	req, err := vlessConnectRequest(id, dest)
	if err != nil {
		return err
	}
	_, err = conn.Write(req)
	return err
}

func parseUUIDBytes(s string) ([]byte, error) {
	raw := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	id, err := hex.DecodeString(raw)
	if err != nil || len(id) != 16 {
		return nil, fmt.Errorf("vless uuid")
	}
	return id, nil
}

func vlessConnectRequest(id []byte, dest string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("vless port")
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, uint16(port))
	req := append([]byte{0}, id...)
	req = append(req, 0, 1)
	req = append(req, pb...)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return append(append(req, 1), v4...), nil
		}
		return append(append(req, 3), ip.To16()...), nil
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("vless host")
	}
	return append(append(req, 2, byte(len(host))), host...), nil
}

func socks5ClientHandshake(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("socks auth length")
	}
	setTCPNoDelay(conn)
	if user != "" {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	} else if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		return err
	}
	if method[0] != 0x05 {
		return fmt.Errorf("socks ver")
	}
	switch method[1] {
	case 0x00:
		return nil
	case 0x02:
		if user == "" {
			return fmt.Errorf("socks method")
		}
		if _, err := conn.Write(socks5UserPassBytes(user, pass)); err != nil {
			return err
		}
		auth := make([]byte, 2)
		if _, err := io.ReadFull(conn, auth); err != nil {
			return err
		}
		if auth[1] != 0 {
			return fmt.Errorf("socks auth")
		}
		return nil
	default:
		return fmt.Errorf("socks method")
	}
}

func socks5ClientConnect(conn net.Conn, user, pass, dest string) error {
	if err := socks5ClientHandshake(conn, user, pass); err != nil {
		return err
	}
	req, err := socks5ConnectRequest(dest)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	return socks5SkipReply(conn)
}

func socks5ConnectRequest(dest string) ([]byte, error) {
	return socks5CommandRequest(0x01, dest)
}

func socks5CommandRequest(cmd byte, dest string) ([]byte, error) {
	addr, err := socks5Addr(dest)
	if err != nil {
		return nil, err
	}
	return append([]byte{0x05, cmd, 0x00}, addr...), nil
}

func socks5Addr(dest string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("socks port")
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, uint16(port))
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return append(append([]byte{0x01}, v4...), pb...), nil
		}
		return append(append([]byte{0x04}, ip.To16()...), pb...), nil
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("socks host")
	}
	return append(append([]byte{0x03, byte(len(host))}, host...), pb...), nil
}

func socks5SkipReply(r io.Reader) error {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return err
	}
	if head[0] != 0x05 || head[1] != 0 {
		return fmt.Errorf("socks reply")
	}
	_, err := readSOCKS5AddrTail(r, head[3])
	return err
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func validProxyDest(dest string) bool {
	if dest == "" || len(dest) > 300 {
		return false
	}
	for i := 0; i < len(dest); i++ {
		if dest[i] <= 0x20 || dest[i] >= 0x7f {
			return false
		}
	}
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil || host == "" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port > 0 && port <= 65535
}

func httpProxyConnect(conn net.Conn, hop egressHop, dest string) (net.Conn, error) {
	if !validProxyDest(dest) {
		return nil, fmt.Errorf("invalid proxy dest")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", dest, dest)
	if hop.User != "" {
		token := base64.StdEncoding.EncodeToString([]byte(hop.User + ":" + hop.Pass))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", token)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 1024)
	_, code, err := readHTTPHead(br)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("http connect")
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func socks5Cmd(req []byte) byte {
	if len(req) < 2 {
		return 0
	}
	return req[1]
}

func socks5Dest(req []byte) (string, error) {
	if len(req) < 7 || req[0] != 0x05 {
		return "", fmt.Errorf("socks dest")
	}
	switch req[3] {
	case 0x01:
		if len(req) < 10 {
			return "", fmt.Errorf("socks ipv4")
		}
		host := net.IP(req[4:8]).String()
		port := binary.BigEndian.Uint16(req[8:10])
		return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
	case 0x04:
		if len(req) < 22 {
			return "", fmt.Errorf("socks ipv6")
		}
		host := net.IP(req[4:20]).String()
		port := binary.BigEndian.Uint16(req[20:22])
		return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
	case 0x03:
		if len(req) < 5 {
			return "", fmt.Errorf("socks domain")
		}
		n := int(req[4])
		if len(req) < 7+n {
			return "", fmt.Errorf("socks domain")
		}
		host := string(req[5 : 5+n])
		for i := 0; i < len(host); i++ {
			if host[i] <= 0x20 || host[i] >= 0x7f {
				return "", fmt.Errorf("socks domain")
			}
		}
		port := binary.BigEndian.Uint16(req[5+n : 7+n])
		return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
	default:
		return "", fmt.Errorf("socks atyp")
	}
}

func handleIdentitySOCKSSpec(front *spliceFront, client net.Conn, fspec frontSpec, policy *policyEngine) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	cr := bufio.NewReader(client)
	greeting, err := readSOCKS5Greeting(cr)
	if err != nil {
		return
	}
	if !socks5HasUserPass(greeting) {
		_, _ = client.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x02}); err != nil {
		return
	}
	user, pass, _, err := readSOCKS5UserPass(cr)
	if err != nil {
		return
	}
	spec, ok := policy.lookupForInbound(fspec.InboundID, user, pass)
	if !ok {
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	ip := connClientIP(client)
	releaseIP, ok := policy.acquireIP(spec.ID, ip, spec.DeviceLimit)
	if !ok {
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	defer releaseIP()
	sessID := newFrontSessionID(spec.ID)
	policy.trackSession(&sessions.Session{ID: sessID, UserID: spec.ID, Conn: client})
	defer policy.sess.Remove(sessID)
	backend, err := net.DialTimeout("tcp", fspec.Dest, 2*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	if !front.track(backend) {
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	defer front.drop(backend)
	defer backend.Close()
	_ = backend.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(backend)
	backUser, backPass := user, pass
	backGreeting := greeting
	if !fspec.PreserveIdentity && fspec.LoopUser != "" {
		backUser, backPass = fspec.LoopUser, fspec.LoopPass
		backGreeting = []byte{0x05, 0x01, 0x02}
	}
	if _, err := backend.Write(backGreeting); err != nil {
		return
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(br, method); err != nil || method[0] != 0x05 || method[1] != 0x02 {
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	auth := socks5UserPassBytes(backUser, backPass)
	if _, err := backend.Write(auth); err != nil {
		return
	}
	authReply := make([]byte, 2)
	if _, err := io.ReadFull(br, authReply); err != nil || authReply[1] != 0 {
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	if _, err := client.Write([]byte{0x01, 0x00}); err != nil {
		return
	}
	req, err := readSOCKS5AddrHead(cr)
	if err != nil {
		return
	}
	if len(req) >= 2 && req[0] == 0x05 && req[1] == 0x03 {
		// Route SOCKS5 UDP ASSOCIATE through our metered, rate-limited,
		// control-IP-pinned policy UDP handler so the backend core's internal
		// loopback UDP relay port is never exposed directly to remote clients.
		_ = backend.Close()
		front.drop(backend)
		handlePolicyExitUDP(front, client, policy, spec, []egressHop{{
			Protocol: "socks",
			Addr:     fspec.Dest,
			User:     backUser,
			Pass:     backPass,
		}})
		return
	}
	if len(req) < 2 || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := backend.Write(req); err != nil {
		return
	}
	reply, err := readSOCKS5AddrHead(br)
	if err != nil {
		return
	}
	if _, err := client.Write(reply); err != nil {
		return
	}
	if len(reply) < 2 || reply[1] != 0 {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = backend.SetDeadline(time.Time{})
	splicePolicy(client, backend, cr, br, spec.ID, policy)
}

func serveVLESSFront(front *spliceFront, spec frontSpec, policy *policyEngine) {
	ln := net.Listener(front.ln)
	if spec.TLS != nil {
		ln = tls.NewListener(ln, spec.TLS)
	}
	if spec.Network == "ws" {
		serveVLESSWS(front, ln, spec, policy)
		return
	}
	for {
		client, ok := acceptFrontConn(front, ln)
		if !ok {
			return
		}
		front.spawnTracked(client, func() { handleIdentityVLESSSpec(front, client, spec, policy) })
	}
}

var wsUpgrader = websocket.Upgrader{
	CheckOrigin: func(*http.Request) bool { return true },
}

func serveVLESSWS(front *spliceFront, ln net.Listener, spec frontSpec, policy *policyEngine) {
	wantPath, _, _ := strings.Cut(strings.TrimSpace(spec.WSPath), "?")
	if wantPath == "" {
		wantPath = "/"
	}
	if !strings.HasPrefix(wantPath, "/") {
		wantPath = "/" + wantPath
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantPath != "/" && r.URL.Path != wantPath {
			http.NotFound(w, r)
			return
		}
		wc, err := wsUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn := newWSConn(wc)
		front.spawnTracked(conn, func() { handleIdentityVLESSSpec(front, conn, spec, policy) })
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	front.setHTTPServer(srv)
	_ = srv.Serve(ln)
}

func handleIdentityVLESSSpec(front *spliceFront, client net.Conn, fspec frontSpec, policy *policyEngine) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	header, uuid, err := readVLESSRequest(client)
	if err != nil {
		return
	}
	spec, ok := policy.lookupUUIDForInbound(fspec.InboundID, uuid)
	if !ok {
		return
	}
	ip := connClientIP(client)
	releaseIP, ok := policy.acquireIP(spec.ID, ip, spec.DeviceLimit)
	if !ok {
		return
	}
	defer releaseIP()
	sessID := newFrontSessionID(spec.ID)
	policy.trackSession(&sessions.Session{ID: sessID, UserID: spec.ID, Conn: client})
	defer policy.sess.Remove(sessID)
	backend, err := net.DialTimeout("tcp", fspec.Dest, 2*time.Second)
	if err != nil {
		return
	}
	if !front.track(backend) {
		return
	}
	defer front.drop(backend)
	defer backend.Close()
	if !fspec.PreserveIdentity && fspec.LoopUUID != "" && len(header) >= 17 {
		if loopBytes, err := parseUUIDBytes(fspec.LoopUUID); err == nil {
			copy(header[1:17], loopBytes)
		}
	}
	if _, err := backend.Write(header); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = backend.SetDeadline(time.Time{})
	splicePolicy(client, backend, client, &vlessReplyReader{r: backend, client: client}, spec.ID, policy)
}

type vlessReplySkipper struct {
	r      io.Reader
	primed bool
}

func (v *vlessReplySkipper) Read(p []byte) (int, error) {
	if !v.primed {
		v.primed = true
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(v.r, hdr); err != nil {
			return 0, err
		}
		if hdr[1] > 0 {
			if _, err := io.ReadFull(v.r, make([]byte, int(hdr[1]))); err != nil {
				return 0, err
			}
		}
	}
	return v.r.Read(p)
}

type vlessReplyReader struct {
	r      io.Reader
	client io.Writer
	primed bool
}

func (v *vlessReplyReader) Read(p []byte) (int, error) {
	if !v.primed {
		v.primed = true
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(v.r, hdr); err != nil {
			return 0, err
		}
		if hdr[1] > 0 {
			extra := make([]byte, int(hdr[1]))
			if _, err := io.ReadFull(v.r, extra); err != nil {
				return 0, err
			}
			hdr = append(hdr, extra...)
		}
		if _, err := v.client.Write(hdr); err != nil {
			return 0, err
		}
	}
	return v.r.Read(p)
}

type spliceAbortCloser struct {
	closeStop func()
	client    net.Conn
	backend   net.Conn
}

func (c spliceAbortCloser) Close() error {
	if c.closeStop != nil {
		c.closeStop()
	}
	if c.client != nil {
		_ = c.client.Close()
	}
	if c.backend != nil {
		_ = c.backend.Close()
	}
	return nil
}

func splicePolicy(client, backend net.Conn, cr, br io.Reader, userID string, policy *policyEngine) {
	stop := make(chan struct{})
	var stopOnce sync.Once
	closeStop := func() { stopOnce.Do(func() { close(stop) }) }
	if policy != nil && policy.sess != nil {
		untrack := policy.sess.Track(userID, spliceAbortCloser{
			closeStop: closeStop,
			client:    client,
			backend:   backend,
		})
		defer untrack()
	}
	done := make(chan struct{}, 2)
	go func() {
		policyCopy(backend, cr, userID, policy, stop)
		done <- struct{}{}
	}()
	go func() {
		policyCopy(client, br, userID, policy, stop)
		done <- struct{}{}
	}()
	<-done
	closeStop()
	_ = client.Close()
	_ = backend.Close()
	<-done
}

func policyCopy(dst io.Writer, src io.Reader, userID string, policy *policyEngine, stop <-chan struct{}) {
	bp := copyBufPool.Get().(*[]byte)
	buf := *bp
	defer copyBufPool.Put(bp)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			off := 0
			for off < n {
				got, exhausted, ok := policy.takeBytesEx(userID, n-off, stop)
				if !ok || got <= 0 {
					if exhausted {
						policy.deny(userID)
					}
					return
				}
				if _, werr := dst.Write(buf[off : off+got]); werr != nil {
					if exhausted {
						policy.deny(userID)
					}
					return
				}
				if exhausted {
					policy.deny(userID)
					return
				}
				off += got
			}
		}
		if err != nil {
			return
		}
	}
}

func readVLESSRequest(r io.Reader) ([]byte, string, error) {
	hdr := make([]byte, 18)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, "", err
	}
	if hdr[0] != 0 {
		return nil, "", fmt.Errorf("vless version %d", hdr[0])
	}
	addonLen := int(hdr[17])
	mid := make([]byte, addonLen+1+2+1)
	if _, err := io.ReadFull(r, mid); err != nil {
		return nil, "", err
	}
	atyp := mid[len(mid)-1]
	var addr []byte
	switch atyp {
	case 1:
		addr = make([]byte, 4)
		if _, err := io.ReadFull(r, addr); err != nil {
			return nil, "", err
		}
	case 2:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, "", err
		}
		host := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, host); err != nil {
			return nil, "", err
		}
		addr = append(lb, host...)
	case 3:
		addr = make([]byte, 16)
		if _, err := io.ReadFull(r, addr); err != nil {
			return nil, "", err
		}
	default:
		return nil, "", fmt.Errorf("vless atyp")
	}
	raw := append(append(hdr, mid...), addr...)
	return raw, formatUUID(hdr[1:17]), nil
}

func formatUUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func readSOCKS5Greeting(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("not socks5")
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return nil, err
	}
	return append(hdr, methods...), nil
}

func socks5HasUserPass(greeting []byte) bool {
	if len(greeting) < 2 {
		return false
	}
	for _, m := range greeting[2:] {
		if m == 0x02 {
			return true
		}
	}
	return false
}

func readSOCKS5UserPass(r io.Reader) (user, pass string, raw []byte, err error) {
	hdr := make([]byte, 2)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return "", "", nil, err
	}
	userBytes := make([]byte, int(hdr[1]))
	if _, err = io.ReadFull(r, userBytes); err != nil {
		return "", "", nil, err
	}
	plen := make([]byte, 1)
	if _, err = io.ReadFull(r, plen); err != nil {
		return "", "", nil, err
	}
	passBytes := make([]byte, int(plen[0]))
	if _, err = io.ReadFull(r, passBytes); err != nil {
		return "", "", nil, err
	}
	raw = append(append(append([]byte{}, hdr...), userBytes...), append(plen, passBytes...)...)
	return string(userBytes), string(passBytes), raw, nil
}

func socks5UserPassBytes(user, pass string) []byte {
	out := []byte{0x01, byte(len(user))}
	out = append(out, []byte(user)...)
	out = append(out, byte(len(pass)))
	out = append(out, []byte(pass)...)
	return out
}

func readSOCKS5AddrHead(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	var n int
	switch hdr[3] {
	case 0x01:
		n = 4 + 2
	case 0x04:
		n = 16 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return nil, err
		}
		rest := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, rest); err != nil {
			return nil, err
		}
		return append(append(hdr, l...), rest...), nil
	default:
		return nil, fmt.Errorf("bad atyp")
	}
	rest := make([]byte, n)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(hdr, rest...), nil
}
