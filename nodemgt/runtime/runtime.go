package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nuomiiiii/lite-agent/nodemgt/certstore"
	"github.com/nuomiiiii/lite-agent/nodemgt/coreadapter"
	"github.com/nuomiiiii/lite-agent/nodemgt/geostore"
	"github.com/nuomiiiii/lite-agent/nodemgt/quota"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

type Runtime struct {
	opMu                sync.Mutex
	flushMu             sync.Mutex
	pendingFileMu       sync.Mutex
	mu                  sync.Mutex
	dir                 string
	certs               *certstore.Store
	geo                 *geostore.Store
	cores               []coreadapter.Core
	users               []coreadapter.UserSpec
	denied              map[string]struct{}
	expiredDenied       map[string]struct{}
	quotaDenied         map[string]struct{}
	usageSync           map[string]*userUsageSync
	resetGen            map[string]uint64
	lastNodeUUID        string
	lastAckedOps        map[string]struct{}
	sendingBatchID      string
	sendingUserID       string
	sendingRawBytes     int64
	sendingRawUp        int64
	sendingRawDown      int64
	sendingAlreadyAcked bool
	sendingReset        bool
	lastSnap            json.RawMessage
	ops                 opLog
	cancel              context.CancelFunc
	result              func(method string, params any)
	sender              func(method string, params any) error
	geoBusy             atomic.Bool
}

type sentUsageBatch struct {
	BatchID string
	Bytes   int64
	SentAt  time.Time
}

type userUsageSync struct {
	BaseUsed    int64
	ResetCycle  string
	ResetGen    uint64
	HasResetGen bool
	InFlight    []sentUsageBatch
}

type permanentUsageError interface {
	error
	PermanentUsageRejection() bool
}

func isPermanentUsageRejection(err error) bool {
	if err == nil {
		return false
	}
	var p permanentUsageError
	return errors.As(err, &p) && p.PermanentUsageRejection()
}

func (r *Runtime) bumpResetGenLocked(userID string) {
	if userID == "" {
		return
	}
	if r.resetGen == nil {
		r.resetGen = map[string]uint64{}
	}
	r.resetGen[userID]++
}

func (r *Runtime) snapshotResetGen() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.resetGen) == 0 {
		return nil
	}
	snap := make(map[string]uint64, len(r.resetGen))
	for k, v := range r.resetGen {
		snap[k] = v
	}
	return snap
}

func (r *Runtime) snapshotMasterResetGen() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.usageSync) == 0 {
		return nil
	}
	snap := make(map[string]uint64, len(r.usageSync))
	for k, st := range r.usageSync {
		if st != nil && st.HasResetGen {
			snap[k] = st.ResetGen
		}
	}
	return snap
}

const maxSentUsageRetention = 30 * time.Minute

func usageDedupOpID(nodeUUID, batchID, userID string) string {
	sum := sha256.Sum256([]byte("usage:" + strings.TrimSpace(nodeUUID) + ":" + strings.TrimSpace(batchID) + ":" + strings.TrimSpace(userID)))
	return hex.EncodeToString(sum[:])
}

type snapshotMode int

const (
	snapApplyConfig snapshotMode = iota
	snapSyncQuota
	snapInternalReload
)

const currentTargetFingerprintVersion = 3

type opLog struct {
	LatestSeq           int            `json:"latest_seq"`
	LatestID            string         `json:"latest_apply_id"`
	LatestTarget        string         `json:"latest_target"`
	LatestTargetVersion int            `json:"latest_target_version,omitempty"`
	Applied             map[string]int `json:"applied"`
}

const usageAccountingScopeServer = "server"

type pendingUsageItem struct {
	UserID          string  `json:"user_id"`
	Bytes           int64   `json:"bytes"`
	UpBytes         int64   `json:"up_bytes,omitempty"`
	DownBytes       int64   `json:"down_bytes,omitempty"`
	AccountingScope string  `json:"accounting_scope,omitempty"`
	ResetGen        *uint64 `json:"reset_gen,omitempty"`
}

func (item pendingUsageItem) hasUsage() bool {
	return item.Bytes > 0 || item.UpBytes > 0 || item.DownBytes > 0
}

func (item pendingUsageItem) effectiveBytesForMode(mode string) int64 {
	if item.AccountingScope == usageAccountingScopeServer && (item.UpBytes > 0 || item.DownBytes > 0) {
		switch coreadapter.NormalizeTrafficMode(mode) {
		case coreadapter.TrafficModeDown:
			return max(item.DownBytes, 0)
		case coreadapter.TrafficModeUp:
			return max(item.UpBytes, 0)
		default:
			return quota.SatAdd(item.UpBytes, item.DownBytes)
		}
	}
	return max(item.Bytes, 0)
}

type pendingUsage struct {
	BatchID string             `json:"batch_id"`
	Items   []pendingUsageItem `json:"items"`
}

func mergeUsageItems(snaps []coreadapter.Snapshot) []pendingUsageItem {
	type totals struct {
		bytes, up, down int64
	}
	byUser := map[string]totals{}
	order := make([]string, 0, len(snaps))
	for _, snap := range snaps {
		if snap.UserID == "" || coreadapter.IsInboundAccountID(snap.UserID) {
			continue
		}
		if snap.Bytes <= 0 && snap.UpBytes <= 0 && snap.DownBytes <= 0 {
			continue
		}
		if _, ok := byUser[snap.UserID]; !ok {
			order = append(order, snap.UserID)
		}
		cur := byUser[snap.UserID]
		if snap.Bytes > 0 {
			cur.bytes = quota.SatAdd(cur.bytes, snap.Bytes)
		}
		if snap.UpBytes > 0 {
			cur.up = quota.SatAdd(cur.up, snap.UpBytes)
		}
		if snap.DownBytes > 0 {
			cur.down = quota.SatAdd(cur.down, snap.DownBytes)
		}
		byUser[snap.UserID] = cur
	}
	sort.Strings(order)
	items := make([]pendingUsageItem, 0, len(order))
	for _, id := range order {
		t := byUser[id]
		scope := ""
		if t.up > 0 || t.down > 0 {
			scope = usageAccountingScopeServer
		}
		items = append(items, pendingUsageItem{
			UserID:          id,
			Bytes:           t.bytes,
			UpBytes:         t.up,
			DownBytes:       t.down,
			AccountingScope: scope,
		})
	}
	return items
}

var global *Runtime

func Start(configFile string, result func(method string, params any)) (*Runtime, error) {
	dir := filepath.Join(filepath.Dir(configFile), "nodemgt")
	certs, err := certstore.Open(filepath.Join(dir, "certs"))
	if err != nil {
		return nil, err
	}
	geo, err := geostore.Open(filepath.Join(dir, "geo"))
	if err != nil {
		return nil, err
	}
	geostore.BindXray(geo.Dir)
	coreadapter.SetGeoAssetDir(geo.Dir)
	_ = os.MkdirAll(dir, 0o700)
	ctx, cancel := context.WithCancel(context.Background())
	rt := &Runtime{
		dir:           dir,
		certs:         certs,
		geo:           geo,
		cores:         coreadapter.All(),
		denied:        map[string]struct{}{},
		expiredDenied: map[string]struct{}{},
		quotaDenied:   map[string]struct{}{},
		usageSync:     map[string]*userUsageSync{},
		ops:           opLog{Applied: map[string]int{}},
		cancel:        cancel,
		result:        result,
	}
	global = rt
	log.Printf("Lite-Plus Agent cores: xray %s linked=%v; sing-box %s linked=%v",
		coreadapter.XrayVersion, rt.cores[0].Linked(),
		coreadapter.SingBoxVersion, rt.cores[1].Linked())
	rt.loadDenied()
	rt.loadExpired()
	rt.loadQuotaDenied()
	rt.loadOps()
	if err := rt.restore(); err != nil && !os.IsNotExist(err) {
		log.Printf("nodemgt restore: %v", err)
	}
	go rt.loop(ctx)
	return rt, nil
}

var liveInboundsHook atomic.Value

func SetLiveInboundsHook(fn func(bool)) {
	liveInboundsHook.Store(fn)
}

func notifyLiveInbounds(live bool) {
	v := liveInboundsHook.Load()
	if fn, ok := v.(func(bool)); ok && fn != nil {
		fn(live)
	}
}

func coresHaveLiveInbounds(cores []coreadapter.Core) bool {
	for _, core := range cores {
		if core != nil && core.LiveInbounds() {
			return true
		}
	}
	return false
}

func Current() *Runtime { return global }

func (r *Runtime) SetSender(fn func(method string, params any) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sender = fn
}

func (r *Runtime) loop(ctx context.Context) {
	expireTick := time.NewTicker(time.Second)
	usageTick := time.NewTicker(15 * time.Second)
	certTick := time.NewTicker(time.Minute)
	geoTick := time.NewTicker(12 * time.Hour)
	defer expireTick.Stop()
	defer usageTick.Stop()
	defer certTick.Stop()
	defer geoTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-expireTick.C:
			r.expireUsers()
		case <-usageTick.C:
			r.FlushUsage()
		case <-certTick.C:
			r.reloadRenewedFileCerts()
		case <-geoTick.C:
			r.refreshGeo(ctx)
		}
	}
}

func (r *Runtime) refreshGeo(ctx context.Context) {
	if r == nil || r.geo == nil {
		return
	}
	if !r.geoBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.geoBusy.Store(false)
		r.geo.RefreshStale(ctx)
	}()
}

func (r *Runtime) HandleControl(params any, eventID string) bool {
	raw, _ := json.Marshal(params)
	var cmd struct {
		OperationID string          `json:"operation_id"`
		Kind        string          `json:"kind"`
		Payload     json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &cmd); err != nil {
		return false
	}
	if cmd.Kind == "testOutbound" || cmd.Kind == v2.ProbeVLESSReverse {
		var p probePayload
		_ = json.Unmarshal(cmd.Payload, &p)
		go r.handleProbe(cmd.OperationID, eventID, cmd.Kind, p)
		return true
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()
	status, lastErr, fp := "applied", "", ""
	switch cmd.Kind {
	case "needCSR":
		var p struct {
			Domain   string   `json:"domain"`
			CertID   string   `json:"cert_id"`
			DNSNames []string `json:"dns_names"`
		}
		_ = json.Unmarshal(cmd.Payload, &p)
		_, csr, err := r.certs.GenerateCSR(p.Domain, p.DNSNames...)
		if err != nil {
			status, lastErr = "failed", err.Error()
		} else if r.result != nil {
			r.result(v2.MethodNodemgtControlResult, map[string]any{
				"operation_id": cmd.OperationID,
				"status":       "applied",
				"csr_pem":      csr,
				"domain":       p.Domain,
				"cert_id":      p.CertID,
			})
			return true
		}
	case "applyCert":
		var p struct {
			Domain   string `json:"domain"`
			ChainPEM string `json:"chain_pem"`
			KeyPEM   string `json:"key_pem"`
		}
		_ = json.Unmarshal(cmd.Payload, &p)
		var err error
		if strings.TrimSpace(p.KeyPEM) != "" {
			err = r.certs.SaveChainKey(p.Domain, p.ChainPEM, p.KeyPEM)
		} else {
			err = r.certs.SaveChain(p.Domain, p.ChainPEM)
		}
		if err != nil {
			status, lastErr = "failed", err.Error()
		} else if _, got, err := r.certs.TLSConfig(p.Domain); err == nil {
			fp = got
			if snap := r.currentSnapshot(); len(snap) > 0 {
				if err := r.applySnapshotModeLocked(snap, snapInternalReload); err != nil {
					status, lastErr = "failed", err.Error()
				}
			}
		} else {
			status, lastErr = "failed", err.Error()
		}
	case "revokeUser":
		var p struct {
			UserIDs []string `json:"user_ids"`
		}
		_ = json.Unmarshal(cmd.Payload, &p)
		if err := r.persistDeny(p.UserIDs); err != nil {
			status, lastErr = "failed", err.Error()
			break
		}
		var firstErr error
		for _, core := range r.cores {
			for _, id := range p.UserIDs {
				if err := core.CloseUserSessions(id); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
		if firstErr != nil {
			status, lastErr = "failed", firstErr.Error()
		}
	case "clearUserIPs":
		var p struct {
			UserIDs []string `json:"user_ids"`
		}
		_ = json.Unmarshal(cmd.Payload, &p)
		for _, id := range p.UserIDs {
			coreadapter.ClearUserIPs(id)
			for _, core := range r.cores {
				core.ClearUserIPs(id)
			}
		}
	case "applyConfig", "syncQuota", "":
		if r.alreadyApplied(cmd.OperationID) {
			break
		}
		mode := snapApplyConfig
		if cmd.Kind == "syncQuota" {
			mode = snapSyncQuota
			if r.staleTarget(cmd.Payload) {
				break
			}
		}
		if err := r.applySnapshotModeWithOpLocked(cmd.Payload, mode, cmd.OperationID); err != nil {
			status, lastErr = "failed", err.Error()
		} else {
			r.noteApplied(cmd.OperationID)
			if mode == snapApplyConfig {
				r.noteTarget(cmd.Payload)
			}
		}
	default:
		status, lastErr = "failed", fmt.Sprintf("unsupported control kind %q", cmd.Kind)
	}
	if r.result != nil {
		r.result(v2.MethodNodemgtControlResult, map[string]any{
			"operation_id": cmd.OperationID,
			"status":       status,
			"error":        lastErr,
			"fingerprint":  fp,
			"event_id":     eventID,
		})
	}
	if cmd.Kind == "applyConfig" || cmd.Kind == "applyCert" {
		r.reportFileCerts(true)
	}
	return true
}

func (r *Runtime) applySnapshot(payload json.RawMessage, keepDeny bool) error {
	if keepDeny {
		return r.applySnapshotMode(payload, snapSyncQuota)
	}
	return r.applySnapshotMode(payload, snapApplyConfig)
}

func (r *Runtime) applySnapshotMode(payload json.RawMessage, mode snapshotMode) error {
	r.opMu.Lock()
	defer r.opMu.Unlock()
	return r.applySnapshotModeLocked(payload, mode)
}

func isTrafficResetForUser(opID, userID string, masterUsed int64) bool {
	if masterUsed != 0 {
		return false
	}
	trimmed := strings.TrimSpace(opID)
	if !strings.HasPrefix(trimmed, "traffic-reset:") {
		return false
	}
	rest := strings.TrimPrefix(trimmed, "traffic-reset:")
	if targetUser, _, hasColon := strings.Cut(rest, ":"); hasColon {
		return targetUser == userID
	}
	return true
}

func (r *Runtime) applySnapshotModeLocked(payload json.RawMessage, mode snapshotMode) error {
	return r.applySnapshotModeWithOpLocked(payload, mode, "")
}

func (r *Runtime) reconcileMasterUsedLocked(nodeUUID string, ackedOps map[string]struct{}, opID string, mode snapshotMode, userID string, masterUsed int64, resetCycle string, now time.Time) (int64, bool) {
	return r.reconcileMasterUsedOptLocked(nodeUUID, ackedOps, opID, mode, userID, masterUsed, resetCycle, nil, now, true)
}

func (r *Runtime) reconcileMasterUsedOptLocked(nodeUUID string, ackedOps map[string]struct{}, opID string, mode snapshotMode, userID string, masterUsed int64, resetCycle string, masterResetGen *uint64, now time.Time, commit bool) (int64, bool) {
	if commit && r.usageSync == nil {
		r.usageSync = map[string]*userUsageSync{}
	}
	var st *userUsageSync
	if r.usageSync != nil {
		st = r.usageSync[userID]
	}
	if st == nil {
		resetOp := mode != snapInternalReload && isTrafficResetForUser(opID, userID, masterUsed)
		if commit {
			var gen uint64
			if masterResetGen != nil {
				gen = *masterResetGen
			}
			r.usageSync[userID] = &userUsageSync{
				BaseUsed:    masterUsed,
				ResetCycle:  resetCycle,
				ResetGen:    gen,
				HasResetGen: masterResetGen != nil,
			}
			if resetOp {
				r.bumpResetGenLocked(userID)
				if r.sendingBatchID != "" && r.sendingUserID == userID {
					r.sendingReset = true
				}
			}
		}
		return masterUsed, resetOp
	}
	cutoff := now.Add(-maxSentUsageRetention)
	pruned := make([]sentUsageBatch, 0, len(st.InFlight))
	for _, b := range st.InFlight {
		if b.Bytes > 0 && (b.SentAt.IsZero() || b.SentAt.After(cutoff)) {
			pruned = append(pruned, b)
		}
	}
	if commit {
		st.InFlight = pruned
	}

	if mode == snapInternalReload {
		var unconfirmed int64
		for _, b := range pruned {
			unconfirmed += b.Bytes
		}
		return masterUsed + unconfirmed, false
	}

	// Ignore an out-of-order pre-reset snapshot when Master explicitly sent a
	// lower traffic_reset_gen than we already observed. If traffic_reset_gen is
	// omitted (older Master or downgrade), fall back to cycle/opID matching.
	if masterResetGen != nil && st.HasResetGen && st.ResetGen > 0 && *masterResetGen < st.ResetGen {
		var unconfirmed int64
		for _, b := range pruned {
			if strings.TrimSpace(nodeUUID) != "" {
				if _, ok := ackedOps[usageDedupOpID(nodeUUID, b.BatchID, userID)]; ok {
					continue
				}
			}
			unconfirmed += b.Bytes
		}
		return st.BaseUsed + unconfirmed, false
	}

	genAdvanced := masterResetGen != nil && (*masterResetGen > st.ResetGen)
	cycleChanged := resetCycle != "" && resetCycle != st.ResetCycle
	resetOp := isTrafficResetForUser(opID, userID, masterUsed)
	if genAdvanced || cycleChanged || resetOp {
		if commit {
			r.bumpResetGenLocked(userID)
			if r.sendingBatchID != "" && r.sendingUserID == userID {
				r.sendingReset = true
			}
			st.InFlight = nil
			st.BaseUsed = masterUsed
			st.ResetCycle = resetCycle
			if masterResetGen != nil {
				st.HasResetGen = true
				if *masterResetGen > st.ResetGen {
					st.ResetGen = *masterResetGen
				}
			} else {
				st.HasResetGen = false
				st.ResetGen = 0
			}
		}
		return masterUsed, true
	}

	if strings.TrimSpace(nodeUUID) != "" {
		kept := make([]sentUsageBatch, 0, len(pruned))
		var unconfirmed int64
		for _, b := range pruned {
			if _, ok := ackedOps[usageDedupOpID(nodeUUID, b.BatchID, userID)]; ok {
				continue
			}
			kept = append(kept, b)
			unconfirmed += b.Bytes
		}
		if commit {
			st.InFlight = kept
			st.BaseUsed = masterUsed
			st.ResetCycle = resetCycle
			if masterResetGen != nil {
				st.HasResetGen = true
				if *masterResetGen > st.ResetGen {
					st.ResetGen = *masterResetGen
				}
			} else {
				st.HasResetGen = false
				st.ResetGen = 0
			}
		}
		return masterUsed + unconfirmed, false
	}

	rolledBack := masterUsed < st.BaseUsed
	if rolledBack {
		if commit {
			r.bumpResetGenLocked(userID)
			if r.sendingBatchID != "" && r.sendingUserID == userID {
				r.sendingReset = true
			}
			st.InFlight = nil
			st.BaseUsed = masterUsed
			st.ResetCycle = resetCycle
		}
		return masterUsed, true
	}

	delta := masterUsed - st.BaseUsed
	rem := delta
	kept := make([]sentUsageBatch, 0, len(pruned))
	var unconfirmed int64
	for _, b := range pruned {
		if rem >= b.Bytes {
			rem -= b.Bytes
			continue
		}
		if rem > 0 {
			b.Bytes -= rem
			rem = 0
		}
		kept = append(kept, b)
		unconfirmed += b.Bytes
	}
	if commit {
		st.InFlight = kept
		st.BaseUsed = masterUsed
		st.ResetCycle = resetCycle
	}
	return masterUsed + unconfirmed, false
}

func (r *Runtime) applySnapshotModeWithOpLocked(payload json.RawMessage, mode snapshotMode, opID string) error {
	var snap struct {
		NodeUUID      string   `json:"node_uuid"`
		AckedUsageOps []string `json:"acked_usage_ops"`
		Inbounds      []struct {
			ID           string `json:"id"`
			Core         string `json:"core"`
			Listen       string `json:"listen"`
			Port         int    `json:"port"`
			Protocol     string `json:"protocol"`
			Enabled      bool   `json:"enabled"`
			StreamJSON   string `json:"stream_json"`
			SettingsJSON string `json:"settings_json"`
		} `json:"inbounds"`
		Outbounds []struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			Protocol     string `json:"protocol"`
			SettingsJSON string `json:"settings_json"`
			Enabled      bool   `json:"enabled"`
		} `json:"outbounds"`
		Routes []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Priority int    `json:"priority"`
			RuleJSON string `json:"rule_json"`
			Enabled  bool   `json:"enabled"`
		} `json:"routes"`
		Users []struct {
			ID                string     `json:"id"`
			Username          string     `json:"username"`
			Status            string     `json:"status"`
			QuotaBytes        int64      `json:"quota_bytes"`
			UsedBytes         int64      `json:"used_bytes"`
			TrafficMultiplier *float64   `json:"traffic_multiplier,omitempty"`
			TrafficMode       string     `json:"traffic_mode,omitempty"`
			TrafficResetCycle string     `json:"traffic_reset_cycle"`
			TrafficResetGen   *uint64    `json:"traffic_reset_gen"`
			RateLimitBps      int64      `json:"rate_limit_bps"`
			DeviceLimit       int        `json:"device_limit"`
			Flow              string     `json:"flow"`
			ExpiresAt         *time.Time `json:"expires_at"`
			InboundIDs        []string   `json:"inbound_ids"`
			Credentials       []struct {
				UUID      string     `json:"uuid"`
				Secret    string     `json:"secret"`
				Enabled   bool       `json:"enabled"`
				ExpiresAt *time.Time `json:"expires_at"`
			} `json:"credentials"`
		} `json:"users"`
		Certs []struct {
			ID       string `json:"id"`
			Domain   string `json:"domain"`
			Status   string `json:"status"`
			Source   string `json:"source"`
			CertPath string `json:"cert_path"`
			KeyPath  string `json:"key_path"`
		} `json:"certs"`
		DialStack         string              `json:"dial_stack"`
		TrafficMultiplier *float64            `json:"traffic_multiplier,omitempty"`
		XrayDoH           []string            `json:"xray_doh,omitempty"`
		ReverseForwards   []v2.ReverseForward `json:"reverse_forwards,omitempty"`
	}
	if err := json.Unmarshal(payload, &snap); err != nil {
		return err
	}
	var inbounds []coreadapter.InboundSpec
	for _, in := range snap.Inbounds {
		if !in.Enabled {
			continue
		}
		inbounds = append(inbounds, coreadapter.InboundSpec{
			ID: in.ID, Core: in.Core, Listen: in.Listen, Port: in.Port, Protocol: in.Protocol,
			StreamJSON: in.StreamJSON, SettingsJSON: in.SettingsJSON,
		})
	}
	var outs []coreadapter.OutboundSpec
	for _, row := range snap.Outbounds {
		outs = append(outs, coreadapter.OutboundSpec{
			ID: row.ID, Name: row.Name, Protocol: row.Protocol, SettingsJSON: row.SettingsJSON, Enabled: row.Enabled,
		})
	}
	var rts []coreadapter.RouteSpec
	for _, row := range snap.Routes {
		rts = append(rts, coreadapter.RouteSpec{
			ID: row.ID, Name: row.Name, Priority: row.Priority, RuleJSON: row.RuleJSON, Enabled: row.Enabled,
		})
	}
	ctx := context.Background()
	cores := usedCoreNames(inbounds)
	if !slices.Contains(cores, "xray") && slices.ContainsFunc(snap.ReverseForwards, func(row v2.ReverseForward) bool {
		return row.InboundID == "" && row.Enabled
	}) {
		cores = append(cores, "xray")
	}
	// Ensure geo assets before mutating in-memory security/usage state so a
	// transient download error never strips r.denied or discards pending usage.
	if len(cores) > 0 {
		if geosite, geoip := coreadapter.CollectGeo(rts); len(geosite) > 0 || len(geoip) > 0 {
			if err := r.geo.Ensure(ctx, geosite, geoip, cores...); err != nil {
				return fmt.Errorf("geo files: %w", err)
			}
		}
	}
	ackedOps := make(map[string]struct{}, len(snap.AckedUsageOps))
	for _, op := range snap.AckedUsageOps {
		if op != "" {
			ackedOps[op] = struct{}{}
		}
	}
	now := time.Now().UTC()
	buildUsers := func(commit bool) (users []coreadapter.UserSpec, ackSending pendingUsageItem, resetUsers []string, initResetGens map[string]uint64) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if commit {
			if strings.TrimSpace(snap.NodeUUID) != "" {
				r.lastNodeUUID = snap.NodeUUID
				r.lastAckedOps = ackedOps
				sendingHasUsage := r.sendingRawBytes > 0 || r.sendingRawUp > 0 || r.sendingRawDown > 0
				if r.sendingBatchID != "" && r.sendingUserID != "" && sendingHasUsage && !r.sendingAlreadyAcked {
					if _, ok := ackedOps[usageDedupOpID(snap.NodeUUID, r.sendingBatchID, r.sendingUserID)]; ok {
						r.sendingAlreadyAcked = true
						ackSending = pendingUsageItem{
							UserID:    r.sendingUserID,
							Bytes:     r.sendingRawBytes,
							UpBytes:   r.sendingRawUp,
							DownBytes: r.sendingRawDown,
						}
					}
				}
			}
			if r.denied == nil {
				r.denied = map[string]struct{}{}
			}
			if r.expiredDenied == nil {
				r.expiredDenied = map[string]struct{}{}
			}
			if r.quotaDenied == nil {
				r.quotaDenied = map[string]struct{}{}
			}
		}
		for _, u := range snap.Users {
			wasNew := r.usageSync == nil || r.usageSync[u.ID] == nil
			effectiveMasterUsed, didReset := r.reconcileMasterUsedOptLocked(snap.NodeUUID, ackedOps, opID, mode, u.ID, u.UsedBytes, u.TrafficResetCycle, u.TrafficResetGen, now, commit)
			if didReset {
				resetUsers = append(resetUsers, u.ID)
			} else if commit && wasNew && u.ID != "" && u.TrafficResetGen != nil && *u.TrafficResetGen > 0 {
				if initResetGens == nil {
					initResetGens = map[string]uint64{}
				}
				initResetGens[u.ID] = *u.TrafficResetGen
			}
			expiredNow := u.Status == "expired" || (u.ExpiresAt != nil && !u.ExpiresAt.After(now))
			multPtr := u.TrafficMultiplier
			if multPtr == nil && snap.TrafficMultiplier != nil {
				v := quota.NormalizeMultiplier(*snap.TrafficMultiplier)
				multPtr = &v
			}
			spec := coreadapter.UserSpec{
				ID:                u.ID,
				Username:          strings.TrimSpace(u.Username),
				QuotaBytes:        u.QuotaBytes,
				UsedBytes:         effectiveMasterUsed,
				TrafficMultiplier: multPtr,
				TrafficMode:       coreadapter.NormalizeTrafficMode(u.TrafficMode),
				RateLimitBps:      u.RateLimitBps,
				DeviceLimit:       u.DeviceLimit,
				Disabled:          u.Status == "disabled" || expiredNow,
				Expired:           expiredNow,
				Flow:              u.Flow,
				ExpiresAt:         u.ExpiresAt,
				InboundIDs:        append([]string(nil), u.InboundIDs...),
			}
			if spec.InboundIDs == nil {
				spec.InboundIDs = []string{}
			}
			for _, c := range u.Credentials {
				if !c.Enabled {
					continue
				}
				if c.ExpiresAt != nil && !c.ExpiresAt.After(now) {
					continue
				}
				spec.UUID = c.UUID
				spec.Password = c.Secret
				spec.CredExpiresAt = c.ExpiresAt
				if spec.Password == "" {
					spec.Password = c.UUID
				}
				break
			}
			if spec.UUID == "" && spec.Password == "" {
				continue
			}
			if _, ok := r.expiredDenied[spec.ID]; ok {
				if mode == snapInternalReload || spec.Disabled || spec.Expired {
					spec.Expired = true
					spec.Disabled = true
				} else if commit {
					delete(r.expiredDenied, spec.ID)
				}
			} else if spec.Expired && commit {
				r.expiredDenied[spec.ID] = struct{}{}
			}
			if _, ok := r.denied[spec.ID]; ok {
				if mode != snapApplyConfig || spec.Disabled || spec.Expired {
					spec.Disabled = true
				} else if commit {
					delete(r.denied, spec.ID)
				}
			}
			hasQuotaRoom := spec.HasQuotaRoom()
			if _, ok := r.quotaDenied[spec.ID]; ok {
				if mode == snapInternalReload {
					spec.Disabled = true
				} else if !spec.Disabled && !spec.Expired && hasQuotaRoom {
					if commit {
						delete(r.quotaDenied, spec.ID)
					}
				} else {
					spec.Disabled = true
				}
			} else if !hasQuotaRoom {
				if commit {
					r.quotaDenied[spec.ID] = struct{}{}
				}
				spec.Disabled = true
			}
			users = append(users, spec)
		}
		if commit {
			activeIDs := make(map[string]struct{}, len(users))
			for _, u := range users {
				activeIDs[u.ID] = struct{}{}
			}
			for id := range r.usageSync {
				if _, ok := activeIDs[id]; !ok {
					delete(r.usageSync, id)
				}
			}
			r.users = users
			sendingHasUsage := r.sendingRawBytes > 0 || r.sendingRawUp > 0 || r.sendingRawDown > 0
			if r.sendingReset && !r.sendingAlreadyAcked && r.sendingUserID != "" && sendingHasUsage {
				r.sendingAlreadyAcked = true
				ackSending = pendingUsageItem{
					UserID:    r.sendingUserID,
					Bytes:     r.sendingRawBytes,
					UpBytes:   r.sendingRawUp,
					DownBytes: r.sendingRawDown,
				}
			}
		}
		return users, ackSending, resetUsers, initResetGens
	}
	// Preview user specs without mutating r.denied/r.usageSync/disk so a failed
	// core.Start never strips admin revocations or discards pending usage.
	users, _, _, _ := buildUsers(false)
	certsByID := map[string]string{}
	keepFiles := map[string]struct{}{}
	for _, cert := range snap.Certs {
		if cert.ID != "" {
			certsByID[cert.ID] = cert.Domain
		}
		if strings.TrimSpace(cert.CertPath) != "" && strings.TrimSpace(cert.KeyPath) != "" && strings.TrimSpace(cert.Domain) != "" {
			r.certs.BindFile(cert.ID, cert.Domain, cert.CertPath, cert.KeyPath)
			keepFiles[cert.Domain] = struct{}{}
		}
	}
	r.certs.UnbindMissing(keepFiles)
	for i := range inbounds {
		var settings struct {
			CertID string `json:"cert_id"`
		}
		_ = json.Unmarshal([]byte(inbounds[i].SettingsJSON), &settings)
		domain := certsByID[settings.CertID]
		if domain != "" {
			if tlsCfg, _, err := r.certs.TLSConfig(domain); err == nil && tlsCfg != nil && len(tlsCfg.Certificates) > 0 {
				inbounds[i].TLS = tlsCfg
				if pem, key, err := r.certs.PEM(domain); err == nil {
					inbounds[i].CertPEM = string(pem)
					inbounds[i].KeyPEM = string(key)
				}
			}
		}
	}
	var firstErr error
	startedCores := make([]coreadapter.Core, 0, len(r.cores))
	for _, core := range r.cores {
		if setter, ok := core.(interface{ SetReverseForwarding([]v2.ReverseForward) }); ok {
			setter.SetReverseForwarding(snap.ReverseForwards)
		}
		if setter, ok := core.(interface {
			SetForwarding([]coreadapter.OutboundSpec, []coreadapter.RouteSpec)
		}); ok {
			setter.SetForwarding(outs, rts)
		}
		if setter, ok := core.(interface {
			SetDialStack(string)
		}); ok {
			setter.SetDialStack(snap.DialStack)
		}
		if setter, ok := core.(interface{ SetXrayDoH([]string) }); ok {
			setter.SetXrayDoH(snap.XrayDoH)
		}
		if stager, ok := core.(interface {
			StageUsers([]coreadapter.UserSpec)
		}); ok {
			stager.StageUsers(users)
		} else if err := core.ApplyUsers(users); err != nil {
			firstErr = err
			break
		}
		if err := core.Start(ctx, inbounds); err != nil {
			log.Printf("nodemgt core %s start: %v", core.Name(), err)
			firstErr = err
			break
		}
		startedCores = append(startedCores, core)
	}
	if len(startedCores) > 0 && firstErr != nil && mode != snapInternalReload {
		r.mu.Lock()
		prevSnap := append(json.RawMessage(nil), r.lastSnap...)
		r.mu.Unlock()
		if len(prevSnap) > 0 {
			_ = r.applySnapshotModeWithOpLocked(prevSnap, snapInternalReload, "")
		} else {
			for _, core := range startedCores {
				_ = core.Stop()
			}
		}
	}
	notifyLiveInbounds(coresHaveLiveInbounds(r.cores))
	if firstErr != nil {
		return firstErr
	}
	users, ackSending, resetUsers, initResetGens := buildUsers(true)
	needResync := false
	if ackSending.UserID != "" && ackSending.hasUsage() {
		if r.ackUsagePendingItem(ackSending) {
			needResync = true
		}
	}
	if len(resetUsers) > 0 {
		for _, uid := range resetUsers {
			r.discardUserUsage(uid)
		}
		r.prunePendingUsageUsers(resetUsers)
		// Bump resetGen again after discarding core counters and pruning disk so
		// any concurrent FlushUsage that sampled resetGen before discard/prune
		// observes a higher generation and skips those pre-reset bytes.
		r.mu.Lock()
		for _, uid := range resetUsers {
			r.bumpResetGenLocked(uid)
		}
		r.mu.Unlock()
		needResync = true
	}
	if len(initResetGens) > 0 {
		r.prunePendingUsageByResetGen(initResetGens)
	}
	if needResync {
		// Re-sync policy engines now that acknowledged/reset unacked core
		// counters have been cleared, preventing double-counted quota or a
		// stuck local quota-full block.
		for _, core := range r.cores {
			_ = core.ApplyUsers(users)
		}
	}
	if err := atomicWrite(r.snapshotPath(), payload); err != nil {
		return err
	}
	if err := r.writeDenied(); err != nil {
		return err
	}
	if err := r.writeExpired(); err != nil {
		return err
	}
	if err := r.writeQuotaDenied(); err != nil {
		return err
	}
	r.mu.Lock()
	r.lastSnap = append(json.RawMessage(nil), payload...)
	r.mu.Unlock()
	return nil
}

func usedCoreNames(inbounds []coreadapter.InboundSpec) []string {
	xray, singbox := false, false
	for _, in := range inbounds {
		switch in.Core {
		case "", "xray":
			xray = true
		}
		switch in.Core {
		case "", "sing-box":
			singbox = true
		}
	}
	out := make([]string, 0, 2)
	if xray {
		out = append(out, "xray")
	}
	if singbox {
		out = append(out, "sing-box")
	}
	return out
}

func (r *Runtime) snapshotPath() string {
	return filepath.Join(r.dir, "last-snapshot.json")
}

func (r *Runtime) currentSnapshot() json.RawMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lastSnap) > 0 {
		return append(json.RawMessage(nil), r.lastSnap...)
	}
	return nil
}

func (r *Runtime) reloadRenewedFileCerts() {
	r.opMu.Lock()
	defer r.opMu.Unlock()
	infos := r.certs.InspectFiles()
	needReload := false
	for _, info := range infos {
		if info.Changed && info.Err == nil {
			needReload = true
			break
		}
	}
	if needReload {
		if snap := r.currentSnapshot(); len(snap) > 0 {
			if err := r.applySnapshotModeLocked(snap, snapInternalReload); err != nil {
				log.Printf("nodemgt file cert reload: %v", err)
			}
		}
	}
	r.reportFileCertInfos(infos, false)
}

func (r *Runtime) reportFileCerts(all bool) {
	r.reportFileCertInfos(r.certs.InspectFiles(), all)
}

func (r *Runtime) reportFileCertInfos(infos []certstore.FileInfo, all bool) {
	if r.result == nil {
		return
	}
	for _, info := range infos {
		if !all && !info.Changed {
			continue
		}
		status, lastErr := "applied", ""
		if info.Err != nil {
			status, lastErr = "failed", info.Err.Error()
		}
		params := map[string]any{
			"status":      status,
			"error":       lastErr,
			"cert_id":     info.ID,
			"domain":      info.Domain,
			"fingerprint": info.Fingerprint,
		}
		if !info.NotAfter.IsZero() {
			params["not_after"] = info.NotAfter.UTC().Format(time.RFC3339)
		}
		if info.Issuer != "" {
			params["issuer"] = info.Issuer
		}
		r.result(v2.MethodNodemgtControlResult, params)
		if info.Err != nil {
			r.certs.RememberError(info.Domain, info.Err.Error())
		} else if info.Fingerprint != "" {
			r.certs.RememberFingerprint(info.Domain, info.Fingerprint)
		}
	}
}

func (r *Runtime) restore() error {
	r.opMu.Lock()
	defer r.opMu.Unlock()
	raw, err := os.ReadFile(r.snapshotPath())
	if err != nil {
		return err
	}
	if err := r.applySnapshotModeLocked(raw, snapInternalReload); err != nil {
		return err
	}
	r.migrateLegacyTarget(raw)
	for _, info := range r.certs.InspectFiles() {
		if info.Err == nil && info.Fingerprint != "" {
			r.certs.RememberFingerprint(info.Domain, info.Fingerprint)
		}
	}
	return nil
}

func (r *Runtime) expireUsers() {
	r.opMu.Lock()
	defer r.opMu.Unlock()
	now := time.Now().UTC()
	var ids []string
	r.mu.Lock()
	if r.expiredDenied == nil {
		r.expiredDenied = map[string]struct{}{}
	}
	for i, u := range r.users {
		due := false
		if u.ExpiresAt != nil && !u.ExpiresAt.After(now) {
			due = true
		}
		if u.CredExpiresAt != nil && !u.CredExpiresAt.After(now) {
			due = true
		}
		if !due || u.Disabled || u.Expired {
			continue
		}
		r.users[i].Disabled = true
		r.users[i].Expired = true
		r.expiredDenied[u.ID] = struct{}{}
		ids = append(ids, u.ID)
	}
	r.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	_ = r.writeExpired()
	for _, core := range r.cores {
		for _, id := range ids {
			_ = core.CloseUserSessions(id)
		}
	}
}

func (r *Runtime) clearSendingLocked() {
	r.sendingBatchID = ""
	r.sendingUserID = ""
	r.sendingRawBytes = 0
	r.sendingRawUp = 0
	r.sendingRawDown = 0
	r.sendingAlreadyAcked = false
	r.sendingReset = false
}

func (r *Runtime) commitSentUsageItem(batchID string, item pendingUsageItem) {
	r.opMu.Lock()
	defer r.opMu.Unlock()

	r.mu.Lock()
	alreadyAckedBySnap := r.sendingBatchID == batchID && r.sendingUserID == item.UserID && r.sendingAlreadyAcked
	resetDuringSend := r.sendingBatchID == batchID && r.sendingUserID == item.UserID && r.sendingReset
	alreadyAckedInOps := false
	if r.lastNodeUUID != "" && len(r.lastAckedOps) > 0 {
		_, alreadyAckedInOps = r.lastAckedOps[usageDedupOpID(r.lastNodeUUID, batchID, item.UserID)]
	}
	if r.sendingBatchID == batchID && r.sendingUserID == item.UserID {
		r.clearSendingLocked()
	}
	if alreadyAckedBySnap || alreadyAckedInOps || resetDuringSend {
		r.mu.Unlock()
		if !alreadyAckedBySnap {
			r.ackUsagePendingItem(item)
		}
		return
	}
	if r.usageSync == nil {
		r.usageSync = map[string]*userUsageSync{}
	}
	st := r.usageSync[item.UserID]
	if st == nil {
		var base int64
		for i := range r.users {
			if r.users[i].ID == item.UserID {
				base = r.users[i].UsedBytes
				break
			}
		}
		st = &userUsageSync{BaseUsed: base}
		r.usageSync[item.UserID] = st
	}
	var mult float64 = 1
	mode := coreadapter.TrafficModeBoth
	for i := range r.users {
		if r.users[i].ID == item.UserID {
			mult = r.users[i].EffectiveTrafficMultiplier()
			mode = r.users[i].EffectiveTrafficMode()
			break
		}
	}
	billed := quota.ScaleBytes(item.effectiveBytesForMode(mode), mult)
	if billed > 0 {
		st.InFlight = append(st.InFlight, sentUsageBatch{
			BatchID: batchID,
			Bytes:   billed,
			SentAt:  time.Now().UTC(),
		})
	}
	r.mu.Unlock()

	r.ackUsagePendingItem(item)
	if billed > 0 {
		r.applyFlushedUsageItem(pendingUsageItem{UserID: item.UserID, Bytes: billed})
	}
}

func (r *Runtime) ackUsagePendingItem(item pendingUsageItem) bool {
	remBilled := item.Bytes
	remUp := item.UpBytes
	remDown := item.DownBytes
	ackedAny := false
	for _, core := range r.cores {
		if remBilled <= 0 && remUp <= 0 && remDown <= 0 {
			break
		}
		if acker, ok := core.(interface {
			AcknowledgeUsageTuple(string, int64, int64, int64) (int64, int64, int64)
		}); ok {
			ab, au, ad := acker.AcknowledgeUsageTuple(item.UserID, remBilled, remUp, remDown)
			if ab > 0 || au > 0 || ad > 0 {
				ackedAny = true
			}
			remBilled -= ab
			remUp -= au
			remDown -= ad
			continue
		}
		if remBilled > 0 {
			if acker, ok := core.(interface {
				AcknowledgeUsageItem(string, int64) int64
			}); ok {
				ab := acker.AcknowledgeUsageItem(item.UserID, remBilled)
				if ab > 0 {
					ackedAny = true
				}
				remBilled -= ab
			}
		}
	}
	return ackedAny
}

func (r *Runtime) resyncUsersToCores() {
	r.opMu.Lock()
	defer r.opMu.Unlock()
	r.mu.Lock()
	users := append([]coreadapter.UserSpec(nil), r.users...)
	r.mu.Unlock()
	if len(users) == 0 {
		return
	}
	for _, core := range r.cores {
		_ = core.ApplyUsers(users)
	}
}

func (r *Runtime) discardUserUsage(userID string) {
	if userID == "" {
		return
	}
	for _, core := range r.cores {
		if discarder, ok := core.(interface {
			DiscardUserUsage(string)
		}); ok {
			discarder.DiscardUserUsage(userID)
			continue
		}
		if acker, ok := core.(interface {
			AcknowledgeUsageItem(string, int64) int64
		}); ok {
			acker.AcknowledgeUsageItem(userID, math.MaxInt64)
		}
	}
}

func (r *Runtime) applyFlushedUsageItem(item pendingUsageItem) {
	var exhausted bool
	r.mu.Lock()
	if r.quotaDenied == nil {
		r.quotaDenied = map[string]struct{}{}
	}
	for i := range r.users {
		if r.users[i].ID == item.UserID {
			r.users[i].UsedBytes = quota.SatAdd(r.users[i].UsedBytes, item.Bytes)
			if !r.users[i].HasQuotaRoom() {
				r.users[i].Disabled = true
				r.quotaDenied[item.UserID] = struct{}{}
				exhausted = true
			}
		}
	}
	r.mu.Unlock()
	if exhausted {
		_ = r.writeQuotaDenied()
		for _, core := range r.cores {
			_ = core.CloseUserSessions(item.UserID)
		}
	}
}

func (r *Runtime) itemSupersededLocked(batchID, userID string, itemResetGen *uint64, batchGen map[string]uint64) bool {
	if r.resetGen != nil && r.resetGen[userID] > batchGen[userID] {
		return true
	}
	if itemResetGen != nil && r.usageSync != nil {
		if st := r.usageSync[userID]; st != nil && st.HasResetGen && *itemResetGen < st.ResetGen {
			return true
		}
	}
	if r.lastNodeUUID != "" && len(r.lastAckedOps) > 0 {
		if _, acked := r.lastAckedOps[usageDedupOpID(r.lastNodeUUID, batchID, userID)]; acked {
			return true
		}
	}
	return false
}

func (r *Runtime) enforcePendingQuota(pending *pendingUsage, batchGen map[string]uint64) {
	if pending == nil || len(pending.Items) == 0 {
		return
	}
	r.opMu.Lock()
	defer r.opMu.Unlock()
	var exhaustedIDs []string
	r.mu.Lock()
	if r.quotaDenied == nil {
		r.quotaDenied = map[string]struct{}{}
	}
	for _, item := range pending.Items {
		if item.UserID == "" || !item.hasUsage() || coreadapter.IsInboundAccountID(item.UserID) {
			continue
		}
		if r.itemSupersededLocked(pending.BatchID, item.UserID, item.ResetGen, batchGen) {
			continue
		}
		for i := range r.users {
			if r.users[i].ID == item.UserID {
				limit := r.users[i].QuotaBytes
				mode := r.users[i].EffectiveTrafficMode()
				billed := quota.ScaleBytes(item.effectiveBytesForMode(mode), r.users[i].EffectiveTrafficMultiplier())
				if !quota.HasUnitRoom(limit, quota.SatAdd(r.users[i].UsedBytes, billed), r.users[i].EffectiveTrafficMultiplier(), r.users[i].ServerTrafficFactor()) {
					r.users[i].Disabled = true
					if _, already := r.quotaDenied[item.UserID]; !already {
						r.quotaDenied[item.UserID] = struct{}{}
						exhaustedIDs = append(exhaustedIDs, item.UserID)
					}
				}
			}
		}
	}
	r.mu.Unlock()
	if len(exhaustedIDs) > 0 {
		_ = r.writeQuotaDenied()
		for _, id := range exhaustedIDs {
			for _, core := range r.cores {
				_ = core.CloseUserSessions(id)
			}
		}
	}
}

func (r *Runtime) FlushUsage() {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	batchGen := r.snapshotResetGen()
	masterGens := r.snapshotMasterResetGen()
	pending, _ := r.loadPendingUsage()
	if pending == nil || len(pending.Items) == 0 {
		var snaps []coreadapter.Snapshot
		for _, core := range r.cores {
			snaps = append(snaps, core.TakeSnapshots()...)
		}
		items := mergeUsageItems(snaps)
		if len(items) == 0 {
			r.flushPresence()
			for _, core := range r.cores {
				core.AcknowledgeUsage()
			}
			return
		}
		for i := range items {
			if g, ok := masterGens[items[i].UserID]; ok {
				gen := g
				items[i].ResetGen = &gen
			}
		}
		batchID := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
		kept, err := r.savePendingUsageFiltered(batchID, items, batchGen)
		if err != nil {
			log.Printf("nodemgt usage persist: %v", err)
			return
		}
		if len(kept) == 0 {
			r.flushPresence()
			return
		}
		pending = &pendingUsage{
			BatchID: batchID,
			Items:   kept,
		}
	}
	r.enforcePendingQuota(pending, batchGen)
	r.mu.Lock()
	send := r.sender
	result := r.result
	if send == nil && result != nil {
		send = func(method string, params any) error {
			result(method, params)
			return nil
		}
	}
	r.mu.Unlock()
	var remaining []pendingUsageItem
	var sendErr error
	ackedSuperseded := false
	for i, item := range pending.Items {
		if coreadapter.IsInboundAccountID(item.UserID) {
			r.ackUsagePendingItem(item)
			continue
		}
		r.mu.Lock()
		if r.itemSupersededLocked(pending.BatchID, item.UserID, item.ResetGen, batchGen) {
			r.mu.Unlock()
			if r.ackUsagePendingItem(item) {
				ackedSuperseded = true
			}
			continue
		}
		reportBytes := item.Bytes
		for j := range r.users {
			if r.users[j].ID == item.UserID {
				reportBytes = item.effectiveBytesForMode(r.users[j].EffectiveTrafficMode())
				break
			}
		}
		r.sendingBatchID = pending.BatchID
		r.sendingUserID = item.UserID
		r.sendingRawBytes = item.Bytes
		r.sendingRawUp = item.UpBytes
		r.sendingRawDown = item.DownBytes
		r.sendingAlreadyAcked = false
		r.sendingReset = false
		r.mu.Unlock()
		if send != nil {
			payload := map[string]any{
				"user_id":  item.UserID,
				"bytes":    reportBytes,
				"batch_id": pending.BatchID,
			}
			if item.UpBytes > 0 {
				payload["up_bytes"] = item.UpBytes
			}
			if item.DownBytes > 0 {
				payload["down_bytes"] = item.DownBytes
			}
			if item.AccountingScope != "" {
				payload["accounting_scope"] = item.AccountingScope
			}
			if item.ResetGen != nil {
				payload["reset_gen"] = *item.ResetGen
			}
			if err := send(v2.MethodNodemgtUsage, payload); err != nil {
				r.mu.Lock()
				r.clearSendingLocked()
				r.mu.Unlock()
				if isPermanentUsageRejection(err) {
					log.Printf("nodemgt usage drop rejected item user=%s batch=%s: %v", item.UserID, pending.BatchID, err)
					if r.ackUsagePendingItem(item) {
						ackedSuperseded = true
					}
					continue
				}
				sendErr = err
				remaining = pending.Items[i:]
				break
			}
		}
		r.commitSentUsageItem(pending.BatchID, item)
	}
	if ackedSuperseded {
		r.resyncUsersToCores()
	}
	if sendErr != nil {
		log.Printf("nodemgt usage send: %v", sendErr)
		if _, err := r.savePendingUsageFiltered(pending.BatchID, remaining, batchGen); err != nil {
			log.Printf("nodemgt usage persist remaining: %v", err)
		}
		return
	}
	r.flushPresence()
	for _, core := range r.cores {
		_, hasTuple := core.(interface {
			AcknowledgeUsageTuple(string, int64, int64, int64) (int64, int64, int64)
		})
		_, hasItem := core.(interface {
			AcknowledgeUsageItem(string, int64) int64
		})
		if !hasTuple && !hasItem {
			core.AcknowledgeUsage()
		}
	}
	r.removePendingUsage()
}

func (r *Runtime) flushPresence() {
	r.mu.Lock()
	send := r.sender
	result := r.result
	if send == nil && result != nil {
		send = func(method string, params any) error {
			result(method, params)
			return nil
		}
	}
	r.mu.Unlock()
	if send == nil {
		return
	}
	byUser := map[string]coreadapter.Presence{}
	for _, core := range r.cores {
		for _, row := range core.Presence() {
			if row.UserID == "" || coreadapter.IsInboundAccountID(row.UserID) {
				continue
			}
			prev := byUser[row.UserID]
			prev.UserID = row.UserID
			prev.Online = prev.Online || row.Online
			prev.IPs = mergePresenceIPs(prev.IPs, row.IPs)
			byUser[row.UserID] = prev
		}
	}
	if len(byUser) == 0 {
		return
	}
	users := make([]map[string]any, 0, len(byUser))
	for _, row := range byUser {
		ips := make([]map[string]any, 0, len(row.IPs))
		for _, ip := range row.IPs {
			ips = append(ips, map[string]any{"ip": ip.IP, "seen_at": ip.SeenAt.UTC().Format(time.RFC3339)})
		}
		users = append(users, map[string]any{
			"user_id": row.UserID,
			"online":  row.Online,
			"ips":     ips,
		})
	}
	if err := send(v2.MethodNodemgtPresence, map[string]any{"users": users}); err != nil {
		log.Printf("nodemgt presence send: %v", err)
	}
}

func mergePresenceIPs(a, b []coreadapter.PresenceIP) []coreadapter.PresenceIP {
	seen := map[string]coreadapter.PresenceIP{}
	for _, ip := range append(append([]coreadapter.PresenceIP(nil), a...), b...) {
		if ip.IP == "" {
			continue
		}
		prev, ok := seen[ip.IP]
		if !ok || ip.SeenAt.After(prev.SeenAt) {
			seen[ip.IP] = ip
		}
	}
	out := make([]coreadapter.PresenceIP, 0, len(seen))
	for _, ip := range seen {
		out = append(out, ip)
	}
	return out
}

func (r *Runtime) pendingUsagePath() string {
	return filepath.Join(r.dir, "pending-usage.json")
}

func (r *Runtime) loadPendingUsage() (*pendingUsage, error) {
	r.pendingFileMu.Lock()
	defer r.pendingFileMu.Unlock()
	raw, err := os.ReadFile(r.pendingUsagePath())
	if err != nil {
		return nil, err
	}
	var pending pendingUsage
	if err := json.Unmarshal(raw, &pending); err != nil {
		return nil, err
	}
	return &pending, nil
}

func (r *Runtime) savePendingUsage(pending *pendingUsage) error {
	raw, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	r.pendingFileMu.Lock()
	defer r.pendingFileMu.Unlock()
	return atomicWrite(r.pendingUsagePath(), raw)
}

func (r *Runtime) savePendingUsageFiltered(batchID string, items []pendingUsageItem, batchGen map[string]uint64) ([]pendingUsageItem, error) {
	r.pendingFileMu.Lock()
	defer r.pendingFileMu.Unlock()
	r.mu.Lock()
	kept := make([]pendingUsageItem, 0, len(items))
	for _, item := range items {
		if coreadapter.IsInboundAccountID(item.UserID) {
			continue
		}
		if r.itemSupersededLocked(batchID, item.UserID, item.ResetGen, batchGen) {
			continue
		}
		kept = append(kept, item)
	}
	r.mu.Unlock()
	if len(kept) == 0 {
		_ = os.Remove(r.pendingUsagePath())
		return nil, nil
	}
	raw, err := json.Marshal(&pendingUsage{BatchID: batchID, Items: kept})
	if err != nil {
		return nil, err
	}
	if err := atomicWrite(r.pendingUsagePath(), raw); err != nil {
		return nil, err
	}
	return kept, nil
}

func (r *Runtime) removePendingUsage() {
	r.pendingFileMu.Lock()
	defer r.pendingFileMu.Unlock()
	_ = os.Remove(r.pendingUsagePath())
}

func (r *Runtime) prunePendingUsage(drop func(pendingUsageItem) bool) {
	if drop == nil || r.dir == "" {
		return
	}
	r.pendingFileMu.Lock()
	defer r.pendingFileMu.Unlock()
	raw, err := os.ReadFile(r.pendingUsagePath())
	if err != nil {
		return
	}
	var pending pendingUsage
	if err := json.Unmarshal(raw, &pending); err != nil {
		return
	}
	kept := make([]pendingUsageItem, 0, len(pending.Items))
	changed := false
	for _, item := range pending.Items {
		if drop(item) {
			changed = true
			continue
		}
		kept = append(kept, item)
	}
	if !changed {
		return
	}
	if len(kept) == 0 {
		_ = os.Remove(r.pendingUsagePath())
		return
	}
	pending.Items = kept
	if next, err := json.Marshal(&pending); err == nil {
		_ = atomicWrite(r.pendingUsagePath(), next)
	}
}

func (r *Runtime) prunePendingUsageUsers(userIDs []string) {
	if len(userIDs) == 0 {
		return
	}
	drop := make(map[string]struct{}, len(userIDs))
	for _, id := range userIDs {
		if id != "" {
			drop[id] = struct{}{}
		}
	}
	if len(drop) == 0 {
		return
	}
	r.prunePendingUsage(func(item pendingUsageItem) bool {
		_, ok := drop[item.UserID]
		return ok
	})
}

func (r *Runtime) prunePendingUsageByResetGen(masterGens map[string]uint64) {
	if len(masterGens) == 0 {
		return
	}
	r.prunePendingUsage(func(item pendingUsageItem) bool {
		if item.ResetGen == nil {
			return false
		}
		curGen, ok := masterGens[item.UserID]
		return ok && *item.ResetGen < curGen
	})
}

func (r *Runtime) alreadyApplied(opID string) bool {
	if opID == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.ops.Applied[opID]
	return ok
}

func (r *Runtime) staleTarget(payload json.RawMessage) bool {
	r.mu.Lock()
	latest := r.ops.LatestTarget
	version := r.ops.LatestTargetVersion
	r.mu.Unlock()
	if latest == "" {
		return false
	}
	fp := targetFingerprintForVersion(version, payload)
	if fp == "" {
		return false
	}
	return latest != fp
}

func (r *Runtime) migrateLegacyTarget(snapshot json.RawMessage) {
	r.mu.Lock()
	latest := r.ops.LatestTarget
	version := r.ops.LatestTargetVersion
	r.mu.Unlock()
	if latest == "" || version >= currentTargetFingerprintVersion {
		return
	}
	if targetFingerprintForVersion(version, snapshot) != latest {
		return
	}
	fp := targetFingerprint(snapshot)
	if fp == "" {
		return
	}
	r.mu.Lock()
	if r.ops.LatestTarget == latest && r.ops.LatestTargetVersion < currentTargetFingerprintVersion {
		r.ops.LatestTarget = fp
		r.ops.LatestTargetVersion = currentTargetFingerprintVersion
	}
	raw, _ := json.Marshal(r.ops)
	r.mu.Unlock()
	_ = atomicWrite(filepath.Join(r.dir, "op-log.json"), raw)
}

func (r *Runtime) noteTarget(payload json.RawMessage) {
	fp := targetFingerprint(payload)
	if fp == "" {
		return
	}
	r.mu.Lock()
	r.ops.LatestTarget = fp
	r.ops.LatestTargetVersion = currentTargetFingerprintVersion
	raw, _ := json.Marshal(r.ops)
	r.mu.Unlock()
	_ = atomicWrite(filepath.Join(r.dir, "op-log.json"), raw)
}

func legacyTargetFingerprintV1(payload json.RawMessage) string {
	var snap struct {
		Inbounds json.RawMessage `json:"inbounds"`
		Users    []struct {
			ID          string `json:"id"`
			Status      string `json:"status"`
			Credentials []struct {
				UUID    string `json:"uuid"`
				Secret  string `json:"secret"`
				Enabled bool   `json:"enabled"`
			} `json:"credentials"`
		} `json:"users"`
	}
	if json.Unmarshal(payload, &snap) != nil {
		return ""
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func targetFingerprintForVersion(version int, payload json.RawMessage) string {
	switch {
	case version < 2:
		return legacyTargetFingerprintV1(payload)
	case version == 2:
		return targetFingerprintWithMode(payload, false)
	default:
		return targetFingerprintWithMode(payload, true)
	}
}

func targetFingerprint(payload json.RawMessage) string {
	return targetFingerprintWithMode(payload, true)
}

func targetFingerprintWithMode(payload json.RawMessage, includeTrafficMode bool) string {
	var snap struct {
		ReverseForwards   []v2.ReverseForward `json:"reverse_forwards,omitempty"`
		DialStack         string              `json:"dial_stack"`
		XrayDoH           []string            `json:"xray_doh,omitempty"`
		TrafficMultiplier *float64            `json:"traffic_multiplier,omitempty"`
		Inbounds        []struct {
			ID           string `json:"id"`
			Core         string `json:"core"`
			Listen       string `json:"listen"`
			Port         int    `json:"port"`
			Protocol     string `json:"protocol"`
			Enabled      bool   `json:"enabled"`
			StreamJSON   string `json:"stream_json"`
			SettingsJSON string `json:"settings_json"`
		} `json:"inbounds"`
		Outbounds []struct {
			ID           string `json:"id"`
			Core         string `json:"core"`
			Name         string `json:"name"`
			Protocol     string `json:"protocol"`
			SettingsJSON string `json:"settings_json"`
			Enabled      bool   `json:"enabled"`
		} `json:"outbounds"`
		Routes []struct {
			ID       string `json:"id"`
			Priority int    `json:"priority"`
			RuleJSON string `json:"rule_json"`
			Enabled  bool   `json:"enabled"`
		} `json:"routes"`
		Users []struct {
			ID                string   `json:"id"`
			Username          string   `json:"username"`
			Status            string   `json:"status"`
			TrafficMultiplier *float64 `json:"traffic_multiplier,omitempty"`
			TrafficMode       string   `json:"traffic_mode,omitempty"`
			InboundIDs        []string `json:"inbound_ids"`
			Credentials       []struct {
				UUID    string `json:"uuid"`
				Secret  string `json:"secret"`
				Enabled bool   `json:"enabled"`
			} `json:"credentials"`
		} `json:"users"`
	}
	if json.Unmarshal(payload, &snap) != nil {
		return ""
	}
	if snap.TrafficMultiplier != nil {
		m := quota.NormalizeMultiplier(*snap.TrafficMultiplier)
		if m == 1 {
			snap.TrafficMultiplier = nil
		} else {
			snap.TrafficMultiplier = &m
		}
	}
	for i := range snap.Users {
		if snap.Users[i].TrafficMultiplier != nil {
			m := quota.NormalizeMultiplier(*snap.Users[i].TrafficMultiplier)
			if m == 1 {
				snap.Users[i].TrafficMultiplier = nil
			} else {
				snap.Users[i].TrafficMultiplier = &m
			}
		}
		if !includeTrafficMode {
			snap.Users[i].TrafficMode = ""
		} else if mode := coreadapter.NormalizeTrafficMode(snap.Users[i].TrafficMode); mode == coreadapter.TrafficModeBoth {
			snap.Users[i].TrafficMode = ""
		} else {
			snap.Users[i].TrafficMode = mode
		}
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

const maxAppliedOpLogEntries = 500

func (r *Runtime) noteApplied(opID string) {
	if opID == "" {
		return
	}
	r.mu.Lock()
	if r.ops.Applied == nil {
		r.ops.Applied = map[string]int{}
	}
	r.ops.LatestSeq++
	r.ops.Applied[opID] = r.ops.LatestSeq
	r.ops.LatestID = opID
	if len(r.ops.Applied) > maxAppliedOpLogEntries {
		cutoff := r.ops.LatestSeq - maxAppliedOpLogEntries
		for id, seq := range r.ops.Applied {
			if seq <= cutoff && id != opID {
				delete(r.ops.Applied, id)
			}
		}
	}
	raw, _ := json.Marshal(r.ops)
	r.mu.Unlock()
	_ = atomicWrite(filepath.Join(r.dir, "op-log.json"), raw)
}

func (r *Runtime) loadOps() {
	raw, err := os.ReadFile(filepath.Join(r.dir, "op-log.json"))
	if err != nil {
		return
	}
	var st opLog
	if json.Unmarshal(raw, &st) == nil {
		if st.Applied == nil {
			st.Applied = map[string]int{}
		}
		r.ops = st
	}
}

func (r *Runtime) persistDeny(ids []string) error {
	r.mu.Lock()
	if r.denied == nil {
		r.denied = map[string]struct{}{}
	}
	for _, id := range ids {
		if id != "" {
			r.denied[id] = struct{}{}
		}
		for i := range r.users {
			if r.users[i].ID == id {
				r.users[i].Disabled = true
			}
		}
	}
	r.mu.Unlock()
	return r.writeDenied()
}

func (r *Runtime) writeDenied() error {
	r.mu.Lock()
	ids := make([]string, 0, len(r.denied))
	for id := range r.denied {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(r.dir, "denied.json"), raw)
}

func (r *Runtime) loadDenied() {
	raw, err := os.ReadFile(filepath.Join(r.dir, "denied.json"))
	if err != nil {
		return
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil {
		return
	}
	r.denied = map[string]struct{}{}
	for _, id := range ids {
		r.denied[id] = struct{}{}
	}
}

func (r *Runtime) writeExpired() error {
	r.mu.Lock()
	ids := make([]string, 0, len(r.expiredDenied))
	for id := range r.expiredDenied {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(r.dir, "expired.json"), raw)
}

func (r *Runtime) loadExpired() {
	raw, err := os.ReadFile(filepath.Join(r.dir, "expired.json"))
	if err != nil {
		return
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil {
		return
	}
	r.expiredDenied = map[string]struct{}{}
	for _, id := range ids {
		if id != "" {
			r.expiredDenied[id] = struct{}{}
		}
	}
}

func (r *Runtime) writeQuotaDenied() error {
	r.mu.Lock()
	ids := make([]string, 0, len(r.quotaDenied))
	for id := range r.quotaDenied {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(r.dir, "quota-denied.json"), raw)
}

func (r *Runtime) loadQuotaDenied() {
	raw, err := os.ReadFile(filepath.Join(r.dir, "quota-denied.json"))
	if err != nil {
		return
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil {
		return
	}
	r.quotaDenied = map[string]struct{}{}
	for _, id := range ids {
		if id != "" {
			r.quotaDenied[id] = struct{}{}
		}
	}
}

func atomicWrite(path string, data []byte) error {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return fmt.Errorf("cannot write snapshot: %s is a directory", path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}
