package netstatic

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nuomiiiii/lite-agent/utils"
	gnet "github.com/shirou/gopsutil/v4/net"
)

/*
统计每个网卡的流量情况，保存最近DataPreserveDay天的数据，每DetectInterval秒采集一次

默认保存到当前目录下的net_static.json文件中
net_static.json 中有字段 config，表示当前的配置，如果没有则使用默认值
unix时间戳，单位秒

所有操作都尽可能在内存中完成，避免频繁的IO操作

只有在启动、停止和保存时，才会进行文件的读写操作
*/
const defaultFileName = "net_static.json"

var (
	DefaultDataPreserveDay = 31.0      // in days，保存最近多少天的数据，过期数据会被删除
	DefaultDetectInterval  = 2.0       // in seconds，采集间隔
	DefaultSaveInterval    = 60.0 * 10 // in seconds，写入到磁盘的间隔，避免大量IO操作，保存到文件的间隔也是这个值，而不是DetectInterval
	SaveFilePath           = "./" + defaultFileName
)

var (
	staticCache map[string][]TrafficData // key: interface name，统计缓存，当前没有被保存到文件中的，间隔DetectInterval，触发保存时，合并所有的tx/rx数据，以SaveInterval，写入到文件中，随后清空缓存
	config      NetStaticConfig
)

// NetStatic 网卡流量统计数据
type NetStatic struct {
	Interfaces map[string][]TrafficData `json:"interfaces"` // key: interface name
	Config     NetStaticConfig          `json:"config"`
}

type NetStaticConfig struct {
	DataPreserveDay float64  `json:"data_preserve_day"` // in days，保存最近多少天的数据，过期数据会被删除
	DetectInterval  float64  `json:"detect_interval"`   // in seconds，采集间隔
	SaveInterval    float64  `json:"save_interval"`     // in seconds，写入到磁盘的间隔，避免大量IO操作
	Nics            []string `json:"nics"`              // 仅监控指定的网卡名称列表，空表示监控所有网卡
}

type TrafficData struct {
	Timestamp uint64 `json:"timestamp"`
	Tx        uint64 `json:"tx"` // 第n与n-1次采集的差值
	Rx        uint64 `json:"rx"` // 第n与n-1次采集的差值
}

var (
	mu           sync.RWMutex
	running      bool
	detectTicker *time.Ticker
	saveTicker   *time.Ticker
	stopCh       chan struct{}

	// 内存持久区（与文件内容一致，但仅在启动、保存、停止时与磁盘交互）
	store NetStatic

	// 上次采集到的累计字节数（用于计算 delta）
	lastCounters     = map[string]struct{ Tx, Rx uint64 }{}
	lastSampleTime   time.Time
	lastIOSnapshot   []gnet.IOCountersStat
	lastIOSnapshotAt time.Time

	nicFilter func(string) bool

	resetClock atomic.Value // resetClockState
)

// PathForConfig resolves a stable persistent location for net_static.json.
// When --config is provided it stays alongside the config file; otherwise it
// preserves an existing working-directory file or anchors beside the binary.
func PathForConfig(configFile string) string {
	if trimmed := strings.TrimSpace(configFile); trimmed != "" {
		if abs, err := filepath.Abs(trimmed); err == nil {
			return filepath.Join(filepath.Dir(abs), defaultFileName)
		}
		return filepath.Join(filepath.Dir(trimmed), defaultFileName)
	}
	if info, err := os.Stat(defaultFileName); err == nil && !info.IsDir() {
		if abs, absErr := filepath.Abs(defaultFileName); absErr == nil {
			return abs
		}
		return "./" + defaultFileName
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		return filepath.Join(filepath.Dir(exe), defaultFileName)
	}
	return "./" + defaultFileName
}

// SetSaveFilePath updates the persistence path for net_static.json safely.
func SetSaveFilePath(path string) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return
	}
	mu.Lock()
	SaveFilePath = trimmed
	mu.Unlock()
}

// SetNicFilter installs a live interface filter evaluated on every sample.
// When set, it supersedes any static config.Nics snapshot loaded from disk so
// newly created or late-starting interfaces are counted automatically.
func SetNicFilter(fn func(string) bool) {
	mu.Lock()
	nicFilter = fn
	mu.Unlock()
}

// PruneDisallowedNics drops cached samples and counter baselines for interfaces
// that are no longer allowed by the current filter.
func PruneDisallowedNics() {
	mu.Lock()
	defer mu.Unlock()
	pruneDisallowedNicsLocked()
}

// SyncNicFilter prunes newly disallowed interfaces and immediately captures
// baselines for newly allowed interfaces when netstatic is running.
func SyncNicFilter() {
	mu.Lock()
	defer mu.Unlock()
	pruneDisallowedNicsLocked()
	if running {
		sampleOnceLocked()
	}
}

func pruneDisallowedNicsLocked() {
	for name := range lastCounters {
		if !isNicAllowed(name) {
			delete(lastCounters, name)
		}
	}
	for name := range staticCache {
		if !isNicAllowed(name) {
			delete(staticCache, name)
		}
	}
}

type resetClockState struct {
	Day      int
	Clock    string
	Timezone string
}

// SetResetClock records the monthly reset instant used when flushing samples.
// Day 0 disables split-on-boundary.
func SetResetClock(day int, clock, timezone string) {
	resetClock.Store(resetClockState{Day: day, Clock: clock, Timezone: timezone})
}

func currentResetClock() resetClockState {
	value := resetClock.Load()
	if value == nil {
		return resetClockState{}
	}
	state, _ := value.(resetClockState)
	return state
}

func nowUnix() uint64 { return uint64(time.Now().Unix()) }

// isNicAllowed 判断网卡是否允许采集。优先使用动态回调以适配晚启动/热插拔网卡；
// 未注册回调时回退到 config.Nics 白名单（空表示监控所有网卡）。
func isNicAllowed(name string) bool {
	if nicFilter != nil {
		return nicFilter(name)
	}
	if len(config.Nics) == 0 {
		return true
	}
	for _, n := range config.Nics {
		if n == name {
			return true
		}
	}
	return false
}

func ensureInitLocked() {
	if store.Interfaces == nil {
		store.Interfaces = make(map[string][]TrafficData)
	}
	if staticCache == nil {
		staticCache = make(map[string][]TrafficData)
	}
	if config.DataPreserveDay == 0 {
		config.DataPreserveDay = DefaultDataPreserveDay
	}
	if config.DetectInterval == 0 {
		config.DetectInterval = DefaultDetectInterval
	}
	if config.SaveInterval == 0 {
		config.SaveInterval = DefaultSaveInterval
	}
}

func loadFromFileLocked() error {
	// 不存在则用默认配置
	f, err := os.Open(SaveFilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			ensureInitLocked()
			store.Config = configOrDefault(config)
			return nil
		}
		return err
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		ensureInitLocked()
		store.Config = configOrDefault(config)
		return nil
	}
	var ns NetStatic
	if err := json.Unmarshal(data, &ns); err != nil {
		// 文件损坏则不阻塞使用，采用默认并备份坏文件
		_ = os.Rename(SaveFilePath, SaveFilePath+".bak")
		ensureInitLocked()
		store.Config = configOrDefault(config)
		return nil
	}
	store = ns
	config = configOrDefault(ns.Config)
	ensureInitLocked()
	// 启动时清理过期数据
	purgeExpiredLocked()
	return nil
}

func saveToFileLocked() error {
	dir := filepath.Dir(SaveFilePath)
	// 确保目录存在
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// 写入时带上当前 config
	store.Config = configOrDefault(config)
	b, err := json.Marshal(store) // 紧凑格式（不缩进）
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".net_static-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = os.Remove(tmpPath)
	}
	if _, err := tmpFile.Write(b); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		cleanupTmp()
		return err
	}
	if err := os.Rename(tmpPath, SaveFilePath); err != nil {
		cleanupTmp()
		return err
	}
	return nil
}

func configOrDefault(c NetStaticConfig) NetStaticConfig {
	if math.IsNaN(c.DataPreserveDay) || math.IsInf(c.DataPreserveDay, 0) || c.DataPreserveDay <= 0 {
		c.DataPreserveDay = DefaultDataPreserveDay
	}
	if math.IsNaN(c.DetectInterval) || math.IsInf(c.DetectInterval, 0) || c.DetectInterval <= 0 {
		c.DetectInterval = DefaultDetectInterval
	} else if c.DetectInterval < 0.1 {
		c.DetectInterval = 0.1
	}
	if math.IsNaN(c.SaveInterval) || math.IsInf(c.SaveInterval, 0) || c.SaveInterval <= 0 {
		c.SaveInterval = DefaultSaveInterval
	} else if c.SaveInterval < 0.1 {
		c.SaveInterval = 0.1
	}
	return c
}

func safeTickerDuration(seconds float64) time.Duration {
	dur := time.Duration(seconds * float64(time.Second))
	if dur < 100*time.Millisecond {
		return 100 * time.Millisecond
	}
	return dur
}

func purgeExpiredLocked() {
	// 根据 DataPreserveDay 删除过期数据
	ttl := time.Duration(config.DataPreserveDay * 24 * float64(time.Hour))
	cutoff := uint64(time.Now().Add(-ttl).Unix())
	for name, arr := range store.Interfaces {
		// 仅保留 >= cutoff 的数据
		kept := arr[:0]
		for _, td := range arr {
			if td.Timestamp >= cutoff {
				kept = append(kept, td)
			}
		}
		if len(kept) == 0 {
			delete(store.Interfaces, name)
		} else {
			store.Interfaces[name] = kept
		}
	}
}

func safeDelta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	// 处理计数器回绕或重置，视为 0 增量
	return 0
}

func sampleSleepThreshold() time.Duration {
	detectSec := config.DetectInterval
	if detectSec <= 0 {
		detectSec = DefaultDetectInterval
	}
	threshold := time.Duration(detectSec*10) * time.Second
	if threshold < 30*time.Second {
		threshold = 30 * time.Second
	}
	return threshold
}

func sampleOnceLocked() {
	ios, err := gnet.IOCounters(true)
	if err != nil {
		return
	}
	now := time.Now()
	ts := uint64(now.Unix())
	sleepResync := false
	if !lastSampleTime.IsZero() {
		monoGap := now.Sub(lastSampleTime)
		wallGap := time.Unix(now.Unix(), 0).Sub(time.Unix(lastSampleTime.Unix(), 0))
		threshold := sampleSleepThreshold()
		if monoGap < 0 || wallGap < 0 || monoGap > threshold || wallGap > threshold {
			sleepResync = true
		}
	}
	lastSampleTime = now
	snapshot := make([]gnet.IOCountersStat, len(ios))
	copy(snapshot, ios)
	lastIOSnapshot = snapshot
	lastIOSnapshotAt = now

	for _, io := range ios {
		name := io.Name
		// 仅监控指定网卡（当配置了 Nics 时）
		if !isNicAllowed(name) {
			continue
		}
		curTx := io.BytesSent
		curRx := io.BytesRecv
		prev, ok := lastCounters[name]
		if ok && !sleepResync {
			dtx := safeDelta(curTx, prev.Tx)
			drx := safeDelta(curRx, prev.Rx)
			// 首次采样或休眠唤醒重同步不记录，避免异常尖峰
			if dtx > 0 || drx > 0 {
				staticCache[name] = append(staticCache[name], TrafficData{Timestamp: ts, Tx: dtx, Rx: drx})
			}
		}
		lastCounters[name] = struct{ Tx, Rx uint64 }{Tx: curTx, Rx: curRx}
	}
}

func flushCacheLocked(ts uint64) {
	if len(staticCache) == 0 {
		return
	}
	boundary := resetBoundaryUnix(ts)
	for name, arr := range staticCache {
		for _, rec := range aggregateByReset(arr, ts, boundary) {
			store.Interfaces[name] = append(store.Interfaces[name], rec)
		}
	}
	// 清空缓存
	staticCache = make(map[string][]TrafficData)
}

func resetBoundaryUnix(flushTs uint64) uint64 {
	clock := currentResetClock()
	if clock.Day < 1 || clock.Day > 31 || flushTs == 0 {
		return 0
	}
	instant := utils.GetLastResetInstant(clock.Day, clock.Clock, clock.Timezone, time.Unix(int64(flushTs), 0).UTC())
	if instant.IsZero() {
		return 0
	}
	unix := instant.Unix()
	if unix <= 0 {
		return 0
	}
	return uint64(unix)
}

func aggregateByReset(arr []TrafficData, flushTs, boundary uint64) []TrafficData {
	if len(arr) == 0 {
		return nil
	}
	if boundary == 0 {
		return sumTraffic(arr, flushTs)
	}
	var before, after TrafficData
	for _, td := range arr {
		if td.Timestamp < boundary {
			before.Tx += td.Tx
			before.Rx += td.Rx
		} else {
			after.Tx += td.Tx
			after.Rx += td.Rx
		}
	}
	var out []TrafficData
	if before.Tx > 0 || before.Rx > 0 {
		ts := flushTs
		if ts >= boundary {
			ts = boundary - 1
		}
		before.Timestamp = ts
		out = append(out, before)
	}
	if after.Tx > 0 || after.Rx > 0 {
		ts := flushTs
		if ts < boundary {
			ts = boundary
		}
		after.Timestamp = ts
		out = append(out, after)
	}
	return out
}

func sumTraffic(arr []TrafficData, ts uint64) []TrafficData {
	var sumTx, sumRx uint64
	for _, td := range arr {
		sumTx += td.Tx
		sumRx += td.Rx
	}
	if sumTx == 0 && sumRx == 0 {
		return nil
	}
	return []TrafficData{{Timestamp: ts, Tx: sumTx, Rx: sumRx}}
}

// startGoroutinesLocked 启动采集和保存的 goroutines（调用前必须已持有锁）。
// 传入本地 ticker 与 stopCh 引用，避免热重载替换全局变量时产生数据竞争。
func startGoroutinesLocked(dt, st *time.Ticker, done <-chan struct{}) {
	// 采集 goroutine
	go func() {
		for {
			select {
			case <-dt.C:
				mu.Lock()
				sampleOnceLocked()
				mu.Unlock()
			case <-done:
				return
			}
		}
	}()

	// 保存 goroutine
	go func() {
		for {
			select {
			case t := <-st.C:
				mu.Lock()
				flushCacheLocked(uint64(t.Unix()))
				purgeExpiredLocked()
				if err := saveToFileLocked(); err != nil {
					log.Printf("netstatic: failed to persist %s: %v", SaveFilePath, err)
				}
				mu.Unlock()
			case <-done:
				return
			}
		}
	}()
}

// GetNetStatic 获取当前的所有流量统计数据
func GetNetStatic() (*NetStatic, error) {
	return GetNetStaticBetween(0, 0)
}

// StartOrContinue 开始或继续流量统计
func StartOrContinue() error {
	mu.Lock()
	defer mu.Unlock()
	if running {
		return nil
	}
	ensureInitLocked()
	// 读取历史
	if err := loadFromFileLocked(); err != nil {
		return err
	}
	// 启动 ticker
	cfg := configOrDefault(config)
	config = cfg
	detectTicker = time.NewTicker(safeTickerDuration(cfg.DetectInterval))
	saveTicker = time.NewTicker(safeTickerDuration(cfg.SaveInterval))
	stopCh = make(chan struct{})
	running = true

	// 启动前先记录一次基线计数，避免首轮等待 2*DetectInterval 才开始累计
	sampleOnceLocked()

	// 启动 goroutines
	startGoroutinesLocked(detectTicker, saveTicker, stopCh)
	return nil
}

// LatestIOCounters returns a recent NIC counter snapshot captured by netstatic
// so the main monitoring loop can reuse it without re-reading /proc/net/dev.
func LatestIOCounters(maxAge time.Duration) ([]gnet.IOCountersStat, time.Time, bool) {
	mu.RLock()
	defer mu.RUnlock()
	if !running || len(lastIOSnapshot) == 0 || lastIOSnapshotAt.IsZero() {
		return nil, time.Time{}, false
	}
	if maxAge > 0 && time.Since(lastIOSnapshotAt) > maxAge {
		return nil, time.Time{}, false
	}
	out := make([]gnet.IOCountersStat, len(lastIOSnapshot))
	copy(out, lastIOSnapshot)
	return out, lastIOSnapshotAt, true
}

// Clear 清除所有流量统计数据
func Clear() error {
	mu.Lock()
	defer mu.Unlock()
	ensureInitLocked()
	store.Interfaces = make(map[string][]TrafficData)
	staticCache = make(map[string][]TrafficData)
	lastCounters = map[string]struct{ Tx, Rx uint64 }{}
	lastSampleTime = time.Time{}
	lastIOSnapshot = nil
	lastIOSnapshotAt = time.Time{}
	// 不落盘，等下次保存或停止时写
	return nil
}

// Stop 停止流量统计
func Stop() error {
	mu.Lock()
	if !running {
		mu.Unlock()
		return nil
	}
	running = false
	lastIOSnapshot = nil
	lastIOSnapshotAt = time.Time{}
	if detectTicker != nil {
		detectTicker.Stop()
	}
	if saveTicker != nil {
		saveTicker.Stop()
	}
	close(stopCh)
	// 最后一轮 flush + 保存
	flushCacheLocked(nowUnix())
	purgeExpiredLocked()
	err := saveToFileLocked()
	mu.Unlock()
	return err
}

// GetNetStaticBetween 获取指定时间段内的流量统计数据，start和end为unix时间戳
func GetNetStaticBetween(start, end uint64) (*NetStatic, error) {
	mu.RLock()
	defer mu.RUnlock()
	res := NetStatic{Interfaces: map[string][]TrafficData{}, Config: configOrDefault(config)}
	inRange := func(ts uint64) bool { return (start == 0 || ts >= start) && (end == 0 || ts <= end) }
	for name, arr := range store.Interfaces {
		var filtered []TrafficData
		for _, td := range arr {
			if inRange(td.Timestamp) {
				filtered = append(filtered, td)
			}
		}
		if len(filtered) > 0 {
			res.Interfaces[name] = filtered
		}
	}
	// 合并缓存
	for name, arr := range staticCache {
		for _, td := range arr {
			if inRange(td.Timestamp) {
				res.Interfaces[name] = append(res.Interfaces[name], td)
			}
		}
	}
	return &res, nil
}

// GetTotalTrafficBetween 获取指定时间段内的总流量统计数据，start和end为unix时间戳
func GetTotalTrafficBetween(start, end uint64) (map[string]TrafficData, error) {
	mu.RLock()
	defer mu.RUnlock()
	res := map[string]TrafficData{}
	inRange := func(ts uint64) bool { return (start == 0 || ts >= start) && (end == 0 || ts <= end) }
	add := func(name string, tx, rx uint64) {
		cur := res[name]
		cur.Tx += tx
		cur.Rx += rx
		res[name] = cur
	}
	for name, arr := range store.Interfaces {
		var tx, rx uint64
		for _, td := range arr {
			if inRange(td.Timestamp) {
				tx += td.Tx
				rx += td.Rx
			}
		}
		if tx > 0 || rx > 0 {
			add(name, tx, rx)
		}
	}
	for name, arr := range staticCache {
		var tx, rx uint64
		for _, td := range arr {
			if inRange(td.Timestamp) {
				tx += td.Tx
				rx += td.Rx
			}
		}
		if tx > 0 || rx > 0 {
			add(name, tx, rx)
		}
	}
	return res, nil
}

// SetNewConfig 设置新的配置，config中的值如果为0则表示不修改对应的配置项
func SetNewConfig(newCfg NetStaticConfig) error {
	mu.Lock()
	defer mu.Unlock()
	ensureInitLocked()
	// 合并新配置（非正数视为未指定，防止无效间隔导致 NewTicker panic）
	if newCfg.DataPreserveDay > 0 {
		store.Config.DataPreserveDay = newCfg.DataPreserveDay
	}
	if newCfg.DetectInterval > 0 {
		store.Config.DetectInterval = newCfg.DetectInterval
	}
	if newCfg.SaveInterval > 0 {
		store.Config.SaveInterval = newCfg.SaveInterval
	}
	// Nics: nil 表示不修改；非 nil 则更新（空切片表示监控所有网卡）
	if newCfg.Nics != nil {
		// 做一份拷贝以避免外部切片后续修改影响内部配置
		tmp := make([]string, len(newCfg.Nics))
		copy(tmp, newCfg.Nics)
		store.Config.Nics = tmp
	}
	// 更新生效配置
	cfg := configOrDefault(store.Config)
	store.Config = cfg
	config = cfg
	// 重新配置 ticker（若运行中）
	if running {
		// 先停止旧的 ticker 和 goroutines
		if detectTicker != nil {
			detectTicker.Stop()
		}
		if saveTicker != nil {
			saveTicker.Stop()
		}
		close(stopCh)

		// 重新创建 ticker 和 channel（下限 100ms 防止极小浮点导致 NewTicker(0) panic）
		detectTicker = time.NewTicker(safeTickerDuration(cfg.DetectInterval))
		saveTicker = time.NewTicker(safeTickerDuration(cfg.SaveInterval))
		stopCh = make(chan struct{})

		// 重新启动 goroutines
		startGoroutinesLocked(detectTicker, saveTicker, stopCh)

		// 清理不再允许采集的网卡缓存与基线，避免无用数据积累
		pruneDisallowedNicsLocked()
	}
	// 先做过期清理，再落盘，确保磁盘文件立即反映新的保留天数
	purgeExpiredLocked()
	if err := saveToFileLocked(); err != nil {
		log.Printf("netstatic: failed to persist %s: %v", SaveFilePath, err)
	}
	return nil
}
