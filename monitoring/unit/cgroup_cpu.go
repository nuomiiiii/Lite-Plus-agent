package monitoring

import (
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cgroupCPUSample struct {
	usageNS uint64
	at      time.Time
}

var (
	cgroupCPUMu   sync.Mutex
	cgroupCPULast *cgroupCPUSample
)

// parseProcSelfCgroup parses /proc/self/cgroup lines into:
// - unifiedPath: relative cgroup v2 path from the `0::` entry ("" if absent)
// - v1Paths: map of controller name -> relative path
func parseProcSelfCgroup(content string) (unifiedPath string, v1Paths map[string]string) {
	v1Paths = make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		controllers := parts[1]
		rel := sanitizeCgroupRelPath(parts[2])
		if parts[0] == "0" && controllers == "" {
			unifiedPath = rel
			continue
		}
		for _, ctrl := range strings.Split(controllers, ",") {
			ctrl = strings.TrimSpace(ctrl)
			if ctrl != "" {
				v1Paths[ctrl] = rel
			}
		}
	}
	return unifiedPath, v1Paths
}

func sanitizeCgroupRelPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "/" {
		return ""
	}
	clean := path.Clean("/" + raw)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "." || strings.HasPrefix(clean, "..") {
		return ""
	}
	return clean
}

// cgroupHierarchyDirs returns directories from deepest (root/rel) up to root inclusive.
func cgroupHierarchyDirs(root, rel string) []string {
	rel = sanitizeCgroupRelPath(rel)
	if rel == "" {
		return []string{root}
	}
	parts := strings.Split(rel, "/")
	dirs := make([]string, 0, len(parts)+1)
	for i := len(parts); i >= 1; i-- {
		dirs = append(dirs, filepath.Join(append([]string{root}, parts[:i]...)...))
	}
	dirs = append(dirs, root)
	return dirs
}

func currentProcSelfCgroup() (string, map[string]string) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", nil
	}
	return parseProcSelfCgroup(string(raw))
}

// CgroupCPULimitCores returns the tightest active Linux cgroup v2 or v1 CPU
// quota / cpuset core limit (rounded up, >= 1), or (0, false) if unbounded.
func CgroupCPULimitCores() (int, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	unified, v1 := currentProcSelfCgroup()
	best, found := readCgroupCPUQuotaCores("/sys/fs/cgroup", unified, v1, true, true)
	if !found || best <= 0 {
		return 0, false
	}
	cores := int(math.Ceil(best))
	if cores < 1 {
		cores = 1
	}
	return cores, true
}

func readCgroupCPUQuotaCores(root, unifiedRel string, v1Rels map[string]string, checkV2, checkV1 bool) (float64, bool) {
	best := 0.0
	found := false
	consider := func(q float64) {
		if q > 0 && (!found || q < best) {
			best = q
			found = true
		}
	}
	if checkV2 {
		for _, dir := range cgroupHierarchyDirs(root, unifiedRel) {
			if rawMax, err := os.ReadFile(filepath.Join(dir, "cpu.max")); err == nil {
				if q, ok := parseCgroupV2CPUMax(string(rawMax)); ok {
					consider(q)
				}
			}
			if rawSet, err := os.ReadFile(filepath.Join(dir, "cpuset.cpus.effective")); err == nil {
				if c := countCPUSet(string(rawSet)); c > 0 {
					consider(float64(c))
				}
			} else if rawSet, err := os.ReadFile(filepath.Join(dir, "cpuset.cpus")); err == nil {
				if c := countCPUSet(string(rawSet)); c > 0 {
					consider(float64(c))
				}
			}
		}
	}
	if checkV1 {
		for _, base := range []string{filepath.Join(root, "cpu"), filepath.Join(root, "cpu,cpuacct")} {
			for _, dir := range cgroupHierarchyDirs(base, v1Rels["cpu"]) {
				qRaw, qErr := os.ReadFile(filepath.Join(dir, "cpu.cfs_quota_us"))
				pRaw, pErr := os.ReadFile(filepath.Join(dir, "cpu.cfs_period_us"))
				if qErr == nil && pErr == nil {
					if q, ok := parseCgroupV1CPUQuota(string(qRaw), string(pRaw)); ok {
						consider(q)
					}
				}
			}
		}
		for _, dir := range cgroupHierarchyDirs(filepath.Join(root, "cpuset"), v1Rels["cpuset"]) {
			if rawSet, err := os.ReadFile(filepath.Join(dir, "cpuset.cpus")); err == nil {
				if c := countCPUSet(string(rawSet)); c > 0 {
					consider(float64(c))
				}
			}
		}
	}
	return best, found
}

// ParseCgroupCPUMaxCores parses a cgroup v2 cpu.max value into rounded-up cores.
func ParseCgroupCPUMaxCores(raw string) (int, bool) {
	q, ok := parseCgroupV2CPUMax(raw)
	if !ok || q <= 0 {
		return 0, false
	}
	cores := int(math.Ceil(q))
	if cores < 1 {
		cores = 1
	}
	return cores, true
}

// ParseCPUSetCount parses a Linux cpuset range list into its core count.
func ParseCPUSetCount(raw string) (int, bool) {
	c := countCPUSet(raw)
	if c < 1 {
		return 0, false
	}
	return c, true
}

// GetCgroupCPUUsage computes container CPU usage percentage from Linux cgroup v2 or v1.
// Returns (usagePercent, effectiveCores, ok). When unavailable or on the first sample, ok is false.
func GetCgroupCPUUsage(hostCores int) (float64, int, bool) {
	if runtime.GOOS != "linux" {
		return 0, 0, false
	}
	unified, v1 := currentProcSelfCgroup()
	usageNS, quotaCores, ok := readCgroupCPUMetricsWithPaths("/sys/fs/cgroup", unified, v1, hostCores)
	if !ok {
		return 0, 0, false
	}
	now := time.Now()
	cgroupCPUMu.Lock()
	defer cgroupCPUMu.Unlock()

	prev := cgroupCPULast
	cgroupCPULast = &cgroupCPUSample{usageNS: usageNS, at: now}
	if prev == nil {
		return 0, int(math.Ceil(quotaCores)), false
	}
	elapsedNS := now.Sub(prev.at).Nanoseconds()
	if elapsedNS <= 0 || usageNS < prev.usageNS || quotaCores <= 0 {
		return 0, int(math.Ceil(quotaCores)), false
	}
	deltaNS := float64(usageNS - prev.usageNS)
	pct := (deltaNS / (float64(elapsedNS) * quotaCores)) * 100.0
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	cores := int(math.Ceil(quotaCores))
	if cores < 1 {
		cores = 1
	}
	return pct, cores, true
}

func readCgroupCPUMetricsWithPaths(root, unifiedRel string, v1Rels map[string]string, hostCores int) (usageNS uint64, effectiveCores float64, ok bool) {
	if hostCores < 1 {
		hostCores = 1
	}
	// Try cgroup v2 first: walk from process cgroup dir up to root.
	v2Dirs := cgroupHierarchyDirs(root, unifiedRel)
	for _, statDir := range v2Dirs {
		rawStat, err := os.ReadFile(filepath.Join(statDir, "cpu.stat"))
		if err != nil {
			continue
		}
		usec, found := parseCgroupV2CPUUsageUsec(string(rawStat))
		if !found || usec > math.MaxUint64/1000 {
			continue
		}
		quota := float64(hostCores)
		if q, qOK := readCgroupCPUQuotaCores(root, unifiedRel, nil, true, false); qOK && q < quota {
			quota = q
		}
		return usec * 1000, quota, true
	}

	// Fallback to cgroup v1: cpuacct/cpuacct.usage + cpu/cpu.cfs_quota_us & cpu.cfs_period_us
	cpuacctRel := v1Rels["cpuacct"]
	for _, base := range []string{filepath.Join(root, "cpuacct"), filepath.Join(root, "cpu,cpuacct")} {
		for _, dir := range cgroupHierarchyDirs(base, cpuacctRel) {
			rawUsage, err := os.ReadFile(filepath.Join(dir, "cpuacct.usage"))
			if err != nil {
				continue
			}
			ns, parseErr := strconv.ParseUint(strings.TrimSpace(string(rawUsage)), 10, 64)
			if parseErr != nil {
				continue
			}
			quota := float64(hostCores)
			if q, qOK := readCgroupCPUQuotaCores(root, "", v1Rels, false, true); qOK && q < quota {
				quota = q
			}
			return ns, quota, true
		}
	}
	return 0, 0, false
}

func parseCgroupV2CPUUsageUsec(content string) (uint64, bool) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "usage_usec" {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			return v, err == nil
		}
	}
	return 0, false
}

func parseCgroupV2CPUMax(content string) (float64, bool) {
	fields := strings.Fields(content)
	if len(fields) == 0 || strings.EqualFold(fields[0], "max") {
		return 0, false
	}
	quota, err1 := strconv.ParseInt(fields[0], 10, 64)
	if err1 != nil || quota <= 0 {
		return 0, false
	}
	period := int64(100000)
	if len(fields) >= 2 {
		p, err2 := strconv.ParseInt(fields[1], 10, 64)
		if err2 != nil || p <= 0 {
			return 0, false
		}
		period = p
	}
	return float64(quota) / float64(period), true
}

func parseCgroupV1CPUQuota(quotaRaw, periodRaw string) (float64, bool) {
	quota, err1 := strconv.ParseInt(strings.TrimSpace(quotaRaw), 10, 64)
	period, err2 := strconv.ParseInt(strings.TrimSpace(periodRaw), 10, 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0, false
	}
	return float64(quota) / float64(period), true
}

func countCPUSet(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	total := 0
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, hasRange := strings.Cut(part, "-"); hasRange {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi-lo >= 65536 {
				return 0
			}
			total += hi - lo + 1
			continue
		}
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 {
			return 0
		}
		total++
	}
	return total
}
