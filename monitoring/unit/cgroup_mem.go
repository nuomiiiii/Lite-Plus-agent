package monitoring

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const cgroupMemUnlimitedThreshold = uint64(math.MaxInt64 / 2)

// CgroupMemoryLimitBytes returns the tightest active Linux cgroup v2 or v1
// memory limit in bytes, or (0, false) when running without a container limit.
func CgroupMemoryLimitBytes() (int64, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	unified, v1 := currentProcSelfCgroup()
	var best uint64
	found := false
	consider := func(limit uint64) {
		if !found || limit < best {
			best = limit
			found = true
		}
	}
	if limit, ok := readTightestCgroupMemLimit(cgroupHierarchyDirs("/sys/fs/cgroup", unified), "memory.max"); ok {
		consider(limit)
	}
	if limit, ok := readTightestCgroupMemLimit(cgroupHierarchyDirs("/sys/fs/cgroup/memory", v1["memory"]), "memory.limit_in_bytes"); ok {
		consider(limit)
	}
	if !found || best > math.MaxInt64 {
		return 0, false
	}
	return int64(best), true
}

// ParseCgroupMemBytes parses a cgroup memory.max / memory.limit_in_bytes value.
func ParseCgroupMemBytes(raw string) (int64, bool) {
	v, ok := parseCgroupMemBytes(raw)
	if !ok || v > math.MaxInt64 {
		return 0, false
	}
	return int64(v), true
}

func readTightestCgroupMemLimit(dirs []string, filename string) (uint64, bool) {
	var best uint64
	found := false
	for _, dir := range dirs {
		if maxRaw, err := os.ReadFile(filepath.Join(dir, filename)); err == nil {
			if limit, ok := parseCgroupMemBytes(string(maxRaw)); ok {
				if !found || limit < best {
					best = limit
					found = true
				}
			}
		}
	}
	return best, found
}

// GetMemCgroup reads Linux container memory limit and usage from cgroup v2 or v1.
// Returns (info, true) only when a bounded container limit is active; otherwise
// callers should fall back to host memory reporting.
func GetMemCgroup(includeCache bool) (RamInfo, bool) {
	if runtime.GOOS != "linux" {
		return RamInfo{}, false
	}
	unified, v1 := currentProcSelfCgroup()
	return readCgroupMemoryWithPaths("/sys/fs/cgroup", unified, v1, includeCache)
}

func readCgroupMemoryWithPaths(root, unifiedRel string, v1Rels map[string]string, includeCache bool) (RamInfo, bool) {
	// cgroup v2: find tightest limit walking up to root, and read current/stat from deepest available dir.
	v2Dirs := cgroupHierarchyDirs(root, unifiedRel)
	v2Limit, hasV2Limit := readTightestCgroupMemLimit(v2Dirs, "memory.max")
	if hasV2Limit {
		for _, dir := range v2Dirs {
			curRaw, err := os.ReadFile(filepath.Join(dir, "memory.current"))
			if err != nil {
				continue
			}
			current, curOK := parseCgroupMemRawUint(string(curRaw))
			if !curOK {
				continue
			}
			used := current
			if !includeCache {
				if statRaw, statErr := os.ReadFile(filepath.Join(dir, "memory.stat")); statErr == nil {
					stats := parseKeyUintMap(string(statRaw))
					reclaim := stats["inactive_file"] + stats["slab_reclaimable"]
					if reclaim == 0 {
						reclaim = stats["file"]
					}
					if used > reclaim {
						used -= reclaim
					} else {
						used = 0
					}
				}
			}
			if used > v2Limit {
				used = v2Limit
			}
			return RamInfo{Total: v2Limit, Used: used, Mode: "cgroup"}, true
		}
	}

	// cgroup v1: walk up memory controller hierarchy.
	memDirs := cgroupHierarchyDirs(filepath.Join(root, "memory"), v1Rels["memory"])
	v1Limit, hasV1Limit := readTightestCgroupMemLimit(memDirs, "memory.limit_in_bytes")
	if hasV1Limit {
		for _, dir := range memDirs {
			curRaw, err := os.ReadFile(filepath.Join(dir, "memory.usage_in_bytes"))
			if err != nil {
				continue
			}
			current, curOK := parseCgroupMemRawUint(string(curRaw))
			if !curOK {
				continue
			}
			used := current
			if !includeCache {
				if statRaw, statErr := os.ReadFile(filepath.Join(dir, "memory.stat")); statErr == nil {
					stats := parseKeyUintMap(string(statRaw))
					reclaim := stats["total_inactive_file"]
					if reclaim == 0 {
						reclaim = stats["inactive_file"]
					}
					if reclaim == 0 {
						reclaim = stats["total_cache"]
					}
					if reclaim == 0 {
						reclaim = stats["cache"]
					}
					if used > reclaim {
						used -= reclaim
					} else {
						used = 0
					}
				}
			}
			if used > v1Limit {
				used = v1Limit
			}
			return RamInfo{Total: v1Limit, Used: used, Mode: "cgroup"}, true
		}
	}

	return RamInfo{}, false
}

func parseCgroupMemBytes(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == 0 || v >= cgroupMemUnlimitedThreshold {
		return 0, false
	}
	return v, true
}

func parseCgroupMemRawUint(raw string) (uint64, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	return v, err == nil
}

func parseKeyUintMap(content string) map[string]uint64 {
	out := make(map[string]uint64)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			out[fields[0]] = v
		}
	}
	return out
}
