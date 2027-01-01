package monitoring

import (
	"context"
	"fmt"
	"math"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
	"github.com/nuomiiiii/lite-agent/runtimeconfig"
	"github.com/shirou/gopsutil/v4/disk"
)

type DiskInfo struct {
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}

// countedDisk 是一个挂载点计入某块物理设备后的容量。
// subvol 仅在该挂载点是 btrfs 子卷时有值；quota 表示 total/used 已换成该子卷的 qgroup。
type countedDisk struct {
	total  uint64
	used   uint64
	subvol string
	quota  bool
}

// subvolUsage 是同一子卷多次挂载归并后的结果。seq 是该结果第一次形成时的到达顺序。
type subvolUsage struct {
	total uint64
	used  uint64
	quota bool
	seq   int
}

// diskDevice 先按子卷归并，再决定这块设备对外的一个总量。
// 子卷号只在所属文件系统内唯一；调用方按设备分桶，不能把不同文件系统放进同一个 diskDevice。
type diskDevice struct {
	subvols map[string]subvolUsage
	seq     int
}

func newDiskDevice() *diskDevice {
	return &diskDevice{subvols: make(map[string]subvolUsage)}
}

func (d *diskDevice) add(sample countedDisk) {
	d.seq++
	incoming := subvolUsage{total: sample.total, used: sample.used, quota: sample.quota, seq: d.seq}
	current, ok := d.subvols[sample.subvol]
	if !ok {
		d.subvols[sample.subvol] = incoming
		return
	}
	d.subvols[sample.subvol] = mergeSubvolUsage(current, incoming)
}

// mergeSubvolUsage 归并同一子卷的重复挂载。
// 有效配额不会被同子卷的 statfs 样本盖掉。两边都是配额时保留更小的上限。
// 两边都是普通样本时保留更大的 Total。Total 相等时保留先到的那一组，Total 和 Used 不拆开搭配。
func mergeSubvolUsage(current, next subvolUsage) subvolUsage {
	switch {
	case current.quota && !next.quota:
		return current
	case next.quota && !current.quota:
		return next
	case current.quota && next.quota:
		if next.total < current.total {
			return next
		}
		return current
	default:
		if next.total > current.total {
			return next
		}
		return current
	}
}

// totals 在子卷归并之后选择设备总量。
// 只要还有一个子卷没有配额，就保留这些不限额子卷里更大的整池容量，避免某个子卷配额把整盘报小。
// 全部子卷都有配额时保留较大的那一个，不把 referenced 相加。
// Total 相等时保留先到的样本，因此 Used 和 Total 来自同一次统计。
func (d *diskDevice) totals() (total, used uint64) {
	unlimited := false
	for _, sample := range d.subvols {
		if !sample.quota {
			unlimited = true
			break
		}
	}
	var best subvolUsage
	found := false
	for _, sample := range d.subvols {
		if unlimited && sample.quota {
			continue
		}
		if !found || sample.total > best.total || (sample.total == best.total && sample.seq < best.seq) {
			best = sample
			found = true
		}
	}
	return best.total, best.used
}

func Disk() DiskInfo {
	diskinfo := DiskInfo{}
	// 获取所有分区，使用 true 避免物理磁盘被 gopsutil 错误排除
	usage, err := disk.Partitions(true)
	if err != nil {
		return diskinfo
	}
	// 一次采样只读一遍 mountinfo，同一轮挂载点共用这份结果。
	probe := newBtrfsProbe()
	includeMountpoints := runtimeconfig.IncludeMountpoints()
	if includeMountpoints != "" {
		// 自定义挂载点按用户列出的项相加。这里只替换每一项自己的 statfs，不去重。
		for _, mountpoint := range strings.Split(includeMountpoints, ";") {
			mountpoint = strings.TrimSpace(mountpoint)
			if mountpoint == "" {
				continue
			}
			if runtime.GOOS == "windows" && ValidateWindowsMountpoint(mountpoint) != nil {
				continue
			}
			u, err := disk.Usage(mountpoint)
			if err != nil {
				continue
			}
			total, used, _, _ := probe.apply(mountpoint, u.Total, u.Used)
			diskinfo.Total += total
			diskinfo.Used += used
		}
		applyDiskOverrides(&diskinfo)
		return diskinfo
	}

	zfsPoolTotals := readConfiguredZFSPools(pkg_flags.GlobalConfig.ZFSPools)
	deviceMap := make(map[string]*diskDevice)
	for _, part := range usage {
		if !isPhysicalDisk(part) {
			continue
		}
		deviceID := normalizeDiskDeviceID(part.Device, part.Fstype, runtime.GOOS)
		if strings.EqualFold(part.Fstype, "zfs") && len(zfsPoolTotals) > 0 {
			if _, handled := zfsPoolTotals[deviceID]; handled {
				continue
			}
		}
		u, err := disk.Usage(part.Mountpoint)
		if err != nil {
			continue
		}
		total, used, subvol, quota := probe.apply(part.Mountpoint, u.Total, u.Used)
		sample := countedDisk{total: total, used: used, subvol: subvol, quota: quota}

		dev := deviceMap[deviceID]
		if dev == nil {
			dev = newDiskDevice()
			deviceMap[deviceID] = dev
		}
		dev.add(sample)
	}
	for _, dev := range deviceMap {
		total, used := dev.totals()
		diskinfo.Total += total
		diskinfo.Used += used
	}
	for _, pool := range zfsPoolTotals {
		diskinfo.Total += pool.Total
		diskinfo.Used += pool.Used
	}
	applyDiskOverrides(&diskinfo)
	return diskinfo
}

// normalizeDiskDeviceID normalizes device identifiers so multiple volumes sharing
// the same storage pool or container are counted once (ZFS pools and macOS APFS containers).
func normalizeDiskDeviceID(device, fstype, goos string) string {
	lowerFS := strings.ToLower(strings.TrimSpace(fstype))
	if lowerFS == "zfs" {
		if idx := strings.Index(device, "/"); idx != -1 {
			return device[:idx]
		}
		return device
	}
	if goos == "darwin" && lowerFS == "apfs" {
		return apfsContainerKey(device)
	}
	return device
}

// apfsContainerKey maps macOS APFS volume nodes like /dev/disk3s1s1 or /dev/disk3s5
// to their parent container /dev/disk3 so all volumes in one APFS container share one total.
func apfsContainerKey(device string) string {
	const prefix = "/dev/disk"
	if !strings.HasPrefix(device, prefix) {
		return device
	}
	rest := device[len(prefix):]
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	if i == 0 || i >= len(rest) || rest[i] != 's' {
		return device
	}
	return prefix + rest[:i]
}

const (
	zfsCommandTimeout = 5 * time.Second
	zfsPoolCacheTTL   = 20 * time.Second
)

var (
	zfsPoolCacheMu    sync.Mutex
	zfsPoolCacheKey   string
	zfsPoolCacheAt    time.Time
	zfsPoolCacheValue map[string]DiskInfo
)

func isValidZFSPoolName(pool string) bool {
	if len(pool) == 0 || len(pool) > 255 {
		return false
	}
	first := pool[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) {
		return false
	}
	for i := 1; i < len(pool); i++ {
		c := pool[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

func readConfiguredZFSPools(poolsCSV string) map[string]DiskInfo {
	poolsCSV = strings.TrimSpace(poolsCSV)
	if poolsCSV == "" {
		return nil
	}
	zfsPoolCacheMu.Lock()
	if zfsPoolCacheKey == poolsCSV && !zfsPoolCacheAt.IsZero() && time.Since(zfsPoolCacheAt) < zfsPoolCacheTTL {
		cached := make(map[string]DiskInfo, len(zfsPoolCacheValue))
		for k, v := range zfsPoolCacheValue {
			cached[k] = v
		}
		zfsPoolCacheMu.Unlock()
		return cached
	}
	zfsPoolCacheMu.Unlock()

	out := make(map[string]DiskInfo)
	for _, raw := range strings.Split(poolsCSV, ",") {
		pool := strings.TrimSpace(raw)
		if !isValidZFSPoolName(pool) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), zfsCommandTimeout)
		cmd := exec.CommandContext(ctx, "zpool", "list", "-Hp", "-o", "size,alloc", pool)
		rawOut, err := cmd.Output()
		cancel()
		if err != nil {
			continue
		}
		fields := strings.Fields(string(rawOut))
		if len(fields) < 2 {
			continue
		}
		size, err1 := strconv.ParseUint(fields[0], 10, 64)
		alloc, err2 := strconv.ParseUint(fields[1], 10, 64)
		if err1 == nil && err2 == nil && size > 0 {
			out[pool] = DiskInfo{Total: size, Used: alloc}
		}
	}

	zfsPoolCacheMu.Lock()
	zfsPoolCacheKey = poolsCSV
	zfsPoolCacheAt = time.Now()
	zfsPoolCacheValue = make(map[string]DiskInfo, len(out))
	for k, v := range out {
		zfsPoolCacheValue[k] = v
	}
	zfsPoolCacheMu.Unlock()
	return out
}

func applyDiskOverrides(info *DiskInfo) {
	if total, ok := parseByteSize(pkg_flags.GlobalConfig.DiskTotal); ok && total > 0 {
		info.Total = total
		if info.Used > total {
			info.Used = total
		}
	}
}

// IsValidByteSize reports whether raw parses to a positive byte count.
func IsValidByteSize(raw string) bool {
	total, ok := parseByteSize(raw)
	return ok && total > 0
}

// parseByteSize parses byte counts with optional binary/decimal suffixes (K, M, G, T, P, KiB, GiB, etc.).
func parseByteSize(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	upper := strings.ToUpper(s)
	split := 0
	for split < len(upper) && ((upper[split] >= '0' && upper[split] <= '9') || upper[split] == '.') {
		split++
	}
	if split == 0 {
		return 0, false
	}
	num, err := strconv.ParseFloat(upper[:split], 64)
	if err != nil || math.IsNaN(num) || math.IsInf(num, 0) || num <= 0 {
		return 0, false
	}
	unit := strings.TrimSpace(upper[split:])
	var mult float64
	switch unit {
	case "", "B":
		mult = 1
	case "K", "KB", "KIB":
		mult = 1024
	case "M", "MB", "MIB":
		mult = 1024 * 1024
	case "G", "GB", "GIB":
		mult = 1024 * 1024 * 1024
	case "T", "TB", "TIB":
		mult = 1024 * 1024 * 1024 * 1024
	case "P", "PB", "PIB":
		mult = 1024 * 1024 * 1024 * 1024 * 1024
	default:
		return 0, false
	}
	product := num * mult
	if math.IsNaN(product) || math.IsInf(product, 0) || product < 1 || product >= float64(math.MaxUint64) {
		return 0, false
	}
	return uint64(product), true
}

// isPhysicalDisk 判断分区是否为物理磁盘
func isPhysicalDisk(part disk.PartitionStat) bool {
	// 对于LXC等基于loop的根文件系统，始终包含根挂载点
	if part.Mountpoint == "/" {
		return true
	}
	mountpoint := strings.ToLower(part.Mountpoint)
	// 排除挂载点
	var mountpointsToExcludePerfix = []string{
		"/tmp",
		"/var/tmp",
		"/dev",
		"/run",
		"/var/lib/containers",
		"/var/lib/docker",
		"/proc",
		"/sys",
		"/sys/fs/cgroup",
		"/etc/resolv.conf",
		"/etc/host", // /etc/hosts,/etc/hostname
		"/nix/store",
	}
	for _, mp := range mountpointsToExcludePerfix {
		if mountpoint == mp || strings.HasPrefix(mountpoint, mp) {
			return false
		}
	}

	fstype := strings.ToLower(part.Fstype)

	// 针对 Linux autofs：排除自动挂载的 trigger，真实文件系统会作为单独分区出现不会被排除。
	// 将 autofs 视为“非物理磁盘”可以避免重复统计容量。
	if fstype == "autofs" && !strings.HasPrefix(part.Device, "/dev/") {
		return false
	}

	// 针对 Linux 下通过 ntfs-3g 挂载的 NTFS 分区 (fuseblk)，这是实际物理磁盘，不应排除
	if fstype == "fuseblk" {
		return true
	}
	var fstypeToExclude = []string{
		"tmpfs",
		"devtmpfs",
		"udev",
		"nfs",
		"cifs",
		"smb",
		"vboxsf",
		"9p",
		"fuse",
		"overlay",
		"proc",
		"devpts",
		"sysfs",
		"cgroup",
		"mqueue",
		"hugetlbfs",
		"debugfs",
		"binfmt_misc",
		"securityfs",
	}
	for _, fs := range fstypeToExclude {
		if fstype == fs || strings.HasPrefix(fstype, fs) {
			return false
		}
	}
	// Windows 网络驱动器通常是映射盘符，但不容易通过fstype判断
	// 可以通过opts判断，Windows网络驱动通常有相关选项
	optsStr := strings.ToLower(strings.Join(part.Opts, ","))
	if strings.Contains(optsStr, "remote") || strings.Contains(optsStr, "network") {
		return false
	}

	// 虚拟内存
	if strings.HasPrefix(part.Device, "/dev/loop") {
		return false
	}

	return true
}

func DiskList() ([]string, error) {
	diskList := []string{}
	includeMountpoints := runtimeconfig.IncludeMountpoints()
	if includeMountpoints != "" {
		includeMounts := strings.Split(includeMountpoints, ";")
		for _, mountpoint := range includeMounts {
			mountpoint = strings.TrimSpace(mountpoint)
			if mountpoint != "" {
				diskList = append(diskList, mountpoint)
			}
		}
	} else {
		usage, err := disk.Partitions(true)
		if err != nil {
			return nil, err
		}

		// 同一物理设备只保留路径最短的根挂载点
		deviceMap := make(map[string]disk.PartitionStat)
		for _, part := range usage {
			if isPhysicalDisk(part) {
				deviceID := normalizeDiskDeviceID(part.Device, part.Fstype, runtime.GOOS)

				if existing, ok := deviceMap[deviceID]; ok {
					// 优先保留路径更短的挂载点 (e.g., /volume1 优于 /volume1/@appdata/...)
					if len(part.Mountpoint) < len(existing.Mountpoint) {
						deviceMap[deviceID] = part
					}
				} else {
					deviceMap[deviceID] = part
				}
			}
		}

		for _, part := range deviceMap {
			diskList = append(diskList, fmt.Sprintf("%s (%s)", part.Mountpoint, part.Fstype))
		}
	}
	return diskList, nil
}
