package monitoring

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadCgroupCPUMetricsV2(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte("usage_usec 2500000\nuser_usec 1500000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte("150000 100000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cpuset.cpus.effective"), []byte("0-3\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	usageNS, cores, ok := readCgroupCPUMetricsWithPaths(dir, "", nil, 16)
	if !ok {
		t.Fatal("expected cgroup v2 CPU metrics")
	}
	if usageNS != 2500000*1000 {
		t.Fatalf("usageNS = %d, want %d", usageNS, 2500000*1000)
	}
	if cores != 1.5 {
		t.Fatalf("effectiveCores = %v, want 1.5", cores)
	}
}

func TestReadCgroupMemoryV2AndUnlimitedFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte("4294967296\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.current"), []byte("2147483648\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.stat"), []byte("inactive_file 536870912\nslab_reclaimable 134217728\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	info, ok := readCgroupMemoryWithPaths(dir, "", nil, false)
	if !ok || info.Mode != "cgroup" || info.Total != 4294967296 || info.Used != (2147483648-536870912-134217728) {
		t.Fatalf("unexpected cgroup v2 memory (no cache): %+v ok=%v", info, ok)
	}
	infoWithCache, ok := readCgroupMemoryWithPaths(dir, "", nil, true)
	if !ok || infoWithCache.Used != 2147483648 {
		t.Fatalf("unexpected cgroup v2 memory (include cache): %+v ok=%v", infoWithCache, ok)
	}

	// Unlimited ("max") must return ok=false so caller falls back to host stats.
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte("max\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := readCgroupMemoryWithPaths(dir, "", nil, false); ok {
		t.Fatal("unlimited cgroup memory should fall back")
	}
}

func TestNormalizeDiskDeviceIDAndByteSizeParser(t *testing.T) {
	if got := normalizeDiskDeviceID("/dev/disk3s1s1", "apfs", "darwin"); got != "/dev/disk3" {
		t.Fatalf("apfs container key = %q, want /dev/disk3", got)
	}
	if got := normalizeDiskDeviceID("/dev/disk3s5", "apfs", "darwin"); got != "/dev/disk3" {
		t.Fatalf("apfs data volume container key = %q, want /dev/disk3", got)
	}
	if got := normalizeDiskDeviceID("rpool/ROOT/pve-1", "zfs", "linux"); got != "rpool" {
		t.Fatalf("zfs pool key = %q, want rpool", got)
	}
	if got, ok := parseByteSize("20G"); !ok || got != 20*1024*1024*1024 {
		t.Fatalf("parseByteSize(20G) = (%d, %v)", got, ok)
	}
	if got, ok := parseByteSize("512MiB"); !ok || got != 512*1024*1024 {
		t.Fatalf("parseByteSize(512MiB) = (%d, %v)", got, ok)
	}
	if _, ok := parseByteSize("-10G"); ok {
		t.Fatal("negative disk total must be rejected")
	}
	if _, ok := parseByteSize("1e309G"); ok {
		t.Fatal("overflowing disk total must be rejected")
	}
	if _, ok := parseByteSize("0.0001"); ok {
		t.Fatal("sub-byte disk total must be rejected")
	}
}

func TestReadCgroupHierarchyFromProcSelfCgroup(t *testing.T) {
	unified, v1 := parseProcSelfCgroup("12:memory:/kubepods/burstable/pod123\n5:cpu,cpuacct:/kubepods/burstable/pod123\n0::/user.slice/app.scope\n")
	if unified != "user.slice/app.scope" {
		t.Fatalf("unified = %q", unified)
	}
	if v1["memory"] != "kubepods/burstable/pod123" || v1["cpu"] != "kubepods/burstable/pod123" {
		t.Fatalf("v1 = %#v", v1)
	}

	root := t.TempDir()
	parentDir := filepath.Join(root, "user.slice")
	leafDir := filepath.Join(parentDir, "app.scope")
	if err := os.MkdirAll(leafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parentDir, "memory.max"), []byte("2147483648\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leafDir, "memory.max"), []byte("max\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leafDir, "memory.current"), []byte("1073741824\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parentDir, "cpu.max"), []byte("200000 100000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leafDir, "cpu.stat"), []byte("usage_usec 500000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mem, ok := readCgroupMemoryWithPaths(root, unified, nil, true)
	if !ok || mem.Total != 2147483648 || mem.Used != 1073741824 {
		t.Fatalf("hierarchical cgroup v2 memory = %+v ok=%v", mem, ok)
	}
	usageNS, cores, ok := readCgroupCPUMetricsWithPaths(root, unified, nil, 16)
	if !ok || usageNS != 500000*1000 || cores != 2 {
		t.Fatalf("hierarchical cgroup v2 cpu = (%d, %v, %v)", usageNS, cores, ok)
	}
}

func TestParseCPUSetCountFailsClosedOnInvalidTokens(t *testing.T) {
	valid := []struct {
		raw  string
		want int
	}{
		{"0", 1},
		{"0-1", 2},
		{"0-1,3", 3},
		{"0-1, 4-5", 4},
	}
	for _, tc := range valid {
		if got, ok := ParseCPUSetCount(tc.raw); !ok || got != tc.want {
			t.Fatalf("ParseCPUSetCount(%q) = (%d, %v), want (%d, true)", tc.raw, got, ok, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"0-1,bad",
		"0,3-1",
		"0-1,-5",
		"0,0-100000",
		"0-1-2",
		"bad",
	}
	for _, raw := range invalid {
		if got, ok := ParseCPUSetCount(raw); ok || got != 0 {
			t.Fatalf("ParseCPUSetCount(%q) = (%d, %v), want (0, false)", raw, got, ok)
		}
	}
}

func TestReadCgroupCPUQuotaCoresUnifiesV2AndV1(t *testing.T) {
	root := t.TempDir()
	v1CPU := filepath.Join(root, "cpu", "pod")
	v1Set := filepath.Join(root, "cpuset", "pod")
	if err := os.MkdirAll(v1CPU, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(v1Set, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1CPU, "cpu.cfs_quota_us"), []byte("300000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1CPU, "cpu.cfs_period_us"), []byte("100000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Set, "cpuset.cpus"), []byte("0-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	q, ok := readCgroupCPUQuotaCores(root, "", map[string]string{"cpu": "pod", "cpuset": "pod"}, false, true)
	if !ok || q != 2 {
		t.Fatalf("v1 tightest quota = (%v, %v), want (2, true)", q, ok)
	}
}
