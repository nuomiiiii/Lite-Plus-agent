package netstatic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDynamicNicFilterOverridesStalePersistedWhitelist(t *testing.T) {
	dir := t.TempDir()
	oldPath := SaveFilePath
	SetSaveFilePath(filepath.Join(dir, "net_static.json"))
	t.Cleanup(func() {
		SetNicFilter(nil)
		SetSaveFilePath(oldPath)
	})

	// Simulate a cloned net_static.json that froze an old NIC name ("eth0").
	stale := `{"interfaces":{},"config":{"data_preserve_day":31,"detect_interval":2,"save_interval":600,"nics":["eth0"]}}`
	if err := os.WriteFile(SaveFilePath, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	store = NetStatic{Interfaces: map[string][]TrafficData{}}
	staticCache = map[string][]TrafficData{}
	lastCounters = map[string]struct{ Tx, Rx uint64 }{}
	config = NetStaticConfig{}
	if err := loadFromFileLocked(); err != nil {
		mu.Unlock()
		t.Fatalf("loadFromFileLocked: %v", err)
	}
	if isNicAllowed("ens3") {
		mu.Unlock()
		t.Fatal("without dynamic filter, stale persisted whitelist should block ens3")
	}
	mu.Unlock()

	// Installing a dynamic filter allows late-appearing or renamed NICs while
	// still rejecting loopback/docker virtual interfaces.
	SetNicFilter(func(name string) bool {
		return name == "ens3" || name == "ppp0"
	})

	mu.Lock()
	if !isNicAllowed("ens3") || !isNicAllowed("ppp0") {
		mu.Unlock()
		t.Fatal("dynamic filter should allow ens3 and ppp0 despite stale config.nics")
	}
	if isNicAllowed("lo") || isNicAllowed("docker0") {
		mu.Unlock()
		t.Fatal("dynamic filter should still exclude lo and docker0")
	}
	staticCache["docker0"] = []TrafficData{{Timestamp: 1, Tx: 10, Rx: 10}}
	staticCache["ens3"] = []TrafficData{{Timestamp: 1, Tx: 20, Rx: 20}}
	lastCounters["docker0"] = struct{ Tx, Rx uint64 }{10, 10}
	lastCounters["ens3"] = struct{ Tx, Rx uint64 }{20, 20}
	mu.Unlock()

	PruneDisallowedNics()

	mu.Lock()
	defer mu.Unlock()
	if _, exists := staticCache["docker0"]; exists {
		t.Fatal("PruneDisallowedNics did not drop disallowed staticCache entry")
	}
	if _, exists := lastCounters["docker0"]; exists {
		t.Fatal("PruneDisallowedNics did not drop disallowed lastCounters entry")
	}
	if _, exists := staticCache["ens3"]; !exists {
		t.Fatal("PruneDisallowedNics dropped allowed interface")
	}
}

func TestPathForConfigAnchorsBesideConfigOrExistingCWD(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.json")
	got := PathForConfig(cfgPath)
	want := filepath.Join(cfgDir, defaultFileName)
	if got != want {
		t.Fatalf("PathForConfig(%q) = %q, want %q", cfgPath, got, want)
	}

	cwdDir := t.TempDir()
	t.Chdir(cwdDir)
	existing := filepath.Join(cwdDir, defaultFileName)
	if err := os.WriteFile(existing, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotCWD := PathForConfig("")
	if gotCWD != existing {
		t.Fatalf("PathForConfig(\"\") with existing CWD file = %q, want %q", gotCWD, existing)
	}
}
