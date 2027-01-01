package netstatic

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSetNewConfigHotReloadSafeAndGuardsNonPositiveIntervals(t *testing.T) {
	oldPath := SaveFilePath
	SaveFilePath = filepath.Join(t.TempDir(), "net_static.json")
	t.Cleanup(func() {
		_ = Stop()
		SaveFilePath = oldPath
	})

	if err := StartOrContinue(); err != nil {
		t.Fatalf("StartOrContinue: %v", err)
	}

	// Non-positive intervals must not panic time.NewTicker.
	if err := SetNewConfig(NetStaticConfig{
		DetectInterval: -5,
		SaveInterval:   0,
		Nics:           []string{"eth0"},
	}); err != nil {
		t.Fatalf("SetNewConfig negative: %v", err)
	}

	// Rapid consecutive hot reloads must not race with background goroutines.
	for i := 0; i < 10; i++ {
		if err := SetNewConfig(NetStaticConfig{
			DetectInterval: 0.05,
			SaveInterval:   1,
			Nics:           []string{"eth0"},
		}); err != nil {
			t.Fatalf("SetNewConfig iteration %d: %v", i, err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}
