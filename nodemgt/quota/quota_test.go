package quota

import (
	"math"
	"testing"
)

func TestLedgerTrafficMultiplier(t *testing.T) {
	l := New()

	// 2x multiplier: 1000 byte limit allows 500 raw bytes.
	l.ConfigureWithMultiplier("double", 1000, 0, 2.0)
	if got := l.Room("double"); got != 500 {
		t.Fatalf("2x room = %d, want 500", got)
	}
	used, _, ok := l.Add("double", 400)
	if !ok || used != 800 {
		t.Fatalf("2x add 400 -> used=%d ok=%v, want 800 true", used, ok)
	}
	if got := l.Room("double"); got != 100 {
		t.Fatalf("2x remaining room = %d, want 100", got)
	}
	if _, _, ok := l.Add("double", 101); ok {
		t.Fatal("2x add 101 should exceed remaining 200 billed bytes")
	}
	if used, _, ok := l.Add("double", 100); !ok || used != 1000 {
		t.Fatalf("2x add 100 -> used=%d ok=%v, want 1000 true", used, ok)
	}
	if got := l.Room("double"); got != 0 {
		t.Fatalf("2x exhausted room = %d, want 0", got)
	}

	// 0.5x multiplier: 1000 byte limit allows 2000 raw bytes.
	l.ConfigureWithMultiplier("half", 1000, 0, 0.5)
	if got := l.Room("half"); got != 2000 {
		t.Fatalf("0.5x room = %d, want 2000", got)
	}
	if used, _, ok := l.Add("half", 1000); !ok || used != 500 {
		t.Fatalf("0.5x add 1000 -> used=%d ok=%v, want 500 true", used, ok)
	}

	// 0x multiplier (free node): never exhausts while used < limit, stays blocked if already exhausted.
	l.ConfigureWithMultiplier("free", 1000, 100, 0)
	if got := l.Room("free"); got != -1 {
		t.Fatalf("0x room = %d, want -1", got)
	}
	if used, _, ok := l.Add("free", 50000); !ok || used != 100 {
		t.Fatalf("0x add 50000 -> used=%d ok=%v, want 100 true", used, ok)
	}
	l.ConfigureWithMultiplier("free-exhausted", 1000, 1000, 0)
	if got := l.Room("free-exhausted"); got != 0 {
		t.Fatalf("0x already-exhausted room = %d, want 0", got)
	}
	if _, _, ok := l.Add("free-exhausted", 10); ok {
		t.Fatal("0x already-exhausted user should remain blocked")
	}
}

func TestLedgerConsumeAndDelete(t *testing.T) {
	l := New()
	l.ConfigureWithMultiplier("c1", 1000, 0, 2.0)
	got, exhausted, ok := l.Consume("c1", 400)
	if !ok || exhausted || got != 400 {
		t.Fatalf("consume 400 -> got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	got, exhausted, ok = l.Consume("c1", 200)
	if !ok || !exhausted || got != 100 {
		t.Fatalf("consume remaining 100 -> got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	if got, exhausted, ok := l.Consume("c1", 10); ok || !exhausted || got != 0 {
		t.Fatalf("post-exhaustion consume -> got=%d exhausted=%v ok=%v", got, exhausted, ok)
	}
	l.Delete("c1")
	if got := l.Room("c1"); got != -1 {
		t.Fatalf("after Delete, room=%d want -1", got)
	}
}

func TestLedgerOverflowAndFractionalSmallChunks(t *testing.T) {
	l := New()

	// Huge quota with low multiplier must NOT overflow float64->int64 into MinInt64 lockout.
	l.ConfigureWithMultiplier("huge-low", 1e17, 0, 0.01)
	allowed, exhausted, ok := l.Consume("huge-low", 1000)
	if !ok || exhausted || allowed != 1000 {
		t.Fatalf("huge-low consume: allowed=%d exhausted=%v ok=%v", allowed, exhausted, ok)
	}
	if room := l.Room("huge-low"); room != math.MaxInt64 {
		t.Fatalf("huge-low room=%d want MaxInt64", room)
	}

	// Near MaxInt64 limit with 2x multiplier must NOT wrap signed int64.
	l.ConfigureWithMultiplier("max-limit", math.MaxInt64, 1, 2.0)
	allowed, _, ok = l.Consume("max-limit", math.MaxInt64)
	if !ok || allowed <= 0 {
		t.Fatalf("max-limit consume failed: allowed=%d ok=%v", allowed, ok)
	}
	if used := l.Used("max-limit"); used < 0 || used > math.MaxInt64 {
		t.Fatalf("max-limit wrapped negative: used=%d", used)
	}

	// Small chunks at 0.01x must accumulate fractional carry and eventually exhaust quota (no 0-rounding bypass).
	l.ConfigureWithMultiplier("tiny-chunks", 2, 0, 0.01)
	var totalRaw int64
	for i := 0; i < 300; i++ {
		got, ex, ok := l.Consume("tiny-chunks", 1)
		if !ok {
			break
		}
		totalRaw += got
		if ex {
			break
		}
	}
	if totalRaw != 200 {
		t.Fatalf("0.01x tiny chunks allowed %d raw bytes for 2-byte limit, want 200", totalRaw)
	}
	if l.Used("tiny-chunks") != 2 {
		t.Fatalf("0.01x used=%d want 2", l.Used("tiny-chunks"))
	}
}

func TestLedgerConsumeUnitsAndRoomUnits(t *testing.T) {
	l := New()

	// Odd quota (1001B) with unitBytes=2 (server-perspective both mode):
	// RoomUnits is 500; consuming 600 payload units allows 500 units (1000 raw bytes)
	// and marks quota exhausted because remaining 1 raw byte < 2.
	l.ConfigureWithMultiplier("odd-both", 1001, 0, 1.0)
	if got := l.RoomUnits("odd-both", 2); got != 500 {
		t.Fatalf("odd-both RoomUnits = %d, want 500", got)
	}
	allowed, exhausted, ok := l.ConsumeUnits("odd-both", 600, 2)
	if !ok || !exhausted || allowed != 500 {
		t.Fatalf("odd-both ConsumeUnits(600, 2) = (%d, %v, %v), want (500, true, true)", allowed, exhausted, ok)
	}
	if used := l.Used("odd-both"); used != 1000 {
		t.Fatalf("odd-both used = %d, want 1000", used)
	}
	if got := l.RoomUnits("odd-both", 2); got != 0 {
		t.Fatalf("odd-both remaining RoomUnits = %d, want 0", got)
	}
	if allowed, exhausted, ok := l.ConsumeUnits("odd-both", 1, 2); ok || !exhausted || allowed != 0 {
		t.Fatalf("odd-both post-exhaustion = (%d, %v, %v), want (0, true, false)", allowed, exhausted, ok)
	}

	// 2x multiplier with unitBytes=2: 1000B quota allows 250 payload units (500 raw -> 1000 billed).
	l.ConfigureWithMultiplier("mult2-both", 1000, 0, 2.0)
	if got := l.RoomUnits("mult2-both", 2); got != 250 {
		t.Fatalf("mult2-both RoomUnits = %d, want 250", got)
	}
	allowed, exhausted, ok = l.ConsumeUnits("mult2-both", 200, 2)
	if !ok || exhausted || allowed != 200 {
		t.Fatalf("mult2-both ConsumeUnits(200, 2) = (%d, %v, %v), want (200, false, true)", allowed, exhausted, ok)
	}
	allowed, exhausted, ok = l.ConsumeUnits("mult2-both", 100, 2)
	if !ok || !exhausted || allowed != 50 {
		t.Fatalf("mult2-both ConsumeUnits(100, 2) = (%d, %v, %v), want (50, true, true)", allowed, exhausted, ok)
	}
	if used := l.Used("mult2-both"); used != 1000 {
		t.Fatalf("mult2-both used = %d, want 1000", used)
	}

	// 0.01x multiplier with unitBytes=2: 2B quota allows 100 payload units (200 raw * 0.01 = 2B).
	l.ConfigureWithMultiplier("tiny-both", 2, 0, 0.01)
	var units int64
	for i := 0; i < 200; i++ {
		got, ex, ok := l.ConsumeUnits("tiny-both", 1, 2)
		if !ok {
			break
		}
		units += got
		if ex {
			break
		}
	}
	if units != 100 || l.Used("tiny-both") != 2 {
		t.Fatalf("tiny-both units=%d used=%d, want 100, 2", units, l.Used("tiny-both"))
	}

	// Unlimited and 0x free quota report RoomUnits=-1 and do not exhaust.
	l.ConfigureWithMultiplier("unlim-both", 0, 0, 1.0)
	if got := l.RoomUnits("unlim-both", 2); got != -1 {
		t.Fatalf("unlim-both RoomUnits = %d, want -1", got)
	}
	allowed, exhausted, ok = l.ConsumeUnits("unlim-both", 123, 2)
	if !ok || exhausted || allowed != 123 || l.Used("unlim-both") != 246 {
		t.Fatalf("unlim-both = (%d, %v, %v) used=%d", allowed, exhausted, ok, l.Used("unlim-both"))
	}
	l.ConfigureWithMultiplier("free-both", 1000, 100, 0)
	if got := l.RoomUnits("free-both", 2); got != -1 {
		t.Fatalf("free-both RoomUnits = %d, want -1", got)
	}
	allowed, exhausted, ok = l.ConsumeUnits("free-both", 5000, 2)
	if !ok || exhausted || allowed != 5000 || l.Used("free-both") != 100 {
		t.Fatalf("free-both = (%d, %v, %v) used=%d", allowed, exhausted, ok, l.Used("free-both"))
	}
}
