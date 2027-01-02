package quota

import (
	"math"
	"math/bits"
	"sync"
)

const (
	// MaxMultiplier accommodates combined node (<=100x) * user (<=100x) multipliers.
	MaxMultiplier = 10000.0
	multBasis     = 10000
)

type entry struct {
	mu    sync.Mutex
	limit int64
	used  int64
	frac  uint64 // fractional billed remainder in [0, multBasis-1]
	mult  float64
}

// Ledger tracks per-user byte quotas across cores using an RWMutex map plus
// per-user entry mutexes (O(1) lookup, O(N) bulk sync, no CoW copy amplification).
type Ledger struct {
	mu    sync.RWMutex
	items map[string]*entry
}

func New() *Ledger {
	return &Ledger{items: map[string]*entry{}}
}

func NormalizeMultiplier(m float64) float64 {
	if math.IsNaN(m) || math.IsInf(m, 0) || m < 0 {
		return 1
	}
	if m > MaxMultiplier {
		return MaxMultiplier
	}
	rounded := math.Round(m*multBasis) / multBasis
	if rounded == 0 {
		if m > 0 {
			return 1.0 / multBasis
		}
		return 0
	}
	return rounded
}

func multiplierUnits(m float64) uint64 {
	norm := NormalizeMultiplier(m)
	if norm <= 0 {
		return 0
	}
	u := uint64(math.Round(norm * multBasis))
	if u == 0 {
		return 1
	}
	return u
}

// mulDivCap computes floor((a * b + add) / div), capping at math.MaxInt64.
func mulDivCap(a, b, add, div uint64) (quot int64, rem uint64) {
	hi, lo := bits.Mul64(a, b)
	lo, carry := bits.Add64(lo, add, 0)
	hi += carry
	if hi >= div {
		return math.MaxInt64, 0
	}
	q, r := bits.Div64(hi, lo, div)
	if q >= uint64(math.MaxInt64) {
		return math.MaxInt64, 0
	}
	return int64(q), r
}

// maxRawForRoom computes floor((room * multBasis - frac) / multUnits),
// capping cleanly at math.MaxInt64 without float64 precision or int64 overflow.
func maxRawForRoom(room int64, frac, multUnits uint64) int64 {
	if room <= 0 || multUnits == 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(room), multBasis)
	lo, borrow := bits.Sub64(lo, frac, 0)
	if borrow > hi {
		return 0
	}
	hi -= borrow
	if hi >= multUnits {
		return math.MaxInt64
	}
	q, _ := bits.Div64(hi, lo, multUnits)
	if q >= uint64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(q)
}

func ScaleBytes(raw int64, multiplier float64) int64 {
	if raw <= 0 {
		return 0
	}
	units := multiplierUnits(multiplier)
	if units == 0 {
		return 0
	}
	if units == multBasis {
		return raw
	}
	q, _ := mulDivCap(uint64(raw), units, multBasis/2, multBasis)
	return q
}

func (l *Ledger) lookup(userID string) *entry {
	l.mu.RLock()
	e := l.items[userID]
	l.mu.RUnlock()
	return e
}

func (l *Ledger) getOrCreate(userID string) *entry {
	if e := l.lookup(userID); e != nil {
		return e
	}
	l.mu.Lock()
	if l.items == nil {
		l.items = map[string]*entry{}
	}
	e := l.items[userID]
	if e == nil {
		e = &entry{mult: 1}
		l.items[userID] = e
	}
	l.mu.Unlock()
	return e
}

func (l *Ledger) Configure(userID string, limit, used int64) {
	l.ConfigureWithMultiplier(userID, limit, used, 1)
}

func (l *Ledger) ConfigureWithMultiplier(userID string, limit, used int64, multiplier float64) {
	norm := NormalizeMultiplier(multiplier)
	l.mu.Lock()
	if l.items == nil {
		l.items = map[string]*entry{}
	}
	e := l.items[userID]
	if e == nil {
		l.items[userID] = &entry{limit: limit, used: used, mult: norm}
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()
	e.mu.Lock()
	e.limit = limit
	e.used = used
	e.frac = 0
	e.mult = norm
	e.mu.Unlock()
}

// Delete removes a single userID entry from the ledger.
func (l *Ledger) Delete(userID string) {
	l.mu.Lock()
	delete(l.items, userID)
	l.mu.Unlock()
}

// Prune removes entries whose userID is not present in keep.
func (l *Ledger) Prune(keep map[string]struct{}) {
	l.mu.Lock()
	for id := range l.items {
		if _, ok := keep[id]; !ok {
			delete(l.items, id)
		}
	}
	l.mu.Unlock()
}

// SatAdd adds two non-negative int64 values, saturating at math.MaxInt64.
func SatAdd(a, b int64) int64 {
	if a <= 0 {
		return max(b, 0)
	}
	if b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func (l *Ledger) Add(userID string, n int64) (used, limit int64, ok bool) {
	if n <= 0 {
		e := l.lookup(userID)
		if e == nil {
			return 0, 0, true
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.used, e.limit, true
	}
	e := l.getOrCreate(userID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.limit <= 0 {
		e.used = SatAdd(e.used, ScaleBytes(n, e.mult))
		return e.used, 0, true
	}
	if e.used >= e.limit {
		return e.used, e.limit, false
	}
	units := multiplierUnits(e.mult)
	if units == 0 {
		return e.used, e.limit, true
	}
	delta, rem := mulDivCap(uint64(n), units, e.frac, multBasis)
	room := e.limit - e.used
	if delta > room || (delta == room && rem > 0) {
		return e.used, e.limit, false
	}
	e.frac = rem
	e.used += delta
	return e.used, e.limit, true
}

// Consume atomically charges up to maxRaw raw bytes against the user's quota.
// It returns the allowed raw byte count, whether the quota is now exhausted,
// and whether any bytes were permitted.
func (l *Ledger) Consume(userID string, maxRaw int64) (allowed int64, exhausted bool, ok bool) {
	return l.ConsumeUnits(userID, maxRaw, 1)
}

// ConsumeUnits atomically charges up to maxUnits payload units where each unit
// bills unitBytes raw bytes against the user's quota (e.g. unitBytes=2 for
// server-perspective bidirectional accounting, unitBytes=1 for unidirectional).
// It returns the allowed unit count, whether fewer than one unit of quota
// remains, and whether at least one unit was permitted.
func (l *Ledger) ConsumeUnits(userID string, maxUnits, unitBytes int64) (allowedUnits int64, exhausted bool, ok bool) {
	if maxUnits <= 0 {
		return 0, false, true
	}
	if unitBytes <= 0 {
		unitBytes = 1
	}
	e := l.getOrCreate(userID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.limit <= 0 {
		rawCharge := int64(math.MaxInt64)
		if maxUnits <= math.MaxInt64/unitBytes {
			rawCharge = maxUnits * unitBytes
		}
		e.used = SatAdd(e.used, ScaleBytes(rawCharge, e.mult))
		return maxUnits, false, true
	}
	room := e.limit - e.used
	if room <= 0 {
		return 0, true, false
	}
	units := multiplierUnits(e.mult)
	if units == 0 {
		return maxUnits, false, true
	}
	var rawRoom int64
	if units == multBasis {
		rawRoom = room
		if e.frac > 0 && rawRoom > 0 {
			rawRoom--
		}
	} else {
		rawRoom = maxRawForRoom(room, e.frac, units)
	}
	unitRoom := rawRoom / unitBytes
	if unitRoom <= 0 {
		return 0, true, false
	}
	takeUnits := maxUnits
	if takeUnits > unitRoom {
		takeUnits = unitRoom
	}
	rawCharge := takeUnits * unitBytes
	delta, rem := mulDivCap(uint64(rawCharge), units, e.frac, multBasis)
	if delta > room {
		return 0, true, false
	}
	e.frac = rem
	e.used += delta
	remRoom := e.limit - e.used
	nowExhausted := remRoom <= 0 || maxRawForRoom(remRoom, e.frac, units)/unitBytes <= 0
	return takeUnits, nowExhausted, true
}

func (l *Ledger) Used(userID string) int64 {
	e := l.lookup(userID)
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.used
}

func (l *Ledger) Room(userID string) int64 {
	e := l.lookup(userID)
	if e == nil {
		return -1
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.limit <= 0 {
		return -1
	}
	room := e.limit - e.used
	if room <= 0 {
		return 0
	}
	units := multiplierUnits(e.mult)
	if units == 0 {
		return -1
	}
	if units == multBasis {
		if e.frac > 0 && room > 0 {
			return room - 1
		}
		return room
	}
	return maxRawForRoom(room, e.frac, units)
}

// RoomUnits returns how many unitBytes-sized payload units fit in the user's
// remaining quota, or -1 if the user has unlimited or free (0x) quota.
func (l *Ledger) RoomUnits(userID string, unitBytes int64) int64 {
	if unitBytes <= 0 {
		unitBytes = 1
	}
	rawRoom := l.Room(userID)
	if rawRoom < 0 {
		return -1
	}
	return rawRoom / unitBytes
}

// HasUnitRoom reports whether a user with the given quota limit, billed used
// bytes, multiplier, and per-unit byte charge still has room for at least one
// payload unit (matching Ledger.RoomUnits != 0).
func HasUnitRoom(limit, used int64, multiplier float64, unitBytes int64) bool {
	if limit <= 0 {
		return true
	}
	room := limit - used
	if room <= 0 {
		return false
	}
	units := multiplierUnits(multiplier)
	if units == 0 {
		return true
	}
	if unitBytes <= 0 {
		unitBytes = 1
	}
	return maxRawForRoom(room, 0, units)/unitBytes > 0
}

func (l *Ledger) Snapshot() map[string]int64 {
	l.mu.RLock()
	entries := make(map[string]*entry, len(l.items))
	for k, e := range l.items {
		entries[k] = e
	}
	l.mu.RUnlock()
	out := make(map[string]int64, len(entries))
	for k, e := range entries {
		e.mu.Lock()
		out[k] = e.used
		e.mu.Unlock()
	}
	return out
}
