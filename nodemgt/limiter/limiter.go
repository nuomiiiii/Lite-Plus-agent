package limiter

import (
	"sync"
	"time"
)

type Bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

// Set holds per-user token buckets using an RWMutex map plus per-bucket
// mutexes (O(1) lookup, O(N) bulk sync, no CoW copy amplification).
type Set struct {
	mu   sync.RWMutex
	rate map[string]*Bucket
}

func New() *Set {
	return &Set{rate: map[string]*Bucket{}}
}

func (s *Set) bucket(userID string) *Bucket {
	s.mu.RLock()
	b := s.rate[userID]
	s.mu.RUnlock()
	return b
}

// Has reports whether userID currently has a rate limit configured.
func (s *Set) Has(userID string) bool {
	return s.bucket(userID) != nil
}

// Configure sets a per-user token bucket. bps is bits per second from the
// panel; the limiter consumes payload bytes, so the bucket rate is bps/8.
func (s *Set) Configure(userID string, bps int64) {
	bytesPerSec := bps / 8
	if bps > 0 && bytesPerSec == 0 {
		bytesPerSec = 1
	}
	s.mu.Lock()
	if bytesPerSec <= 0 {
		delete(s.rate, userID)
		s.mu.Unlock()
		return
	}
	if s.rate == nil {
		s.rate = map[string]*Bucket{}
	}
	b := s.rate[userID]
	if b == nil {
		want := float64(bytesPerSec)
		s.rate[userID] = &Bucket{
			rate:   want,
			burst:  want,
			tokens: want,
			last:   time.Now(),
		}
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	want := float64(bytesPerSec)
	b.mu.Lock()
	if b.rate != want {
		b.rate = want
		b.burst = want
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
	}
	b.mu.Unlock()
}

// Prune removes buckets whose userID is not present in keep.
func (s *Set) Prune(keep map[string]struct{}) {
	s.mu.Lock()
	for id := range s.rate {
		if _, ok := keep[id]; !ok {
			delete(s.rate, id)
		}
	}
	s.mu.Unlock()
}

func (s *Set) Allow(userID string, n int) bool {
	if n <= 0 {
		return true
	}
	b := s.bucket(userID)
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	b.tokens += elapsed * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
	need := float64(n)
	if b.tokens < need {
		return false
	}
	b.tokens -= need
	return true
}

func (s *Set) Wait(userID string, n int, stop <-chan struct{}) int {
	if n <= 0 {
		return 0
	}
	b := s.bucket(userID)
	if b == nil {
		return n
	}
	for {
		b.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(b.last).Seconds()
		if elapsed < 0 {
			elapsed = 0
		}
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
		if b.tokens >= 1 {
			take := float64(n)
			if take > b.tokens {
				take = b.tokens
			}
			got := int(take)
			if got < 1 {
				got = 1
			}
			if got > n {
				got = n
			}
			b.tokens -= float64(got)
			if b.tokens < 0 {
				b.tokens = 0
			}
			b.mu.Unlock()
			return got
		}
		wait := time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		if wait > 50*time.Millisecond {
			wait = 50 * time.Millisecond
		}
		b.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-stop:
			timer.Stop()
			return 0
		case <-timer.C:
		}
		b = s.bucket(userID)
		if b == nil {
			return n
		}
	}
}
