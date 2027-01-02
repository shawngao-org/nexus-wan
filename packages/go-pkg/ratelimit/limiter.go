package ratelimit

import (
	"sync"
	"time"
)

const defaultMaxBuckets = 65536

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// Limiter implements an in-memory concurrency-safe Token Bucket limiter with automatic stale key eviction.
type Limiter struct {
	mu         sync.Mutex
	ratePerS   float64
	burst      float64
	idleTTL    time.Duration
	maxBuckets int
	buckets    map[string]*bucket
}

func NewLimiter(ratePerSec float64, burst int, idleTTL time.Duration) *Limiter {
	if idleTTL <= 0 {
		idleTTL = 10 * time.Minute
	}
	return &Limiter{
		ratePerS:   ratePerSec,
		burst:      float64(burst),
		idleTTL:    idleTTL,
		maxBuckets: defaultMaxBuckets,
		buckets:    make(map[string]*bucket),
	}
}

// Allow consumes 1 token for key and returns true if permitted, or false if rate-limited.
func (l *Limiter) Allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, exists := l.buckets[key]
	if !exists {
		if len(l.buckets) >= l.maxBuckets {
			cutoff := now.Add(-l.idleTTL)
			for k, item := range l.buckets {
				if item.lastSeen.Before(cutoff) {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= l.maxBuckets {
				for k := range l.buckets {
					delete(l.buckets, k)
					break
				}
			}
		}
		l.buckets[key] = &bucket{
			tokens:   l.burst - 1,
			lastSeen: now,
		}
		return l.burst >= 1
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.tokens += elapsed * l.ratePerS
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.lastSeen = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// Prune removes idle buckets older than idleTTL. Safe to invoke periodically from a background maintenance loop.
func (l *Limiter) Prune() {
	cutoff := time.Now().Add(-l.idleTTL)
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}
