package management

import (
	"sync"
	"time"
)

// RateLimiter bounds the requests per minute of unauthenticated endpoints, per
// peer and globally.
type RateLimiter struct {
	mu       sync.Mutex
	perPeer  int
	global   int
	start    time.Time
	total    int
	counters map[string]int
}

func NewRateLimiter(perPeer, global int) *RateLimiter {
	return &RateLimiter{perPeer: perPeer, global: global, counters: make(map[string]int)}
}

func (l *RateLimiter) Allow(peer string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); now.Sub(l.start) >= time.Minute {
		l.start, l.total, l.counters = now, 0, make(map[string]int)
	}
	if l.total >= l.global || l.counters[peer] >= l.perPeer {
		return false
	}
	l.total++
	l.counters[peer]++
	return true
}
