package lru

import (
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
)

type SyncLru[K comparable, V any] struct {
	lru *lru[K, V]

	mu sync.Mutex
}

func NewSyncLru[K comparable, V any](options ...Option[K, V]) *SyncLru[K, V] {
	return &SyncLru[K, V]{
		lru: newLru(options...),
	}
}

func (l *SyncLru[K, V]) Add(key K, value V) {
	l.mu.Lock()
	l.lru.Add(key, value)
	l.mu.Unlock()
}

// AddWithTimeout stores value with its own timeout instead of the default one.
func (l *SyncLru[K, V]) AddWithTimeout(key K, value V, timeout time.Duration) {
	l.mu.Lock()
	l.lru.AddWithTimeout(key, value, timeout)
	l.mu.Unlock()
}

func (l *SyncLru[K, V]) LoadOrAdd(key K, value func() V) (v V, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v, ok = l.lru.Load(key); ok {
		return v, true
	}
	v = value()
	l.lru.Add(key, v)
	return v, false
}

// LoadOrAddWithTimeout is LoadOrAdd with its own timeout for an added entry.
func (l *SyncLru[K, V]) LoadOrAddWithTimeout(key K, value func() V, timeout time.Duration) (v V, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v, ok = l.lru.Load(key); ok {
		return v, true
	}
	v = value()
	l.lru.AddWithTimeout(key, v, timeout)
	return v, false
}

func (l *SyncLru[K, V]) Delete(key K) {
	l.mu.Lock()
	l.lru.Delete(key)
	l.mu.Unlock()
}

func (l *SyncLru[K, V]) LoadRefreshExpire(key K) (v V, ok bool) {
	l.mu.Lock()
	v, ok = l.lru.LoadRefreshExpire(key)
	l.mu.Unlock()
	return
}

func (l *SyncLru[K, V]) Load(key K) (v V, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.Load(key)
}

func (l *SyncLru[K, V]) LoadOptimistically(key K) (v V, expired, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.LoadOptimistic(key)
}

func (l *SyncLru[K, V]) Range(ranger func(K, V) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	for k, v := range l.lru.mapping {
		if !ranger(k, v.Value.data) {
			return
		}
	}
}

// RangeWithExpiration visits the currently valid entries and supplies the
// remaining lifetime of each entry. Expired entries are removed before they
// are exposed. The callback runs while the cache is locked and must not call
// back into this cache.
func (l *SyncLru[K, V]) RangeWithExpiration(ranger func(K, V, time.Duration) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := system.CheapNowNano()
	for _, v := range l.lru.mapping {
		if v.Value.Expired() {
			l.lru.removeElement(v)
			continue
		}

		var expiresIn time.Duration
		if v.Value.expire != 0 {
			expiresIn = time.Duration(v.Value.expire - now)
			if expiresIn < 0 {
				l.lru.removeElement(v)
				continue
			}
		}

		if !ranger(v.Value.key, v.Value.data, expiresIn) {
			return
		}
	}
}

func (l *SyncLru[K, V]) ClearExpired() {
	l.mu.Lock()
	l.lru.ClearExpired()
	l.mu.Unlock()
}

func (l *SyncLru[K, V]) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.Len()
}
