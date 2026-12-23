// Package ttlcache is a small in-memory cache for public data. Never put
// workspace data in it.
package ttlcache

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const loadTimeout = 20 * time.Second

type entry[V any] struct {
	value   V
	expires time.Time
}

// Cache holds up to max entries for ttl each. Concurrent loads of one key share
// a single call.
type Cache[V any] struct {
	mu         sync.Mutex
	entries    map[string]entry[V]
	generation uint64
	flight     singleflight.Group
	ttl        time.Duration
	max        int
}

func New[V any](ttl time.Duration, max int) *Cache[V] {
	return &Cache[V]{entries: map[string]entry[V]{}, ttl: ttl, max: max}
}

func (c *Cache[V]) Get(ctx context.Context, key string, load func(context.Context) (V, error)) (V, error) {
	c.mu.Lock()
	e, ok := c.entries[key]
	generation := c.generation
	c.mu.Unlock()
	if ok && time.Now().Before(e.expires) {
		return e.value, nil
	}
	result, err, _ := c.flight.Do(key, func() (any, error) {
		// Others may be waiting on this load, so it outlives the first caller.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loadTimeout)
		defer cancel()
		v, err := load(ctx)
		if err != nil {
			return v, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		// Don't keep a value read before a sync cleared the cache.
		if generation == c.generation {
			c.evict()
			c.entries[key] = entry[V]{value: v, expires: time.Now().Add(c.ttl)}
		}
		return v, nil
	})
	if err != nil {
		var zero V
		return zero, err
	}
	return result.(V), nil
}

// evict makes room for one entry: expired ones first, then arbitrary ones.
func (c *Cache[V]) evict() {
	if len(c.entries) < c.max {
		return
	}
	now := time.Now()
	for k, e := range c.entries {
		if now.After(e.expires) {
			delete(c.entries, k)
		}
	}
	for k := range c.entries {
		if len(c.entries) < c.max {
			return
		}
		delete(c.entries, k)
	}
}

func (c *Cache[V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
	c.generation++
}
