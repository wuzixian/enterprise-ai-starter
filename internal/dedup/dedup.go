package dedup

import (
	"container/list"
	"sync"
	"time"
)

// Option customizes a Cache instance.
type Option func(*Cache)

// WithClock overrides the clock used for TTL calculations (useful in tests).
func WithClock(now func() time.Time) Option {
	return func(c *Cache) {
		if now != nil {
			c.now = now
		}
	}
}

// WithCleanupInterval overrides the periodic background sweep interval.
// A non-positive interval disables the background goroutine (lazy expiration only).
func WithCleanupInterval(d time.Duration) Option {
	return func(c *Cache) {
		c.cleanupInterval = d
	}
}

type entry struct {
	key       string
	expiresAt time.Time
}

// Cache is a concurrency-safe TTL deduplication store with a hard capacity cap
// to prevent unbounded memory growth under webhook retry storms.
type Cache struct {
	ttl             time.Duration
	maxEntries      int
	cleanupInterval time.Duration
	now             func() time.Time

	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // front = oldest expiration, back = newest

	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

// New creates a deduplication Cache with the given TTL and maximum capacity.
func New(ttl time.Duration, maxEntries int, opts ...Option) *Cache {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	c := &Cache{
		ttl:             ttl,
		maxEntries:      maxEntries,
		cleanupInterval: minDuration(ttl, time.Minute),
		now:             time.Now,
		entries:         make(map[string]*list.Element),
		order:           list.New(),
		stopCh:          make(chan struct{}),
		doneCh:          make(chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.cleanupInterval > 0 {
		go c.cleanupLoop()
	} else {
		close(c.doneCh)
	}
	return c
}

// SeenOrAdd checks whether key is currently active in the cache.
// It returns true if key was already seen and has not expired.
// Otherwise it records key with the configured TTL and returns false.
func (c *Cache) SeenOrAdd(key string) bool {
	if c == nil || key == "" {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	// Sample the clock under lock so entries append in strict monotonic expiration order.
	now := c.now()

	if elem, ok := c.entries[key]; ok {
		ent := elem.Value.(*entry)
		if now.Before(ent.expiresAt) {
			return true
		}
		// Expired entry: replace in place with a fresh expiration at the back.
		ent.expiresAt = now.Add(c.ttl)
		c.order.MoveToBack(elem)
		return false
	}

	// Evict expired entries first when approaching capacity.
	if len(c.entries) >= c.maxEntries {
		c.evictExpiredLocked(now)
	}
	// If still at capacity, evict the oldest entries to honor maxEntries strictly.
	for len(c.entries) >= c.maxEntries {
		front := c.order.Front()
		if front == nil {
			break
		}
		c.removeElementLocked(front)
	}

	elem := c.order.PushBack(&entry{
		key:       key,
		expiresAt: now.Add(c.ttl),
	})
	c.entries[key] = elem
	return false
}

// Delete removes a key from the cache (for example, to roll back deduplication
// when downstream async enqueue fails and a platform retry is desired).
func (c *Cache) Delete(key string) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.entries[key]; ok {
		c.removeElementLocked(elem)
	}
}

// Len returns the number of entries currently stored (excluding expired entries
// swept on inspection).
func (c *Cache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictExpiredLocked(c.now())
	return len(c.entries)
}

// SweepExpired immediately removes all expired entries and returns the count evicted.
func (c *Cache) SweepExpired() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictExpiredLocked(c.now())
}

// Close stops the background cleanup goroutine and waits for it to exit.
func (c *Cache) Close() {
	if c == nil {
		return
	}
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	<-c.doneCh
}

func (c *Cache) cleanupLoop() {
	defer close(c.doneCh)
	ticker := time.NewTicker(c.cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.SweepExpired()
		}
	}
}

func (c *Cache) evictExpiredLocked(now time.Time) int {
	removed := 0
	// Because every entry shares a fixed TTL and is appended in monotonic time order,
	// expired entries sit at the front of the list.
	for {
		front := c.order.Front()
		if front == nil {
			break
		}
		ent := front.Value.(*entry)
		if now.Before(ent.expiresAt) {
			break
		}
		c.removeElementLocked(front)
		removed++
	}
	return removed
}

func (c *Cache) removeElementLocked(elem *list.Element) {
	ent := elem.Value.(*entry)
	delete(c.entries, ent.key)
	c.order.Remove(elem)
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
