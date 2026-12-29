package dedup

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSeenOrAddAndTTLExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	c := New(5*time.Second, 10, WithClock(clock), WithCleanupInterval(0))
	defer c.Close()

	if c.SeenOrAdd("evt-1") {
		t.Fatal("first SeenOrAdd should return false")
	}
	if !c.SeenOrAdd("evt-1") {
		t.Fatal("duplicate SeenOrAdd within TTL should return true")
	}

	advance(4 * time.Second)
	if !c.SeenOrAdd("evt-1") {
		t.Fatal("entry should still be active before TTL expires")
	}

	advance(2 * time.Second)
	if c.SeenOrAdd("evt-1") {
		t.Fatal("entry should be accepted again after TTL expires")
	}
	if !c.SeenOrAdd("evt-1") {
		t.Fatal("re-added entry should be deduplicated again")
	}
}

func TestCapacityCapEvictsOldest(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(time.Minute, 3, WithClock(func() time.Time { return base }), WithCleanupInterval(0))
	defer c.Close()

	for _, k := range []string{"k1", "k2", "k3"} {
		if c.SeenOrAdd(k) {
			t.Fatalf("unexpected duplicate for %s", k)
		}
	}
	if c.Len() != 3 {
		t.Fatalf("Len = %d, want 3", c.Len())
	}

	// Adding k4 must evict oldest entry k1 to honor maxEntries=3.
	if c.SeenOrAdd("k4") {
		t.Fatal("k4 should not be duplicate")
	}
	if c.Len() != 3 {
		t.Fatalf("Len = %d, want 3 after eviction", c.Len())
	}
	if c.SeenOrAdd("k1") {
		t.Fatal("k1 should have been evicted")
	}
}

func TestDeleteAllowsRetry(t *testing.T) {
	c := New(time.Minute, 10, WithCleanupInterval(0))
	defer c.Close()

	if c.SeenOrAdd("evt-rollback") {
		t.Fatal("first call should return false")
	}
	c.Delete("evt-rollback")
	if c.SeenOrAdd("evt-rollback") {
		t.Fatal("after Delete, key should be accepted again")
	}
}

func TestBackgroundCleanupAndConcurrency(t *testing.T) {
	c := New(30*time.Millisecond, 1000, WithCleanupInterval(15*time.Millisecond))
	defer c.Close()

	const goroutines = 16
	const keys = 50
	var firstAdds atomic.Int64

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for k := 0; k < keys; k++ {
				if !c.SeenOrAdd(fmt.Sprintf("key-%d", k)) {
					firstAdds.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	if got := firstAdds.Load(); got != keys {
		t.Fatalf("firstAdds = %d, want exactly %d", got, keys)
	}

	time.Sleep(80 * time.Millisecond)
	if c.Len() != 0 {
		t.Fatalf("expected background cleanup to evict expired entries, Len = %d", c.Len())
	}
}

func TestNilCacheAndIdempotentClose(t *testing.T) {
	var nilCache *Cache
	if nilCache.SeenOrAdd("k") {
		t.Fatal("nil cache SeenOrAdd should return false")
	}
	nilCache.Delete("k")
	if nilCache.Len() != 0 || nilCache.SweepExpired() != 0 {
		t.Fatal("nil cache Len/SweepExpired should return 0")
	}
	nilCache.Close()

	c := New(time.Minute, 10, WithCleanupInterval(10*time.Millisecond))
	c.Close()
	c.Close() // must not panic or block
}
