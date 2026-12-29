package bridge

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestPoolBoundedQueuePanicRecoveryAndDrain(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool := NewPool(2, 2, logger)

	gate := make(chan struct{})
	var completed atomic.Int32

	// Occupy both workers.
	for i := 0; i < 2; i++ {
		if !pool.Submit(func(ctx context.Context) {
			<-gate
			completed.Add(1)
		}) {
			t.Fatalf("expected submit %d to succeed", i)
		}
	}

	// Wait briefly so workers pull the first two jobs from the queue.
	deadline := time.Now().Add(time.Second)
	for pool.InFlight() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// Fill the 2-slot queue (one panicking job + one normal job).
	if !pool.Submit(func(ctx context.Context) {
		panic("boom")
	}) {
		t.Fatal("expected queued job 1 to succeed")
	}
	if !pool.Submit(func(ctx context.Context) {
		completed.Add(1)
	}) {
		t.Fatal("expected queued job 2 to succeed")
	}

	// Queue is now full; next submit must fail without blocking.
	if pool.Submit(func(ctx context.Context) {}) {
		t.Fatal("expected submit to fail when bounded queue is full")
	}

	close(gate)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := pool.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error: %v", err)
	}

	if got := completed.Load(); got != 3 {
		t.Fatalf("completed = %d, want 3 (all non-panicking jobs drained)", got)
	}
	if pool.Submit(func(ctx context.Context) {}) {
		t.Fatal("submit after Shutdown must return false")
	}
}
