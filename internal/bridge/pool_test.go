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
	// Second Shutdown on an already-drained pool must return nil cleanly.
	if err := pool.Shutdown(context.Background()); err != nil {
		t.Fatalf("repeated Shutdown() error: %v", err)
	}
}

type panickingValue struct{}

func (panickingValue) String() string {
	panic("nested panic in String()")
}

func TestPoolShutdownTimeoutCancelsDropsQueuedAndNeverDeadlocks(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Case 1: ctx-aware in-flight job aborts on timeout and remaining queued jobs are dropped (never executed).
	pool1 := NewPool(1, 4, logger)
	started1 := make(chan struct{})
	if !pool1.Submit(func(ctx context.Context) {
		close(started1)
		<-ctx.Done()
	}) {
		t.Fatal("expected job 1 submit to succeed")
	}
	<-started1

	var queuedRan atomic.Int32
	for i := 0; i < 3; i++ {
		if !pool1.Submit(func(ctx context.Context) {
			queuedRan.Add(1)
		}) {
			t.Fatalf("expected queued job %d submit to succeed", i)
		}
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel1()
	if err := pool1.Shutdown(ctx1); err != context.DeadlineExceeded {
		t.Fatalf("pool1 Shutdown err = %v, want context.DeadlineExceeded", err)
	}
	if queuedRan.Load() != 0 || pool1.Dropped() != 3 {
		t.Fatalf("queuedRan=%d dropped=%d, want 0 and 3", queuedRan.Load(), pool1.Dropped())
	}

	// Case 2: stuck job that ignores ctx must not deadlock Shutdown beyond cancelGrace.
	pool2 := NewPool(1, 2, logger)
	pool2.cancelGrace = 30 * time.Millisecond
	started2 := make(chan struct{})
	releaseStuck := make(chan struct{})
	defer close(releaseStuck)

	if !pool2.Submit(func(ctx context.Context) {
		close(started2)
		<-releaseStuck
	}) {
		t.Fatal("expected stuck job submit to succeed")
	}
	<-started2

	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	start := time.Now()
	if err := pool2.Shutdown(ctx2); err != context.DeadlineExceeded {
		t.Fatalf("pool2 Shutdown err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("pool2 Shutdown took too long (%v); possible deadlock", elapsed)
	}
}

func TestPoolRecoversNestedPanicAndNilSafety(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool := NewPool(1, 2, logger)
	var afterPanic atomic.Bool
	pool.Submit(func(ctx context.Context) {
		panic(panickingValue{})
	})
	pool.Submit(func(ctx context.Context) {
		afterPanic.Store(true)
	})
	if err := pool.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown error: %v", err)
	}
	if !afterPanic.Load() {
		t.Fatal("worker did not continue processing after nested panic")
	}

	var nilPool *Pool
	if nilPool.Submit(func(ctx context.Context) {}) {
		t.Fatal("nil pool Submit should return false")
	}
	if err := nilPool.Shutdown(context.Background()); err != nil {
		t.Fatalf("nil pool Shutdown error: %v", err)
	}
}
