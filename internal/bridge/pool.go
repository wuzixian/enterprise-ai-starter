package bridge

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/secutil"
)

const defaultCancelGrace = 200 * time.Millisecond

// Job is an asynchronous unit of work executed by the bounded Worker Pool.
type Job func(ctx context.Context)

// Pool executes asynchronous jobs across a fixed number of worker goroutines
// backed by a bounded queue, supporting non-blocking submission and graceful drain.
type Pool struct {
	workers     int
	cancelGrace time.Duration
	logger      *slog.Logger

	mu       sync.RWMutex
	closed   bool
	queue    chan Job
	jobCtx   context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	stopOnce sync.Once
	done     chan struct{}
	running  atomic.Int64
	dropped  atomic.Int64
}

// NewPool starts a bounded worker pool with the specified worker count and queue capacity.
func NewPool(workers, queueSize int, logger *slog.Logger) *Pool {
	if workers <= 0 {
		workers = 1
	}
	if queueSize <= 0 {
		queueSize = 1
	}
	if logger == nil {
		logger = slog.Default()
	}

	jobCtx, cancel := context.WithCancel(context.Background())
	p := &Pool{
		workers:     workers,
		cancelGrace: defaultCancelGrace,
		logger:      logger,
		queue:       make(chan Job, queueSize),
		jobCtx:      jobCtx,
		cancel:      cancel,
		done:        make(chan struct{}),
	}

	p.wg.Add(workers)
	for i := 0; i < workers; i++ {
		go p.workerLoop(i)
	}
	return p
}

// Submit enqueues a job without blocking. It returns false if the pool is shutting down
// or the bounded queue is full.
func (p *Pool) Submit(job Job) bool {
	if p == nil || job == nil {
		return false
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return false
	}

	select {
	case p.queue <- job:
		return true
	default:
		return false
	}
}

// Shutdown stops accepting new jobs and waits for queued and in-flight jobs to finish
// until ctx expires. On timeout it cancels in-flight contexts, drops unstarted queued jobs,
// and waits at most a short bounded grace period so a stuck job cannot deadlock shutdown.
func (p *Pool) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	p.stopOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		close(p.queue)
		p.mu.Unlock()

		go func() {
			p.wg.Wait()
			close(p.done)
		}()
	})

	// Fast-path when already drained so repeated Shutdown calls never emit spurious warnings.
	select {
	case <-p.done:
		p.cancel()
		return nil
	default:
	}

	select {
	case <-p.done:
		p.cancel()
		p.logger.Info("[Pool] worker pool drained cleanly")
		return nil
	case <-ctx.Done():
		p.cancel()
		timer := time.NewTimer(p.cancelGrace)
		defer timer.Stop()
		select {
		case <-p.done:
		case <-timer.C:
		}
		p.logger.Warn("[Pool] worker pool shutdown timed out",
			slog.Int64("dropped_jobs", p.dropped.Load()),
			slog.Int64("remaining_in_flight", p.running.Load()),
		)
		return ctx.Err()
	}
}

// Workers returns the configured worker concurrency.
func (p *Pool) Workers() int {
	if p == nil {
		return 0
	}
	return p.workers
}

// Queued returns the current number of pending jobs in the queue.
func (p *Pool) Queued() int {
	if p == nil {
		return 0
	}
	return len(p.queue)
}

// InFlight returns the number of jobs currently executing.
func (p *Pool) InFlight() int64 {
	if p == nil {
		return 0
	}
	return p.running.Load()
}

// Dropped returns the number of queued jobs skipped after a forced shutdown timeout.
func (p *Pool) Dropped() int64 {
	if p == nil {
		return 0
	}
	return p.dropped.Load()
}

func (p *Pool) workerLoop(workerID int) {
	defer p.wg.Done()
	for job := range p.queue {
		if p.jobCtx.Err() != nil {
			p.dropped.Add(1)
			continue
		}
		p.runSafely(workerID, job)
	}
}

func (p *Pool) runSafely(workerID int, job Job) {
	p.running.Add(1)
	defer p.running.Add(-1)
	defer func() {
		if r := recover(); r != nil {
			p.logger.Error("[Pool] worker job panicked",
				slog.Int("worker_id", workerID),
				slog.String("panic", secutil.FormatPanic(r)),
				slog.String("stack", string(debug.Stack())),
			)
		}
	}()
	job(p.jobCtx)
}
