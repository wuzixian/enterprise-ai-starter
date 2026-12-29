package bridge

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// Job is an asynchronous unit of work executed by the bounded Worker Pool.
type Job func(ctx context.Context)

// Pool executes asynchronous jobs across a fixed number of worker goroutines
// backed by a bounded queue, supporting non-blocking submission and graceful drain.
type Pool struct {
	workers int
	logger  *slog.Logger

	mu      sync.RWMutex
	closed  bool
	queue   chan Job
	jobCtx  context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	running atomic.Int64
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
		workers: workers,
		logger:  logger,
		queue:   make(chan Job, queueSize),
		jobCtx:  jobCtx,
		cancel:  cancel,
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
	if job == nil {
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

// Shutdown stops accepting new jobs and waits for all queued and in-flight jobs to finish,
// or until ctx expires. If ctx expires first, in-flight job contexts are cancelled.
func (p *Pool) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.queue)
	}
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		p.cancel()
		return nil
	case <-ctx.Done():
		p.cancel()
		<-done
		return ctx.Err()
	}
}

// Workers returns the configured worker concurrency.
func (p *Pool) Workers() int {
	return p.workers
}

// Queued returns the current number of pending jobs in the queue.
func (p *Pool) Queued() int {
	return len(p.queue)
}

// InFlight returns the number of jobs currently executing.
func (p *Pool) InFlight() int64 {
	return p.running.Load()
}

func (p *Pool) workerLoop(workerID int) {
	defer p.wg.Done()
	for job := range p.queue {
		p.runSafely(workerID, job)
	}
}

func (p *Pool) runSafely(workerID int, job Job) {
	p.running.Add(1)
	defer p.running.Add(-1)
	defer func() {
		if r := recover(); r != nil {
			p.logger.Error("worker job panicked",
				slog.Int("worker_id", workerID),
				slog.Any("panic", r),
				slog.String("stack", string(debug.Stack())),
			)
		}
	}()
	job(p.jobCtx)
}
