package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/config"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
	"github.com/wuzixian/enterprise-ai-starter/internal/dify"
	"github.com/wuzixian/enterprise-ai-starter/internal/feishu"
	"github.com/wuzixian/enterprise-ai-starter/internal/n8n"
)

func TestHealthzPanicRecoverAndRedactedLogs(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(2, 8, logger)

	panickingHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("simulated webhook crash")
	})

	srv := New(Dependencies{
		ListenAddr:    "127.0.0.1:0",
		Pool:          pool,
		Dedup:         cache,
		FeishuHandler: panickingHandler,
		WeComHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
		Logger: logger,
	})
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// 1. /healthz
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil || health["status"] != "ok" {
		t.Fatalf("unexpected /healthz body: %s", rec.Body.String())
	}

	// 2. Panic recovery on /webhooks/feishu
	recPanic := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPanic, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", nil))
	if recPanic.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", recPanic.Code)
	}

	// 3. Redacted query log on /webhooks/wecom
	recWeCom := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recWeCom, httptest.NewRequest(
		http.MethodGet,
		"/webhooks/wecom?msg_signature=TOPSECRET_SIG&echostr=TOPSECRET_ECHO&auth_token=TOPSECRET_AUTH&timestamp=12345&nonce=abc",
		nil,
	))
	if recWeCom.Code != http.StatusOK {
		t.Fatalf("wecom status = %d, want 200", recWeCom.Code)
	}

	logs := logBuf.String()
	for _, secret := range []string{"TOPSECRET_SIG", "TOPSECRET_ECHO", "TOPSECRET_AUTH"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("sensitive query parameter %q leaked into logs: %s", secret, logs)
		}
	}
	if !strings.Contains(logs, "timestamp=12345") {
		t.Fatalf("expected non-sensitive query params preserved in logs: %s", logs)
	}
	// Panicked request must also emit an access log with status=500.
	if !strings.Contains(logs, `"status":500`) {
		t.Fatalf("expected access log with status 500 for panicked request: %s", logs)
	}
}

func TestRecoverMiddlewareProtectsWrittenHeadersAndRePanicsAbort(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	srv := New(Dependencies{
		ListenAddr: "127.0.0.1:0",
		FeishuHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("partial-body"))
			panic("late panic after headers written")
		}),
		WeComHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic(http.ErrAbortHandler)
		}),
		Logger: logger,
	})
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// Late panic after headers written must not overwrite status or append 500 JSON.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", nil))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (already written)", rec.Code)
	}
	if rec.Body.String() != "partial-body" {
		t.Fatalf("body corrupted after late panic: %q", rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), `"headers_written":true`) {
		t.Fatalf("expected headers_written=true in panic log: %s", logBuf.String())
	}

	// http.ErrAbortHandler must be re-panicked per net/http contract.
	defer func() {
		r := recover()
		if r != http.ErrAbortHandler {
			t.Fatalf("expected http.ErrAbortHandler re-panic, got %v", r)
		}
	}()
	srv.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/webhooks/wecom", nil))
}

type slowDifyClient struct {
	started chan struct{}
	release chan struct{}
	done    atomic.Bool
}

func (s *slowDifyClient) Chat(ctx context.Context, req dify.ChatRequest) (*dify.ChatResponse, error) {
	close(s.started)
	select {
	case <-s.release:
		s.done.Store(true)
		return &dify.ChatResponse{Answer: "drained answer"}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type noopMessenger struct {
	replied atomic.Bool
}

func (m *noopMessenger) ReplyText(ctx context.Context, messageID, chatID, text string) error {
	m.replied.Store(true)
	return nil
}

func TestServerAsyncFlowAndGracefulShutdownDrainsPool(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	cfg, _ := config.Load(nil, nil)
	cfg.FeishuVerificationToken = "tok-drain"

	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(2, 16, logger)
	slowDify := &slowDifyClient{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	msgr := &noopMessenger{}

	feishuH := feishu.NewHandler(cfg, cache, pool, slowDify, n8n.NewClient("", ""), msgr, logger)
	srv := New(Dependencies{
		ListenAddr:    "127.0.0.1:0",
		Pool:          pool,
		Dedup:         cache,
		FeishuHandler: feishuH,
		Logger:        logger,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen error: %v", err)
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ln)
	}()

	payload := []byte(`{
		"schema": "2.0",
		"header": {"event_id": "evt_drain_1", "event_type": "im.message.receive_v1", "token": "tok-drain"},
		"event": {
			"sender": {"sender_type": "user", "sender_id": {"open_id": "ou_drain"}},
			"message": {"message_id": "om_drain", "chat_id": "oc_drain", "message_type": "text", "content": "{\"text\":\"请介绍考勤制度\"}"}
		}
	}`)

	resp, err := http.Post("http://"+ln.Addr().String()+"/webhooks/feishu", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST /webhooks/feishu error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 immediately", resp.StatusCode)
	}

	// Wait until worker actually starts running the slow Dify call.
	select {
	case <-slowDify.started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not pick up async job in time")
	}

	// Start graceful shutdown while job is still in-flight.
	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(ctx)
	}()

	// Let shutdown stop HTTP listener first, then release in-flight Dify work.
	time.Sleep(50 * time.Millisecond)
	close(slowDify.release)

	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown error: %v", err)
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
	if !slowDify.done.Load() || !msgr.replied.Load() {
		t.Fatalf("expected in-flight job to drain completely before shutdown returned (done=%v, replied=%v)",
			slowDify.done.Load(), msgr.replied.Load())
	}
}
