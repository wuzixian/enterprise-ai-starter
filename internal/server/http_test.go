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
	"github.com/wuzixian/enterprise-ai-starter/internal/demo"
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

func TestDemoRoutesFailClosedWhenDisabled(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	cfg, _ := config.Load(nil, nil)
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(2, 8, logger)
	demoH := demo.NewHandler(cfg, cache, pool, nil, nil, logger)

	srv := New(Dependencies{
		ListenAddr:  "127.0.0.1:0",
		Pool:        pool,
		Dedup:       cache,
		DemoEnabled: false, // fail-closed even if DemoHandler is non-nil
		DemoHandler: demoH,
		Logger:      logger,
	})
	defer func() { _ = srv.Shutdown(context.Background()) }()

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/demo", ""},
		{http.MethodHead, "/demo", ""},
		{http.MethodPost, "/demo", ""},
		{http.MethodGet, "/demo/api/simulate", ""},
		{http.MethodPost, "/demo/api/simulate", `{"channel":"feishu","text":"hello"}`},
		{http.MethodDelete, "/demo/api/simulate", ""},
	} {
		var bodyReader *strings.Reader
		var req *http.Request
		if tc.body != "" {
			bodyReader = strings.NewReader(tc.body)
			req = httptest.NewRequest(tc.method, tc.path, bodyReader)
		} else {
			req = httptest.NewRequest(tc.method, tc.path, nil)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s with DemoEnabled=false status = %d, want 404", tc.method, tc.path, rec.Code)
		}
	}
}

func TestDemoRoutesEnabledEndToEnd(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cfg, _ := config.Load(nil, nil)
	cfg.DemoEnabled = true
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(2, 8, logger)
	demoH := demo.NewHandler(cfg, cache, pool, nil, nil, logger)

	srv := New(Dependencies{
		ListenAddr:  "127.0.0.1:0",
		Pool:        pool,
		Dedup:       cache,
		DemoEnabled: true,
		DemoHandler: demoH,
		Logger:      logger,
	})
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// 1. GET /demo returns 200 HTML and redacts sensitive query params in access logs.
	recUI := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUI, httptest.NewRequest(http.MethodGet, "/demo?token=CANARY_DEMO_TOK&api_key=CANARY_DEMO_KEY", nil))
	if recUI.Code != http.StatusOK {
		t.Fatalf("GET /demo status = %d, want 200", recUI.Code)
	}
	if strings.Contains(logBuf.String(), "CANARY_DEMO_TOK") || strings.Contains(logBuf.String(), "CANARY_DEMO_KEY") {
		t.Fatalf("sensitive query param leaked into access logs: %s", logBuf.String())
	}

	// 1b. HEAD /demo returns 200 with empty body.
	recHead := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, "/demo", nil))
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD /demo status=%d bodyLen=%d, want 200 and 0", recHead.Code, recHead.Body.Len())
	}

	// 1c. Invalid HTTP methods on /demo/api/simulate return 405 Method Not Allowed.
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		rec405 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec405, httptest.NewRequest(m, "/demo/api/simulate", nil))
		if rec405.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /demo/api/simulate status = %d, want 405", m, rec405.Code)
		}
	}

	// 2. POST /demo/api/simulate Q&A
	qaReq := httptest.NewRequest(http.MethodPost, "/demo/api/simulate", strings.NewReader(`{"channel":"feishu","event_id":"evt_srv_1","text":"Annual leave policy?"}`))
	recQA := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recQA, qaReq)
	if recQA.Code != http.StatusOK {
		t.Fatalf("Q&A status = %d, want 200; body=%s", recQA.Code, recQA.Body.String())
	}

	// 3. POST /demo/api/simulate duplicate replay
	dupReq := httptest.NewRequest(http.MethodPost, "/demo/api/simulate", strings.NewReader(`{"channel":"feishu","event_id":"evt_srv_1","text":"Annual leave policy?"}`))
	recDup := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDup, dupReq)
	if recDup.Code != http.StatusOK {
		t.Fatalf("replay status = %d, want 200", recDup.Code)
	}
	var dupResp demo.SimulateResponse
	if err := json.Unmarshal(recDup.Body.Bytes(), &dupResp); err != nil || !dupResp.Deduplicated {
		t.Fatalf("expected deduplicated=true, got body=%s", recDup.Body.String())
	}

	// 4. POST /demo/api/simulate escalation
	escReq := httptest.NewRequest(http.MethodPost, "/demo/api/simulate", strings.NewReader(`{"channel":"wecom","event_id":"evt_srv_2","text":"Need human agent"}`))
	recEsc := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEsc, escReq)
	if recEsc.Code != http.StatusOK {
		t.Fatalf("escalation status = %d, want 200", recEsc.Code)
	}
	var escResp demo.SimulateResponse
	if err := json.Unmarshal(recEsc.Body.Bytes(), &escResp); err != nil || !escResp.Escalated {
		t.Fatalf("expected escalated=true, got body=%s", recEsc.Body.String())
	}

	// 5. Oversized body (> 64 KiB) returns 413
	bigReq := httptest.NewRequest(http.MethodPost, "/demo/api/simulate", strings.NewReader(`{"channel":"feishu","text":"`+strings.Repeat("a", 70*1024)+`"}`))
	recBig := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBig, bigReq)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", recBig.Code)
	}

	// 6. /healthz reflects the 2 cached dedup entries
	recHealth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var health map[string]any
	if err := json.Unmarshal(recHealth.Body.Bytes(), &health); err != nil {
		t.Fatalf("unmarshal /healthz: %v", err)
	}
	if entries, ok := health["dedup_entries"].(float64); !ok || int(entries) != 2 {
		t.Fatalf("/healthz dedup_entries = %v, want 2", health["dedup_entries"])
	}
}
