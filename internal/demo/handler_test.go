package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/config"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
	"github.com/wuzixian/enterprise-ai-starter/internal/dify"
	"github.com/wuzixian/enterprise-ai-starter/internal/n8n"
)

type stubDifyClient struct {
	resp *dify.ChatResponse
	err  error
	hits atomic.Int32
}

func (s *stubDifyClient) Chat(_ context.Context, _ dify.ChatRequest) (*dify.ChatResponse, error) {
	s.hits.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.resp, nil
}

type stubN8nClient struct {
	err       error
	hits      atomic.Int32
	lastEvent n8n.EscalationEvent
}

func (s *stubN8nClient) Trigger(_ context.Context, ev n8n.EscalationEvent) error {
	s.hits.Add(1)
	s.lastEvent = ev
	return s.err
}

func newTestHandler(t *testing.T, cfg *config.Config, difyClient DifyClient, n8nClient EscalationClient) (*Handler, *dedup.Cache, *bridge.Pool) {
	t.Helper()
	if cfg == nil {
		var err error
		cfg, err = config.Load(nil, nil)
		if err != nil {
			t.Fatalf("config.Load error: %v", err)
		}
	}
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	cache := dedup.New(cfg.DedupTTL, cfg.DedupMaxEntries, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(2, 16, logger)
	t.Cleanup(func() {
		_ = pool.Shutdown(context.Background())
		cache.Close()
	})
	h := NewHandler(cfg, cache, pool, difyClient, n8nClient, logger)
	return h, cache, pool
}

func postSimulate(t *testing.T, h http.Handler, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/demo/api/simulate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServeUI(t *testing.T) {
	h, _, _ := newTestHandler(t, nil, nil, nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/demo", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /demo status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected nosniff header")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options DENY header")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'none'",
		"script-src 'sha256-",
		"style-src 'sha256-",
		"frame-ancestors 'none'",
		"object-src 'none'",
		"base-uri 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP header %q missing %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP header should not allow unsafe-inline: %q", csp)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("GET /demo HTML must not contain DOM XSS sink %q", forbidden)
		}
	}
	for _, needle := range []string{
		"Enterprise AI Starter",
		"/healthz",
		"/demo/api/simulate",
		"Knowledge Base Q&amp;A",
		"Escalate to Human + n8n",
		"Duplicate Event Replay",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("GET /demo HTML missing expected marker %q", needle)
		}
	}

	// HEAD /demo returns 200 with headers and empty body.
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/demo", nil))
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD /demo status = %d, want 200", headRec.Code)
	}
	if headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /demo body len = %d, want 0", headRec.Body.Len())
	}
	if headRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("HEAD /demo missing nosniff header")
	}
}

func TestServeMethodNotAllowed(t *testing.T) {
	h, _, _ := newTestHandler(t, nil, nil, nil)

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/demo/api/simulate", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /demo/api/simulate status = %d, want 405", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != http.MethodPost {
			t.Fatalf("%s /demo/api/simulate Allow = %q, want POST", method, allow)
		}
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/demo", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /demo status = %d, want 405", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
			t.Fatalf("%s /demo Allow = %q, want GET, HEAD", method, allow)
		}
	}

	recNotFound := httptest.NewRecorder()
	h.ServeHTTP(recNotFound, httptest.NewRequest(http.MethodGet, "/demo/unknown", nil))
	if recNotFound.Code != http.StatusNotFound {
		t.Fatalf("GET /demo/unknown status = %d, want 404", recNotFound.Code)
	}
}

func TestSimulateNormalQA(t *testing.T) {
	h, cache, _ := newTestHandler(t, nil, nil, nil)

	for _, ch := range []string{"feishu", "wecom"} {
		t.Run(ch, func(t *testing.T) {
			payload, _ := json.Marshal(SimulateRequest{
				Channel: ch,
				EventID: "evt_qa_" + ch,
				Text:    "How do employees apply for annual leave?",
			})
			rec := postSimulate(t, h, payload)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}

			var resp SimulateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if resp.Outcome != outcomeAnswered || resp.Deduplicated || resp.Escalated {
				t.Fatalf("unexpected outcome: %+v", resp)
			}
			if resp.Channel != ch {
				t.Fatalf("channel = %q, want %q", resp.Channel, ch)
			}
			if resp.Reply == "" || resp.ConversationID == "" {
				t.Fatalf("expected non-empty reply and conversation_id: %+v", resp)
			}
			if len(resp.Pipeline) != 4 {
				t.Fatalf("pipeline len = %d, want 4", len(resp.Pipeline))
			}
			for _, step := range resp.Pipeline {
				if step.Status != "passed" {
					t.Fatalf("step %s status = %q, want passed", step.ID, step.Status)
				}
			}
		})
	}
	if got := cache.Len(); got != 2 {
		t.Fatalf("dedup cache len = %d, want 2", got)
	}
}

func TestSimulateKeywordEscalation(t *testing.T) {
	h, _, _ := newTestHandler(t, nil, nil, nil)

	tests := []struct {
		name    string
		eventID string
		text    string
		wantKW  string
	}{
		{"english keyword", "evt_esc_en", "Please transfer me to a HUMAN agent right away", "human"},
		{"chinese keyword", "evt_esc_zh", "你好，订单异常请帮我转人工处理", "转人工"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload, _ := json.Marshal(SimulateRequest{
				Channel: "feishu",
				EventID: tc.eventID,
				Text:    tc.text,
			})
			rec := postSimulate(t, h, payload)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}

			var resp SimulateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if resp.Outcome != outcomeEscalated || !resp.Escalated || resp.Deduplicated {
				t.Fatalf("unexpected escalation outcome: %+v", resp)
			}
			if resp.MatchedKeyword != tc.wantKW {
				t.Fatalf("matched_keyword = %q, want %q", resp.MatchedKeyword, tc.wantKW)
			}
			if resp.Escalation == nil {
				t.Fatalf("expected non-nil escalation preview")
			}
			if resp.Escalation.SignatureHeader != n8n.SignatureHeader {
				t.Fatalf("signature_header = %q, want %q", resp.Escalation.SignatureHeader, n8n.SignatureHeader)
			}
			if !strings.HasPrefix(resp.Escalation.SignaturePreview, "sha256=") {
				t.Fatalf("signature_preview = %q, want sha256= prefix", resp.Escalation.SignaturePreview)
			}
			// Verify the preview signature matches the marshaled escalation event with demoSigningKey.
			eventBytes, err := json.Marshal(resp.Escalation.Payload)
			if err != nil {
				t.Fatalf("marshal escalation payload: %v", err)
			}
			if !n8n.VerifySignature(demoSigningKey, eventBytes, resp.Escalation.SignaturePreview) {
				t.Fatalf("preview HMAC-SHA256 signature failed verification")
			}
			if resp.Pipeline[3].Status != "escalated" {
				t.Fatalf("upstream pipeline step status = %q, want escalated", resp.Pipeline[3].Status)
			}
		})
	}
}

func TestSimulateDuplicateEventReplay(t *testing.T) {
	h, _, _ := newTestHandler(t, nil, nil, nil)

	payload, _ := json.Marshal(SimulateRequest{
		Channel: "feishu",
		EventID: "evt_replay_42",
		Text:    "How do I request VPN access?",
	})

	// First request succeeds normally.
	rec1 := postSimulate(t, h, payload)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", rec1.Code)
	}
	var resp1 SimulateResponse
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("unmarshal resp1: %v", err)
	}
	if resp1.Deduplicated || resp1.Outcome != outcomeAnswered {
		t.Fatalf("first request should not be deduplicated: %+v", resp1)
	}

	// Second request with identical channel + event_id is intercepted by TTL dedup cache.
	rec2 := postSimulate(t, h, payload)
	if rec2.Code != http.StatusOK {
		t.Fatalf("replay status = %d, want 200", rec2.Code)
	}
	var resp2 SimulateResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal resp2: %v", err)
	}
	if !resp2.Deduplicated || resp2.Outcome != outcomeDeduplicated {
		t.Fatalf("expected deduplicated replay response, got %+v", resp2)
	}
	if resp2.Pipeline[1].Status != "blocked" {
		t.Fatalf("dedup step status = %q, want blocked", resp2.Pipeline[1].Status)
	}
	if resp2.Pipeline[2].Status != "skipped" || resp2.Pipeline[3].Status != "skipped" {
		t.Fatalf("downstream steps should be skipped on dedup hit: %+v", resp2.Pipeline)
	}
}

func TestSimulateOversizedBodyRejected(t *testing.T) {
	h, _, _ := newTestHandler(t, nil, nil, nil)

	// Explicitly assert the 64 KiB contract limit rather than referencing the internal constant.
	oversized := `{"channel":"feishu","text":"` + strings.Repeat("A", 64*1024+1) + `"}`
	rec := postSimulate(t, h, []byte(oversized))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413; body=%s", rec.Code, rec.Body.String())
	}
}

func TestSimulateValidationErrors(t *testing.T) {
	h, _, _ := newTestHandler(t, nil, nil, nil)

	// Nil request body must return 400 without panicking.
	t.Run("nil body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/demo/api/simulate", nil)
		req.Body = nil
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("nil body status = %d, want 400", rec.Code)
		}
	})

	cases := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"empty body", "", "empty request body"},
		{"whitespace body", "   \n\t ", "empty request body"},
		{"json null", "null", "invalid JSON payload"},
		{"json array", `[]`, "invalid JSON payload"},
		{"json string", `"hello"`, "invalid JSON payload"},
		{"html gateway error", `<html>502 Bad Gateway</html>`, "invalid JSON payload"},
		{"invalid json", `{bad json`, "invalid JSON payload"},
		{"truncated json", `{"channel":"feishu","text":"hi"`, "invalid JSON payload"},
		{"trailing garbage", `{"channel":"feishu","text":"hi"} trailing`, "invalid JSON payload"},
		{"concatenated json objects", `{"channel":"feishu","text":"a"}{"channel":"feishu","text":"b"}`, "invalid JSON payload"},
		{"unknown field", `{"channel":"feishu","text":"hi","injected":true}`, "invalid JSON payload"},
		{"wrong field type", `{"channel":"feishu","text":12345}`, "invalid JSON payload"},
		{"empty text", `{"channel":"feishu","text":"   "}`, "text must not be empty"},
		{"invalid channel", `{"channel":"slack","text":"hello"}`, "channel must be"},
		{"text too long", `{"channel":"feishu","text":"` + strings.Repeat("x", maxTextBytes+10) + `"}`, "text exceeds maximum length"},
		{"event_id too long", `{"channel":"feishu","event_id":"` + strings.Repeat("e", maxIdentifierLength+1) + `","text":"hi"}`, "event_id exceeds maximum length"},
		{"user_id too long", `{"channel":"feishu","user_id":"` + strings.Repeat("u", maxIdentifierLength+1) + `","text":"hi"}`, "user_id exceeds maximum length"},
		{"event_id control char", `{"channel":"feishu","event_id":"evt\nbad","text":"hi"}`, "control characters"},
		{"user_id control char", `{"channel":"feishu","user_id":"usr\r\nbad","text":"hi"}`, "control characters"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postSimulate(t, h, []byte(tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantErr) {
				t.Fatalf("error body %q does not contain %q", rec.Body.String(), tc.wantErr)
			}
		})
	}
}

func TestSimulateZeroSecretLeakage(t *testing.T) {
	cfg, err := config.Load(nil, nil)
	if err != nil {
		t.Fatalf("config.Load error: %v", err)
	}
	secrets := []string{
		"CANARY_DIFY_API_KEY_9911",
		"CANARY_N8N_HMAC_SECRET_8822",
		"CANARY_FEISHU_APP_SECRET_7733",
		"CANARY_FEISHU_VERIFY_TOKEN_6644",
		"CANARY_FEISHU_ENCRYPT_KEY_5555",
		"CANARY_WECOM_SECRET_4466",
		"CANARY_WECOM_TOKEN_3377",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg",
	}
	cfg.DifyAPIKey = secrets[0]
	cfg.N8nWebhookURL = "http://user:CANARY_URL_PASS@127.0.0.1:5678/webhook/test?token=CANARY_URL_TOK"
	cfg.N8nWebhookSecret = secrets[1]
	cfg.FeishuAppSecret = secrets[2]
	cfg.FeishuVerificationToken = secrets[3]
	cfg.FeishuEncryptKey = secrets[4]
	cfg.WeComCorpID = "ww_demo"
	cfg.WeComSecret = secrets[5]
	cfg.WeComToken = secrets[6]
	cfg.WeComEncodingAESKey = secrets[7]

	h, _, _ := newTestHandler(t, cfg, nil, nil)

	responses := []string{}
	uiRec := httptest.NewRecorder()
	h.ServeHTTP(uiRec, httptest.NewRequest(http.MethodGet, "/demo", nil))
	responses = append(responses, uiRec.Body.String())

	for _, req := range []SimulateRequest{
		{Channel: "feishu", EventID: "evt_sec_1", Text: "What is our expense policy?"},
		{Channel: "wecom", EventID: "evt_sec_2", Text: "Please connect to human support"},
		{Channel: "feishu", EventID: "evt_sec_1", Text: "What is our expense policy?"},
	} {
		b, _ := json.Marshal(req)
		rec := postSimulate(t, h, b)
		if rec.Code != http.StatusOK {
			t.Fatalf("simulate status = %d, want 200", rec.Code)
		}
		responses = append(responses, rec.Body.String())
	}

	allSensitive := append(secrets, "CANARY_URL_PASS", "CANARY_URL_TOK")
	for _, body := range responses {
		for _, s := range allSensitive {
			if strings.Contains(body, s) {
				t.Fatalf("sensitive credential %q leaked into demo response", s)
			}
		}
	}
}

func TestSimulateLiveUpstreamAndFallback(t *testing.T) {
	cfg, _ := config.Load(nil, nil)
	cfg.DifyAPIKey = "app-live-test"
	cfg.N8nWebhookURL = "http://127.0.0.1:5678/webhook/test"

	difyStub := &stubDifyClient{
		resp: &dify.ChatResponse{
			Answer:         "Live Dify KB Answer",
			ConversationID: "conv_live_1",
		},
	}
	n8nStub := &stubN8nClient{}

	h, _, _ := newTestHandler(t, cfg, difyStub, n8nStub)

	// 1. Live Dify Q&A success
	b1, _ := json.Marshal(SimulateRequest{
		Channel:    "feishu",
		EventID:    "evt_live_qa",
		Text:       "Tell me about onboarding",
		UseLiveAPI: true,
	})
	rec1 := postSimulate(t, h, b1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("live qa status = %d, want 200", rec1.Code)
	}
	var resp1 SimulateResponse
	_ = json.Unmarshal(rec1.Body.Bytes(), &resp1)
	if resp1.Mode != "live" || resp1.Reply != "Live Dify KB Answer" || difyStub.hits.Load() != 1 {
		t.Fatalf("unexpected live qa response: %+v", resp1)
	}

	// 2. Live Dify failure triggers n8n fallback escalation
	difyStub.err = errors.New("upstream 502 bad gateway")
	b2, _ := json.Marshal(SimulateRequest{
		Channel:    "wecom",
		EventID:    "evt_live_fallback",
		Text:       "Where are security guidelines?",
		UseLiveAPI: true,
	})
	rec2 := postSimulate(t, h, b2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("fallback status = %d, want 200", rec2.Code)
	}
	var resp2 SimulateResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)
	if !resp2.Escalated || resp2.Outcome != outcomeEscalated || n8nStub.hits.Load() != 1 {
		t.Fatalf("expected fallback escalation to n8n: %+v (n8n hits=%d)", resp2, n8nStub.hits.Load())
	}
	if n8nStub.lastEvent.Reason != "dify_error" {
		t.Fatalf("n8n escalation reason = %q, want dify_error", n8nStub.lastEvent.Reason)
	}
}

func TestSimulateBackpressureRollsBackDedup(t *testing.T) {
	cfg, _ := config.Load(nil, nil)
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(1, 1, logger)
	defer func() {
		_ = pool.Shutdown(context.Background())
		cache.Close()
	}()

	block := make(chan struct{})
	started := make(chan struct{})
	// Fill the single worker and single queue slot.
	if !pool.Submit(func(_ context.Context) {
		close(started)
		<-block
	}) {
		t.Fatal("failed to submit blocking job 1")
	}
	<-started
	if !pool.Submit(func(_ context.Context) {
		<-block
	}) {
		t.Fatal("failed to submit blocking job 2")
	}

	h := NewHandler(cfg, cache, pool, nil, nil, logger)
	payload, _ := json.Marshal(SimulateRequest{
		Channel: "feishu",
		EventID: "evt_full_queue",
		Text:    "Check annual leave",
	})

	rec := postSimulate(t, h, payload)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated pool status = %d, want 503", rec.Code)
	}
	if cache.Len() != 0 {
		t.Fatalf("expected dedup key rolled back on 503, got cache len %d", cache.Len())
	}

	close(block)
	// Wait briefly for blocked jobs to clear, then retry the same event_id and confirm it succeeds.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pool.Queued() == 0 && pool.InFlight() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	recRetry := postSimulate(t, h, payload)
	if recRetry.Code != http.StatusOK {
		t.Fatalf("retry after drain status = %d, want 200; body=%s", recRetry.Code, recRetry.Body.String())
	}
}

type panickingDifyClient struct{}

func (p *panickingDifyClient) Chat(_ context.Context, _ dify.ChatRequest) (*dify.ChatResponse, error) {
	panic("simulated downstream panic")
}

func TestSimulateWorkerPanicRecovered(t *testing.T) {
	cfg, _ := config.Load(nil, nil)
	cfg.DifyAPIKey = "app-panic-test"

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cache := dedup.New(cfg.DedupTTL, cfg.DedupMaxEntries, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(1, 4, logger)
	defer func() {
		_ = pool.Shutdown(context.Background())
		cache.Close()
	}()

	h := NewHandler(cfg, cache, pool, &panickingDifyClient{}, nil, logger)
	payload, _ := json.Marshal(SimulateRequest{
		Channel:    "feishu",
		EventID:    "evt_panic_1",
		Text:       "What is our leave policy?",
		UseLiveAPI: true,
	})
	rec := postSimulate(t, h, payload)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("worker panic status = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), "[Demo] simulation worker panicked") {
		t.Fatalf("expected panic log entry, got: %s", logBuf.String())
	}
}

type blockingDifyClient struct {
	started  chan struct{}
	canceled chan struct{}
}

func (b *blockingDifyClient) Chat(ctx context.Context, _ dify.ChatRequest) (*dify.ChatResponse, error) {
	close(b.started)
	<-ctx.Done()
	close(b.canceled)
	return nil, ctx.Err()
}

func TestSimulateRequestCancellationPropagatesToWorker(t *testing.T) {
	cfg, _ := config.Load(nil, nil)
	cfg.DifyAPIKey = "app-cancel-test"

	blocker := &blockingDifyClient{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	h, _, _ := newTestHandler(t, cfg, blocker, nil)

	payload, _ := json.Marshal(SimulateRequest{
		Channel:    "feishu",
		EventID:    "evt_cancel_1",
		Text:       "Tell me about VPN setup",
		UseLiveAPI: true,
	})
	reqCtx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "/demo/api/simulate", bytes.NewReader(payload)).WithContext(reqCtx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(rec, req)
	}()

	<-blocker.started
	cancel()

	select {
	case <-blocker.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected worker context cancellation when client request canceled")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected ServeSimulate to return promptly after request cancellation")
	}
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("canceled request status = %d, want 504", rec.Code)
	}
}

func TestSimulateUpstreamErrorRedactsSecrets(t *testing.T) {
	cfg, _ := config.Load(nil, nil)
	cfg.DifyAPIKey = "CANARY_DIFY_ECHO_SECRET_1122"
	cfg.N8nWebhookSecret = "CANARY_N8N_ECHO_SECRET_3344"
	cfg.N8nWebhookURL = "http://ops:CANARY_N8N_URL_PASS@127.0.0.1:5678/webhook/test?token=CANARY_N8N_QUERY_TOK&mode=prod"

	difyStub := &stubDifyClient{
		err: fmt.Errorf("dify echoed key=%s url=%w", cfg.DifyAPIKey, &url.Error{
			Op:  "Post",
			URL: cfg.N8nWebhookURL,
			Err: errors.New("connection refused"),
		}),
	}
	n8nStub := &stubN8nClient{
		err: fmt.Errorf("n8n error secret=%s pass=CANARY_N8N_URL_PASS tok=CANARY_N8N_QUERY_TOK mode=prod", cfg.N8nWebhookSecret),
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cache := dedup.New(cfg.DedupTTL, cfg.DedupMaxEntries, dedup.WithCleanupInterval(0))
	pool := bridge.NewPool(2, 8, logger)
	defer func() {
		_ = pool.Shutdown(context.Background())
		cache.Close()
	}()

	h := NewHandler(cfg, cache, pool, difyStub, n8nStub, logger)
	payload, _ := json.Marshal(SimulateRequest{
		Channel:    "feishu",
		EventID:    "evt_redact_err",
		Text:       "What is our expense policy?",
		UseLiveAPI: true,
	})
	rec := postSimulate(t, h, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	combined := rec.Body.String() + "\n" + logBuf.String()
	for _, secret := range []string{
		"CANARY_DIFY_ECHO_SECRET_1122",
		"CANARY_N8N_ECHO_SECRET_3344",
		"CANARY_N8N_URL_PASS",
		"CANARY_N8N_QUERY_TOK",
	} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into demo error response or logs", secret)
		}
	}
	// Non-sensitive query param value "prod" must not be over-redacted.
	if !strings.Contains(rec.Body.String(), "mode=prod") {
		t.Fatalf("expected non-sensitive error detail 'mode=prod' preserved, got: %s", rec.Body.String())
	}
}

func TestSimulateConcurrentDedupAndNamespaceIsolation(t *testing.T) {
	h, cache, _ := newTestHandler(t, nil, nil, nil)

	// Pre-seed production webhook keys with the same event_id to verify namespace isolation.
	if cache.SeenOrAdd("feishu:evt_shared_99") {
		t.Fatal("unexpected collision on feishu seed key")
	}
	if cache.SeenOrAdd("wecom:evt_shared_99") {
		t.Fatal("unexpected collision on wecom seed key")
	}

	const goroutines = 32
	var (
		wg          sync.WaitGroup
		nonDupCount atomic.Int32
		dupCount    atomic.Int32
	)
	payload, _ := json.Marshal(SimulateRequest{
		Channel: "feishu",
		EventID: "evt_shared_99",
		Text:    "How do I request VPN access?",
	})

	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postSimulate(t, h, payload)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent status = %d, want 200; body=%s", rec.Code, rec.Body.String())
				return
			}
			var resp SimulateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Errorf("unmarshal response: %v", err)
				return
			}
			if resp.Deduplicated {
				dupCount.Add(1)
			} else {
				nonDupCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if nonDupCount.Load() != 1 || dupCount.Load() != goroutines-1 {
		t.Fatalf("concurrent dedup counts: nonDup=%d dup=%d, want 1 and %d",
			nonDupCount.Load(), dupCount.Load(), goroutines-1)
	}
	// Production keys remain untouched + 1 demo key = 3 entries.
	if got := cache.Len(); got != 3 {
		t.Fatalf("dedup cache len = %d, want 3 (2 prod + 1 demo)", got)
	}
}

func TestSimulateLiveHTTPMockIntegration(t *testing.T) {
	var (
		difyHits   atomic.Int32
		n8nHits    atomic.Int32
		lastN8nSig atomic.Value
		lastN8nRaw atomic.Value
	)
	const n8nSecret = "integration-test-n8n-secret"

	difySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		difyHits.Add(1)
		if r.URL.Path != "/chat-messages" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer integration-dify-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message_id":"msg_1","conversation_id":"conv_int_1","answer":"Integration RAG reply"}`))
	}))
	defer difySrv.Close()

	n8nSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n8nHits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		lastN8nRaw.Store(raw)
		lastN8nSig.Store(r.Header.Get(n8n.SignatureHeader))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer n8nSrv.Close()

	cfg, err := config.Load(nil, nil)
	if err != nil {
		t.Fatalf("config.Load error: %v", err)
	}
	cfg.DifyBaseURL = difySrv.URL
	cfg.DifyAPIKey = "integration-dify-key"
	cfg.N8nWebhookURL = n8nSrv.URL
	cfg.N8nWebhookSecret = n8nSecret

	difyClient := dify.NewClient(cfg.DifyBaseURL, cfg.DifyAPIKey)
	n8nClient := n8n.NewClient(cfg.N8nWebhookURL, cfg.N8nWebhookSecret, n8n.WithMaxRetries(0))
	h, _, _ := newTestHandler(t, cfg, difyClient, n8nClient)

	// 1. Sandbox mode (use_live_api=false) must NOT call external Dify or n8n servers.
	sandboxBody, _ := json.Marshal(SimulateRequest{
		Channel:    "feishu",
		EventID:    "evt_int_sandbox",
		Text:       "Need human agent",
		UseLiveAPI: false,
	})
	recSandbox := postSimulate(t, h, sandboxBody)
	if recSandbox.Code != http.StatusOK {
		t.Fatalf("sandbox status = %d, want 200", recSandbox.Code)
	}
	if difyHits.Load() != 0 || n8nHits.Load() != 0 {
		t.Fatalf("sandbox mode must not hit external servers: dify=%d n8n=%d", difyHits.Load(), n8nHits.Load())
	}

	// 2. Live Q&A calls real dify.Client -> httptest.Server.
	qaBody, _ := json.Marshal(SimulateRequest{
		Channel:    "wecom",
		EventID:    "evt_int_qa",
		Text:       "What is the PTO policy?",
		UseLiveAPI: true,
	})
	recQA := postSimulate(t, h, qaBody)
	if recQA.Code != http.StatusOK {
		t.Fatalf("live qa status = %d, want 200; body=%s", recQA.Code, recQA.Body.String())
	}
	var respQA SimulateResponse
	_ = json.Unmarshal(recQA.Body.Bytes(), &respQA)
	if respQA.Mode != "live" || respQA.Reply != "Integration RAG reply" || difyHits.Load() != 1 {
		t.Fatalf("unexpected live qa integration response: %+v (difyHits=%d)", respQA, difyHits.Load())
	}

	// 3. Live escalation calls real n8n.Client with valid HMAC-SHA256 signature.
	escBody, _ := json.Marshal(SimulateRequest{
		Channel:    "feishu",
		EventID:    "evt_int_esc",
		Text:       "请帮我转人工客服",
		UseLiveAPI: true,
	})
	recEsc := postSimulate(t, h, escBody)
	if recEsc.Code != http.StatusOK {
		t.Fatalf("live esc status = %d, want 200; body=%s", recEsc.Code, recEsc.Body.String())
	}
	if n8nHits.Load() != 1 {
		t.Fatalf("expected 1 n8n webhook hit, got %d", n8nHits.Load())
	}
	rawPayload, _ := lastN8nRaw.Load().([]byte)
	sigHeader, _ := lastN8nSig.Load().(string)
	if !n8n.VerifySignature(n8nSecret, rawPayload, sigHeader) {
		t.Fatalf("n8n webhook received invalid HMAC-SHA256 signature: %q", sigHeader)
	}
	// Demo response must never leak the real n8n signing secret.
	if strings.Contains(recEsc.Body.String(), n8nSecret) {
		t.Fatalf("real n8n secret leaked into demo response")
	}
}
