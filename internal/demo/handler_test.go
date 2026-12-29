package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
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
	body := rec.Body.String()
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

	oversized := `{"channel":"feishu","text":"` + strings.Repeat("A", maxSimulateBodyBytes+1024) + `"}`
	rec := postSimulate(t, h, []byte(oversized))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413; body=%s", rec.Code, rec.Body.String())
	}
}

func TestSimulateValidationErrors(t *testing.T) {
	h, _, _ := newTestHandler(t, nil, nil, nil)

	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `{bad json`},
		{"empty text", `{"channel":"feishu","text":"   "}`},
		{"invalid channel", `{"channel":"slack","text":"hello"}`},
		{"text too long", `{"channel":"feishu","text":"` + strings.Repeat("x", maxTextBytes+10) + `"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postSimulate(t, h, []byte(tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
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
