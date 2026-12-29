package feishu

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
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

type fakeDify struct {
	mu    sync.Mutex
	calls []dify.ChatRequest
	resp  *dify.ChatResponse
	err   error
	delay time.Duration
}

func (f *fakeDify) Chat(ctx context.Context, req dify.ChatRequest) (*dify.ChatResponse, error) {
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

type fakeN8n struct {
	mu     sync.Mutex
	events []n8n.EscalationEvent
	done   chan struct{}
}

func (f *fakeN8n) Trigger(ctx context.Context, event n8n.EscalationEvent) error {
	f.mu.Lock()
	f.events = append(f.events, event)
	f.mu.Unlock()
	if f.done != nil {
		select {
		case f.done <- struct{}{}:
		default:
		}
	}
	return nil
}

type fakeMessenger struct {
	mu      sync.Mutex
	replies []string
	done    chan struct{}
}

func (f *fakeMessenger) ReplyText(ctx context.Context, messageID, chatID, text string) error {
	f.mu.Lock()
	f.replies = append(f.replies, messageID+":"+text)
	f.mu.Unlock()
	if f.done != nil {
		select {
		case f.done <- struct{}{}:
		default:
		}
	}
	return nil
}

func newTestConfig() *config.Config {
	cfg, _ := config.Load(nil, nil)
	cfg.FeishuVerificationToken = "verify-token-123"
	cfg.FeishuEncryptKey = "encrypt-key-456"
	return cfg
}

func fixedClock(unixSec int64) func() time.Time {
	return func() time.Time { return time.Unix(unixSec, 0) }
}

func TestFeishuURLVerificationAndSecurity(t *testing.T) {
	cfg := newTestConfig()
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() { _ = pool.Shutdown(context.Background()) }()

	const nowSec = int64(1730000001)
	h := NewHandler(cfg, cache, pool, &fakeDify{}, &fakeN8n{}, &fakeMessenger{},
		slog.New(slog.NewTextHandler(io.Discard, nil)), WithClock(fixedClock(nowSec)))

	body := []byte(`{"type":"url_verification","token":"verify-token-123","challenge":"chal-xyz"}`)
	ts, nonce := strconv.FormatInt(nowSec, 10), "nonce-1"
	sig := ComputeSignature(ts, nonce, cfg.FeishuEncryptKey, body)

	req := httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(body))
	req.Header.Set("X-Lark-Request-Timestamp", ts)
	req.Header.Set("X-Lark-Request-Nonce", nonce)
	req.Header.Set("X-Lark-Signature", sig)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp["challenge"] != "chal-xyz" {
		t.Fatalf("unexpected challenge response: %s", rec.Body.String())
	}

	// Invalid signature must be rejected with 401.
	badReq := httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(body))
	badReq.Header.Set("X-Lark-Request-Timestamp", ts)
	badReq.Header.Set("X-Lark-Request-Nonce", nonce)
	badReq.Header.Set("X-Lark-Signature", "deadbeef")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature status = %d, want 401", badRec.Code)
	}

	// Stale timestamp replay must be rejected with 401 even with valid signature.
	staleTS := strconv.FormatInt(nowSec-600, 10)
	staleReq := httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(body))
	staleReq.Header.Set("X-Lark-Request-Timestamp", staleTS)
	staleReq.Header.Set("X-Lark-Request-Nonce", nonce)
	staleReq.Header.Set("X-Lark-Signature", ComputeSignature(staleTS, nonce, cfg.FeishuEncryptKey, body))
	staleRec := httptest.NewRecorder()
	h.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("stale timestamp status = %d, want 401", staleRec.Code)
	}

	// Missing nonce must be rejected with 401.
	noNonceReq := httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(body))
	noNonceReq.Header.Set("X-Lark-Request-Timestamp", ts)
	noNonceReq.Header.Set("X-Lark-Signature", ComputeSignature(ts, "", cfg.FeishuEncryptKey, body))
	noNonceRec := httptest.NewRecorder()
	h.ServeHTTP(noNonceRec, noNonceReq)
	if noNonceRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing nonce status = %d, want 401", noNonceRec.Code)
	}

	// Oversized request body (> 1 MiB) must be rejected with 413.
	hugeBody := bytes.Repeat([]byte("a"), maxWebhookBodyBytes+64)
	hugeReq := httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(hugeBody))
	hugeRec := httptest.NewRecorder()
	h.ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", hugeRec.Code)
	}
}

func TestFeishuEncryptedNonChallengeRequiresSignature(t *testing.T) {
	cfg := newTestConfig()
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(1, 4, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() { _ = pool.Shutdown(context.Background()) }()

	h := NewHandler(cfg, cache, pool, &fakeDify{}, &fakeN8n{}, &fakeMessenger{},
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	iv := []byte("0123456789abcdef")

	// Encrypted url_verification without X-Lark-Signature is allowed per Feishu spec (token still checked).
	chalPlain := []byte(`{"type":"url_verification","token":"verify-token-123","challenge":"enc-chal"}`)
	chalCipher, err := EncryptEvent(cfg.FeishuEncryptKey, chalPlain, iv)
	if err != nil {
		t.Fatal(err)
	}
	chalBody, _ := json.Marshal(map[string]string{"encrypt": chalCipher})
	chalRec := httptest.NewRecorder()
	h.ServeHTTP(chalRec, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(chalBody)))
	if chalRec.Code != http.StatusOK {
		t.Fatalf("encrypted url_verification status = %d, want 200; body=%s", chalRec.Code, chalRec.Body.String())
	}

	// Encrypted regular message WITHOUT X-Lark-Signature must be rejected with 401.
	msgPlain := []byte(`{
		"schema":"2.0",
		"header":{"event_id":"evt_nosig","event_type":"im.message.receive_v1","token":"verify-token-123"},
		"event":{"sender":{"sender_type":"user","sender_id":{"open_id":"ou_1"}},"message":{"message_id":"om_1","chat_id":"oc_1","message_type":"text","content":"{\"text\":\"hi\"}"}}
	}`)
	msgCipher, err := EncryptEvent(cfg.FeishuEncryptKey, msgPlain, iv)
	if err != nil {
		t.Fatal(err)
	}
	msgBody, _ := json.Marshal(map[string]string{"encrypt": msgCipher})
	msgRec := httptest.NewRecorder()
	h.ServeHTTP(msgRec, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(msgBody)))
	if msgRec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned encrypted event status = %d, want 401", msgRec.Code)
	}
}

func TestFeishuEncryptedMessageAsyncFlowAndDedup(t *testing.T) {
	cfg := newTestConfig()
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() { _ = pool.Shutdown(context.Background()) }()

	df := &fakeDify{resp: &dify.ChatResponse{Answer: "报销单请在周五前提交。"}}
	n8 := &fakeN8n{}
	msgr := &fakeMessenger{done: make(chan struct{}, 2)}

	const nowSec = int64(1730000010)
	h := NewHandler(cfg, cache, pool, df, n8, msgr,
		slog.New(slog.NewTextHandler(io.Discard, nil)), WithClock(fixedClock(nowSec)))

	plainEvent := []byte(`{
		"schema": "2.0",
		"header": {
			"event_id": "evt_feishu_001",
			"event_type": "im.message.receive_v1",
			"token": "verify-token-123"
		},
		"event": {
			"sender": {"sender_type": "user", "sender_id": {"open_id": "ou_user1"}},
			"message": {
				"message_id": "om_msg_1",
				"chat_id": "oc_chat_1",
				"message_type": "text",
				"content": "{\"text\":\"@_user_1 差旅报销截止时间？\"}"
			}
		}
	}`)

	iv := []byte("0123456789abcdef")
	cipherStr, err := EncryptEvent(cfg.FeishuEncryptKey, plainEvent, iv)
	if err != nil {
		t.Fatalf("EncryptEvent error: %v", err)
	}
	rawBody, _ := json.Marshal(map[string]string{"encrypt": cipherStr})

	sendOnce := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(rawBody))
		ts, nonce := strconv.FormatInt(nowSec, 10), "nonce-abc"
		req.Header.Set("X-Lark-Request-Timestamp", ts)
		req.Header.Set("X-Lark-Request-Nonce", nonce)
		req.Header.Set("X-Lark-Signature", ComputeSignature(ts, nonce, cfg.FeishuEncryptKey, rawBody))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// First delivery: accepted immediately.
	rec1 := sendOnce()
	if rec1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200; body=%s", rec1.Code, rec1.Body.String())
	}
	// Retry delivery with identical event_id: ignored by dedup.
	rec2 := sendOnce()
	if rec2.Code != http.StatusOK {
		t.Fatalf("duplicate status = %d, want 200", rec2.Code)
	}

	select {
	case <-msgr.done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async feishu reply")
	}

	_ = pool.Shutdown(context.Background())

	df.mu.Lock()
	if len(df.calls) != 1 {
		t.Fatalf("dify calls = %d, want 1 (dedup must block retry)", len(df.calls))
	}
	if df.calls[0].Query != "差旅报销截止时间？" {
		t.Fatalf("stripped query = %q, want 差旅报销截止时间？", df.calls[0].Query)
	}
	df.mu.Unlock()

	msgr.mu.Lock()
	if len(msgr.replies) != 1 || msgr.replies[0] != "om_msg_1:报销单请在周五前提交。" {
		t.Fatalf("unexpected replies: %v", msgr.replies)
	}
	msgr.mu.Unlock()
}

func TestFeishuBackpressureRollsBackDedupAndShutdownSkipsEscalation(t *testing.T) {
	cfg := newTestConfig()
	cfg.FeishuEncryptKey = ""
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()

	// Pool with 1 worker and 1 queue slot, occupied by a blocked job.
	pool := bridge.NewPool(1, 1, slog.New(slog.NewTextHandler(io.Discard, nil)))
	started := make(chan struct{})
	release := make(chan struct{})
	pool.Submit(func(ctx context.Context) {
		close(started)
		<-release
	})
	<-started
	pool.Submit(func(ctx context.Context) {}) // fills the 1-slot queue

	df := &fakeDify{delay: 5 * time.Second}
	n8 := &fakeN8n{}
	msgr := &fakeMessenger{}
	h := NewHandler(cfg, cache, pool, df, n8, msgr, slog.New(slog.NewTextHandler(io.Discard, nil)))

	body := []byte(`{
		"schema":"2.0",
		"header":{"event_id":"evt_bp","event_type":"im.message.receive_v1","token":"verify-token-123"},
		"event":{"sender":{"sender_type":"user","sender_id":{"open_id":"ou_bp"}},"message":{"message_id":"om_bp","chat_id":"oc_bp","message_type":"text","content":"{\"text\":\"你好\"}"}}
	}`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(body)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("overloaded status = %d, want 503", rec.Code)
	}
	// Dedup key must have been rolled back so retry succeeds once queue frees.
	close(release)
	deadline := time.Now().Add(time.Second)
	for (pool.InFlight() > 0 || pool.Queued() > 0) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	recRetry := httptest.NewRecorder()
	h.ServeHTTP(recRetry, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(body)))
	if recRetry.Code != http.StatusOK {
		t.Fatalf("retry after backpressure status = %d, want 200", recRetry.Code)
	}

	// Cancel shutdown while dify.Chat is in-flight: must NOT trigger spurious n8n escalation.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_ = pool.Shutdown(ctx)

	n8.mu.Lock()
	if len(n8.events) != 0 {
		t.Fatalf("expected 0 n8n escalations on shutdown cancel, got %+v", n8.events)
	}
	n8.mu.Unlock()
}

func TestFeishuEscalationOnKeywordAndDifyError(t *testing.T) {
	cfg := newTestConfig()
	cfg.FeishuEncryptKey = "" // plaintext mode with token check
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))

	df := &fakeDify{err: errors.New("upstream llm timeout")}
	n8 := &fakeN8n{done: make(chan struct{}, 2)}
	msgr := &fakeMessenger{done: make(chan struct{}, 2)}

	h := NewHandler(cfg, cache, pool, df, n8, msgr, slog.New(slog.NewTextHandler(io.Discard, nil)))

	postMsg := func(eventID, text string) {
		body, _ := json.Marshal(map[string]any{
			"schema": "2.0",
			"header": map[string]string{
				"event_id":   eventID,
				"event_type": "im.message.receive_v1",
				"token":      cfg.FeishuVerificationToken,
			},
			"event": map[string]any{
				"sender": map[string]any{
					"sender_type": "user",
					"sender_id":   map[string]string{"open_id": "ou_2"},
				},
				"message": map[string]string{
					"message_id":   "om_" + eventID,
					"chat_id":      "oc_2",
					"message_type": "text",
					"content":      `{"text":"` + text + `"}`,
				},
			},
		})
		req := httptest.NewRequest(http.MethodPost, "/webhooks/feishu", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	}

	// Case 1: keyword escalation (bypasses Dify).
	postMsg("evt_kw", "麻烦帮我转人工")
	// Case 2: Dify error fallback escalation.
	postMsg("evt_err", "查一下发票状态")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := pool.Shutdown(ctx); err != nil {
		t.Fatalf("pool shutdown error: %v", err)
	}

	n8.mu.Lock()
	if len(n8.events) != 2 {
		t.Fatalf("expected 2 n8n escalations, got %d: %+v", len(n8.events), n8.events)
	}
	reasons := map[string]bool{}
	for _, ev := range n8.events {
		reasons[ev.Reason] = true
	}
	n8.mu.Unlock()
	if !reasons["keyword_match"] || !reasons["dify_error"] {
		t.Fatalf("expected both keyword_match and dify_error reasons, got %v", reasons)
	}
}

func TestFeishuMalformedJSONAndNilGuards(t *testing.T) {
	if got := parseFeishuText(`{"text": 123`); got != "" {
		t.Fatalf("broken JSON content should be rejected, got %q", got)
	}

	// Nil / unconfigured credentials must fail closed with 503 Service Unavailable.
	hNil := NewHandler(nil, nil, nil, nil, nil, nil, nil)
	recNil := httptest.NewRecorder()
	hNil.ServeHTTP(recNil, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", strings.NewReader(`{"type":"url_verification","challenge":"c"}`)))
	if recNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured feishu handler status = %d, want 503", recNil.Code)
	}

	// Whitespace-only credentials must also fail closed with 503.
	emptyCfg, _ := config.Load(nil, nil)
	emptyCfg.FeishuEncryptKey = "   "
	emptyCfg.FeishuVerificationToken = "\t"
	hEmpty := NewHandler(emptyCfg, nil, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	recEmpty := httptest.NewRecorder()
	hEmpty.ServeHTTP(recEmpty, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", strings.NewReader(`{"type":"url_verification","challenge":"c"}`)))
	if recEmpty.Code != http.StatusServiceUnavailable {
		t.Fatalf("whitespace-only credentials status = %d, want 503", recEmpty.Code)
	}

	// Configured handler rejects malformed JSON with 400.
	cfg := newTestConfig()
	cfg.FeishuEncryptKey = ""
	h := NewHandler(cfg, nil, nil, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/feishu", strings.NewReader("{bad")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed json status = %d, want 400", rec.Code)
	}
}

func TestFeishuAPIClientTokenCacheAndStrictDecode(t *testing.T) {
	var tokenCalls atomic.Int32
	var replyCalls atomic.Int32
	var returnHTML atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			tokenCalls.Add(1)
			time.Sleep(15 * time.Millisecond)
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-cached-token","expire":7200}`))
		case "/open-apis/im/v1/messages/om_99/reply":
			if r.Header.Get("Authorization") != "Bearer t-cached-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			replyCalls.Add(1)
			if returnHTML.Load() {
				_, _ = w.Write([]byte(`<html>gateway error</html>`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"msg":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewAPIClient(srv.URL, "cli_id", "cli_sec", srv.Client())

	// Concurrent burst should only trigger 1 token fetch.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := client.ReplyText(context.Background(), "om_99", "oc_1", "hello"); err != nil {
				t.Errorf("concurrent ReplyText error: %v", err)
			}
		}()
	}
	wg.Wait()

	if tokenCalls.Load() != 1 {
		t.Fatalf("tokenCalls = %d, want 1 (token refresh must be serialized and cached)", tokenCalls.Load())
	}
	if replyCalls.Load() != 4 {
		t.Fatalf("replyCalls = %d, want 4", replyCalls.Load())
	}

	// Non-JSON 200 response must return an error instead of silently succeeding.
	returnHTML.Store(true)
	if err := client.ReplyText(context.Background(), "om_99", "oc_1", "hello"); err == nil {
		t.Fatal("expected error on non-JSON 200 response")
	}
}
