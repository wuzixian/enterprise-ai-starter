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

func TestFeishuURLVerificationAndSecurity(t *testing.T) {
	cfg := newTestConfig()
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer pool.Shutdown(context.Background())

	h := NewHandler(cfg, cache, pool, &fakeDify{}, &fakeN8n{}, &fakeMessenger{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	body := []byte(`{"type":"url_verification","token":"verify-token-123","challenge":"chal-xyz"}`)
	ts, nonce := "1730000001", "nonce-1"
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
}

func TestFeishuEncryptedMessageAsyncFlowAndDedup(t *testing.T) {
	cfg := newTestConfig()
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer pool.Shutdown(context.Background())

	df := &fakeDify{resp: &dify.ChatResponse{Answer: "报销单请在周五前提交。"}}
	n8 := &fakeN8n{}
	msgr := &fakeMessenger{done: make(chan struct{}, 2)}

	h := NewHandler(cfg, cache, pool, df, n8, msgr, slog.New(slog.NewTextHandler(io.Discard, nil)))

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
		ts, nonce := "1730000010", "nonce-abc"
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

	// Drain pool to make sure no second job runs.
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

func TestFeishuAPIClientTokenCacheAndReply(t *testing.T) {
	var tokenCalls atomic.Int32
	var replyCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			tokenCalls.Add(1)
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-cached-token","expire":7200}`))
		case "/open-apis/im/v1/messages/om_99/reply":
			if r.Header.Get("Authorization") != "Bearer t-cached-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			replyCalls.Add(1)
			_, _ = w.Write([]byte(`{"code":0,"msg":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewAPIClient(srv.URL, "cli_id", "cli_sec", srv.Client())
	if err := client.ReplyText(context.Background(), "om_99", "oc_1", "hello 1"); err != nil {
		t.Fatalf("first ReplyText error: %v", err)
	}
	if err := client.ReplyText(context.Background(), "om_99", "oc_1", "hello 2"); err != nil {
		t.Fatalf("second ReplyText error: %v", err)
	}

	if tokenCalls.Load() != 1 {
		t.Fatalf("tokenCalls = %d, want 1 (token should be cached)", tokenCalls.Load())
	}
	if replyCalls.Load() != 2 {
		t.Fatalf("replyCalls = %d, want 2", replyCalls.Load())
	}
}
