package wecom

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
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

func testEncodingAESKey() string {
	// 32 deterministic bytes -> 44 base64 chars with trailing '=' -> strip '=' to get 43 chars.
	raw := []byte("0123456789abcdef0123456789abcdef")
	return strings.TrimRight(base64.StdEncoding.EncodeToString(raw), "=")
}

func TestWeComCryptoRoundTripAndValidation(t *testing.T) {
	const corpID = "ww_demo_corp_01"
	aesKey := testEncodingAESKey()

	c, err := NewCipher(corpID, aesKey)
	if err != nil {
		t.Fatalf("NewCipher() error: %v", err)
	}

	plain := []byte("<xml><Content><![CDATA[你好，企微加密测试 123]]></Content></xml>")
	enc, err := c.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt() error: %v", err)
	}

	dec, err := c.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt() error: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("decrypted = %q, want %q", dec, plain)
	}

	// Wrong CorpID must fail verification.
	otherCorp, _ := NewCipher("ww_other_corp", aesKey)
	if _, err := otherCorp.Decrypt(enc); err == nil {
		t.Fatal("expected corp_id mismatch error")
	}

	// Signature verification.
	sig := ComputeSignature("tok", "1730000000", "nonce9", enc)
	if !VerifySignature("tok", "1730000000", "nonce9", enc, sig) {
		t.Fatal("VerifySignature should pass")
	}
	if VerifySignature("wrong-tok", "1730000000", "nonce9", enc, sig) {
		t.Fatal("VerifySignature should fail with wrong token")
	}
}

type mockDify struct {
	mu    sync.Mutex
	calls int
	resp  *dify.ChatResponse
	err   error
}

func (m *mockDify) Chat(ctx context.Context, req dify.ChatRequest) (*dify.ChatResponse, error) {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	return m.resp, nil
}

type mockN8n struct {
	mu     sync.Mutex
	events []n8n.EscalationEvent
}

func (m *mockN8n) Trigger(ctx context.Context, ev n8n.EscalationEvent) error {
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
	return nil
}

type mockWeComMessenger struct {
	mu   sync.Mutex
	sent []string
}

func (m *mockWeComMessenger) SendText(ctx context.Context, userID, text string) error {
	m.mu.Lock()
	m.sent = append(m.sent, userID+":"+text)
	m.mu.Unlock()
	return nil
}

func TestWeComURLVerifyAndPostCallbackFlow(t *testing.T) {
	cfg, _ := config.Load(nil, nil)
	cfg.WeComCorpID = "ww_corp_test"
	cfg.WeComAgentID = 1000008
	cfg.WeComToken = "wecom-verify-token"
	cfg.WeComEncodingAESKey = testEncodingAESKey()

	cipher, err := NewCipher(cfg.WeComCorpID, cfg.WeComEncodingAESKey)
	if err != nil {
		t.Fatal(err)
	}

	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))

	df := &mockDify{resp: &dify.ChatResponse{Answer: "年假按工龄计算，入职满一年享5天。"}}
	n8 := &mockN8n{}
	msgr := &mockWeComMessenger{}

	h, err := NewHandler(cfg, cache, pool, df, n8, msgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewHandler error: %v", err)
	}

	// 1. GET URL verification challenge.
	encEcho, err := cipher.Encrypt([]byte("echo-challenge-888"))
	if err != nil {
		t.Fatal(err)
	}
	ts, nonce := "1730000100", "n12345"
	echoSig := ComputeSignature(cfg.WeComToken, ts, nonce, encEcho)
	q := url.Values{
		"msg_signature": {echoSig},
		"timestamp":     {ts},
		"nonce":         {nonce},
		"echostr":       {encEcho},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/webhooks/wecom?"+q.Encode(), nil)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || getRec.Body.String() != "echo-challenge-888" {
		t.Fatalf("GET verify got status=%d body=%q, want 200 echo-challenge-888", getRec.Code, getRec.Body.String())
	}

	// 2. POST encrypted text callback + duplicate retry.
	innerXML := `<xml>
		<ToUserName><![CDATA[ww_corp_test]]></ToUserName>
		<FromUserName><![CDATA[zhangsan]]></FromUserName>
		<CreateTime>1730000123</CreateTime>
		<MsgType><![CDATA[text]]></MsgType>
		<Content><![CDATA[年假怎么算？]]></Content>
		<MsgId>9988776655</MsgId>
		<AgentID>1000008</AgentID>
	</xml>`
	encMsg, err := cipher.Encrypt([]byte(innerXML))
	if err != nil {
		t.Fatal(err)
	}
	outerBytes, _ := xml.Marshal(encryptedXML{
		ToUserName: cfg.WeComCorpID,
		Encrypt:    encMsg,
		AgentID:    "1000008",
	})
	postSig := ComputeSignature(cfg.WeComToken, ts, nonce, encMsg)
	pq := url.Values{
		"msg_signature": {postSig},
		"timestamp":     {ts},
		"nonce":         {nonce},
	}

	for attempt := 0; attempt < 2; attempt++ {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/wecom?"+pq.Encode(), bytes.NewReader(outerBytes))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "success" {
			t.Fatalf("POST attempt %d got status=%d body=%q", attempt, rec.Code, rec.Body.String())
		}
	}

	// 3. POST escalation keyword callback.
	escXML := `<xml>
		<ToUserName><![CDATA[ww_corp_test]]></ToUserName>
		<FromUserName><![CDATA[lisi]]></FromUserName>
		<CreateTime>1730000124</CreateTime>
		<MsgType><![CDATA[text]]></MsgType>
		<Content><![CDATA[我要投诉并转人工]]></Content>
		<MsgId>9988776656</MsgId>
		<AgentID>1000008</AgentID>
	</xml>`
	encEsc, _ := cipher.Encrypt([]byte(escXML))
	escOuter, _ := xml.Marshal(encryptedXML{ToUserName: cfg.WeComCorpID, Encrypt: encEsc})
	escQ := url.Values{
		"msg_signature": {ComputeSignature(cfg.WeComToken, ts, nonce, encEsc)},
		"timestamp":     {ts},
		"nonce":         {nonce},
	}
	escReq := httptest.NewRequest(http.MethodPost, "/webhooks/wecom?"+escQ.Encode(), bytes.NewReader(escOuter))
	escRec := httptest.NewRecorder()
	h.ServeHTTP(escRec, escReq)
	if escRec.Code != http.StatusOK {
		t.Fatalf("escalation POST status=%d, want 200", escRec.Code)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := pool.Shutdown(ctx); err != nil {
		t.Fatalf("pool shutdown: %v", err)
	}

	df.mu.Lock()
	if df.calls != 1 {
		t.Fatalf("dify calls = %d, want 1 (dedup + keyword bypass)", df.calls)
	}
	df.mu.Unlock()

	n8.mu.Lock()
	if len(n8.events) != 1 || n8.events[0].Channel != "wecom" || n8.events[0].Reason != "keyword_match" {
		t.Fatalf("unexpected n8n events: %+v", n8.events)
	}
	n8.mu.Unlock()

	msgr.mu.Lock()
	if len(msgr.sent) != 2 {
		t.Fatalf("expected 2 wecom replies, got %v", msgr.sent)
	}
	msgr.mu.Unlock()
}

func TestWeComDifyErrorEscalationAndAPIClient(t *testing.T) {
	var tokenCalls atomic.Int32
	var sendCalls atomic.Int32

	wecomAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			tokenCalls.Add(1)
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok","access_token":"wc-tok","expires_in":7200}`))
		case "/cgi-bin/message/send":
			if r.URL.Query().Get("access_token") != "wc-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			sendCalls.Add(1)
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer wecomAPI.Close()

	cfg, _ := config.Load(nil, nil)
	cfg.WeComBaseURL = wecomAPI.URL
	cfg.WeComCorpID = "ww_corp_err"
	cfg.WeComAgentID = 1000009
	cfg.WeComSecret = "wc-secret"
	cfg.WeComToken = "wc-tok"
	cfg.WeComEncodingAESKey = testEncodingAESKey()

	cipher, _ := NewCipher(cfg.WeComCorpID, cfg.WeComEncodingAESKey)
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))

	df := &mockDify{err: errors.New("dify 502 bad gateway")}
	n8 := &mockN8n{}
	apiClient := NewAPIClient(cfg.WeComBaseURL, cfg.WeComCorpID, cfg.WeComSecret, cfg.WeComAgentID, wecomAPI.Client())

	h, err := NewHandler(cfg, cache, pool, df, n8, apiClient, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	innerXML := `<xml><ToUserName>ww_corp_err</ToUserName><FromUserName>wangwu</FromUserName><CreateTime>1730000200</CreateTime><MsgType>text</MsgType><Content>查询合同审批</Content><MsgId>556677</MsgId></xml>`
	enc, _ := cipher.Encrypt([]byte(innerXML))
	outer, _ := xml.Marshal(encryptedXML{ToUserName: cfg.WeComCorpID, Encrypt: enc})
	ts, nonce := "1730000200", "abc"
	q := url.Values{
		"msg_signature": {ComputeSignature(cfg.WeComToken, ts, nonce, enc)},
		"timestamp":     {ts},
		"nonce":         {nonce},
	}

	req := httptest.NewRequest(http.MethodPost, "/webhooks/wecom?"+q.Encode(), bytes.NewReader(outer))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}

	if err := pool.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	if tokenCalls.Load() != 1 || sendCalls.Load() != 1 {
		t.Fatalf("tokenCalls=%d sendCalls=%d, want 1 and 1", tokenCalls.Load(), sendCalls.Load())
	}
	n8.mu.Lock()
	if len(n8.events) != 1 || n8.events[0].Reason != "dify_error" {
		t.Fatalf("expected dify_error escalation, got %+v", n8.events)
	}
	n8.mu.Unlock()
}
