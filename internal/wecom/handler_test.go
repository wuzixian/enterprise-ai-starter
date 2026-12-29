package wecom

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/wuzixian/enterprise-ai-starter/internal/secutil"
)

func testEncodingAESKey() string {
	// 32 deterministic bytes -> 44 base64 chars with trailing '=' -> strip '=' to get 43 chars.
	raw := []byte("0123456789abcdef0123456789abcdef")
	return strings.TrimRight(base64.StdEncoding.EncodeToString(raw), "=")
}

func fixedClock(unixSec int64) func() time.Time {
	return func() time.Time { return time.Unix(unixSec, 0) }
}

func TestWeComCryptoRoundTripAndSecurityBoundaries(t *testing.T) {
	const corpID = "ww_demo_corp_01"
	aesKey := testEncodingAESKey()

	// Empty CorpID must be rejected.
	if _, err := NewCipher("", aesKey); err == nil {
		t.Fatal("expected error for empty corpID")
	}
	// Whitespace inside AES key must be rejected.
	if _, err := NewCipher(corpID, strings.Repeat("a", 42)+"\n"); err == nil {
		t.Fatal("expected error for AES key containing newline")
	}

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

	// Wrong CorpID must fail verification without leaking raw CorpID.
	otherCorp, _ := NewCipher("ww_other_corp", aesKey)
	if _, err := otherCorp.Decrypt(enc); err == nil {
		t.Fatal("expected corp_id mismatch error")
	}

	// Truncated / misaligned ciphertext must fail cleanly.
	if _, err := c.Decrypt(base64.StdEncoding.EncodeToString(make([]byte, 16))); err == nil {
		t.Fatal("expected error on <32 byte ciphertext")
	}

	// Tampered padding / ciphertext must fail cleanly.
	rawCT, _ := base64.StdEncoding.DecodeString(enc)
	rawCT[len(rawCT)-1] ^= 0xff
	if _, err := c.Decrypt(base64.StdEncoding.EncodeToString(rawCT)); err == nil {
		t.Fatal("expected error on tampered ciphertext padding")
	}

	// Crafted huge embedded msgLen (0xffffffff) must fail without panic or overflow.
	crafted := make([]byte, 20)
	binary.BigEndian.PutUint32(crafted[16:20], 0xffffffff)
	padded, _ := secutil.PKCS7Pad(crafted, pkcs7BlockSize)
	blk, _ := aes.NewCipher(c.aesKey)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, c.aesKey[:aes.BlockSize]).CryptBlocks(ct, padded)
	if _, err := c.Decrypt(base64.StdEncoding.EncodeToString(ct)); err == nil {
		t.Fatal("expected error on crafted oversized embedded msgLen")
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
	delay time.Duration
}

func (m *mockDify) Chat(ctx context.Context, req dify.ChatRequest) (*dify.ChatResponse, error) {
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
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

	ciph, err := NewCipher(cfg.WeComCorpID, cfg.WeComEncodingAESKey)
	if err != nil {
		t.Fatal(err)
	}

	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))

	df := &mockDify{resp: &dify.ChatResponse{Answer: "年假按工龄计算，入职满一年享5天。"}}
	n8 := &mockN8n{}
	msgr := &mockWeComMessenger{}

	const nowSec = int64(1730000100)
	h, err := NewHandler(cfg, cache, pool, df, n8, msgr,
		slog.New(slog.NewTextHandler(io.Discard, nil)), WithClock(fixedClock(nowSec)))
	if err != nil {
		t.Fatalf("NewHandler error: %v", err)
	}

	// 1. GET URL verification challenge.
	encEcho, err := ciph.Encrypt([]byte("echo-challenge-888"))
	if err != nil {
		t.Fatal(err)
	}
	ts, nonce := strconv.FormatInt(nowSec, 10), "n12345"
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

	// 1b. Stale timestamp replay on GET verify must return 401.
	staleTS := strconv.FormatInt(nowSec-600, 10)
	staleQ := url.Values{
		"msg_signature": {ComputeSignature(cfg.WeComToken, staleTS, nonce, encEcho)},
		"timestamp":     {staleTS},
		"nonce":         {nonce},
		"echostr":       {encEcho},
	}
	staleRec := httptest.NewRecorder()
	h.ServeHTTP(staleRec, httptest.NewRequest(http.MethodGet, "/webhooks/wecom?"+staleQ.Encode(), nil))
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("stale GET verify status = %d, want 401", staleRec.Code)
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
	encMsg, err := ciph.Encrypt([]byte(innerXML))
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
	encEsc, _ := ciph.Encrypt([]byte(escXML))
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

func TestWeComXMLHardeningAndOversizedBody(t *testing.T) {
	cfg, _ := config.Load(nil, nil)
	cfg.WeComCorpID = "ww_xml"
	cfg.WeComToken = "tok"
	cfg.WeComEncodingAESKey = testEncodingAESKey()

	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(1, 4, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() { _ = pool.Shutdown(context.Background()) }()

	const nowSec = int64(1730000300)
	h, err := NewHandler(cfg, cache, pool, &mockDify{}, &mockN8n{}, &mockWeComMessenger{},
		slog.New(slog.NewTextHandler(io.Discard, nil)), WithClock(fixedClock(nowSec)))
	if err != nil {
		t.Fatal(err)
	}

	ts := strconv.FormatInt(nowSec, 10)
	q := url.Values{"msg_signature": {"sig"}, "timestamp": {ts}, "nonce": {"n"}}

	// 1. DOCTYPE / ENTITY injection (both with entity reference and pure DOCTYPE) must be rejected with 400.
	xxeXML := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><xml><Encrypt>&xxe;</Encrypt></xml>`
	recXXE := httptest.NewRecorder()
	h.ServeHTTP(recXXE, httptest.NewRequest(http.MethodPost, "/webhooks/wecom?"+q.Encode(), strings.NewReader(xxeXML)))
	if recXXE.Code != http.StatusBadRequest {
		t.Fatalf("XXE/DOCTYPE status = %d, want 400", recXXE.Code)
	}
	var dst encryptedXML
	if err := decodeSafeXML([]byte(`<!DOCTYPE foo><xml><Encrypt>abc</Encrypt></xml>`), &dst); err == nil {
		t.Fatal("expected error for XML containing DOCTYPE directive")
	}

	// 2. Oversized body (> 1 MiB) must be rejected with 413.
	hugeBody := bytes.Repeat([]byte("A"), maxCallbackBodyBytes+64)
	recHuge := httptest.NewRecorder()
	h.ServeHTTP(recHuge, httptest.NewRequest(http.MethodPost, "/webhooks/wecom?"+q.Encode(), bytes.NewReader(hugeBody)))
	if recHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", recHuge.Code)
	}

	// 3. Trailing XML elements must be rejected.
	if err := decodeSafeXML([]byte(`<xml><Encrypt>abc</Encrypt></xml><extra/>`), &dst); err == nil {
		t.Fatal("expected error for trailing XML element")
	}
}

func TestWeComDifyErrorEscalationAndAPIClientSecretScrubbing(t *testing.T) {
	var tokenCalls atomic.Int32
	var sendCalls atomic.Int32
	var returnHTML atomic.Bool

	wecomAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			tokenCalls.Add(1)
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok","access_token":"wc-tok-secret","expires_in":7200}`))
		case "/cgi-bin/message/send":
			if r.URL.Query().Get("access_token") != "wc-tok-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			sendCalls.Add(1)
			if returnHTML.Load() {
				_, _ = w.Write([]byte(`<html>proxy error</html>`))
				return
			}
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
	cfg.WeComSecret = "SUPER_SECRET_WECOM_CORPSECRET"
	cfg.WeComToken = "wc-tok"
	cfg.WeComEncodingAESKey = testEncodingAESKey()

	ciph, _ := NewCipher(cfg.WeComCorpID, cfg.WeComEncodingAESKey)
	cache := dedup.New(time.Minute, 100, dedup.WithCleanupInterval(0))
	defer cache.Close()
	pool := bridge.NewPool(2, 8, slog.New(slog.NewTextHandler(io.Discard, nil)))

	df := &mockDify{err: errors.New("dify 502 bad gateway")}
	n8 := &mockN8n{}
	apiClient := NewAPIClient(cfg.WeComBaseURL, cfg.WeComCorpID, cfg.WeComSecret, cfg.WeComAgentID, wecomAPI.Client())

	const nowSec = int64(1730000200)
	h, err := NewHandler(cfg, cache, pool, df, n8, apiClient,
		slog.New(slog.NewTextHandler(io.Discard, nil)), WithClock(fixedClock(nowSec)))
	if err != nil {
		t.Fatal(err)
	}

	innerXML := `<xml><ToUserName>ww_corp_err</ToUserName><FromUserName>wangwu</FromUserName><CreateTime>1730000200</CreateTime><MsgType>text</MsgType><Content>查询合同审批</Content><MsgId>556677</MsgId></xml>`
	enc, _ := ciph.Encrypt([]byte(innerXML))
	outer, _ := xml.Marshal(encryptedXML{ToUserName: cfg.WeComCorpID, Encrypt: enc})
	ts, nonce := strconv.FormatInt(nowSec, 10), "abc"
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

	// Non-JSON 200 response from WeCom must fail (no silent success).
	returnHTML.Store(true)
	if err := apiClient.SendText(context.Background(), "wangwu", "hello"); err == nil {
		t.Fatal("expected error on non-JSON 200 response")
	}

	// Transport error during gettoken must scrub corpsecret from *url.Error.
	deadClient := NewAPIClient("http://127.0.0.1:1", "ww_corp_err", "SUPER_SECRET_WECOM_CORPSECRET", 1000009, &http.Client{Timeout: 40 * time.Millisecond})
	err = deadClient.SendText(context.Background(), "wangwu", "hello")
	if err == nil {
		t.Fatal("expected transport error from unreachable WeCom API")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_WECOM_CORPSECRET") {
		t.Fatalf("WeCom corpsecret leaked into error: %v", err)
	}
}
