package feishu

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/config"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
	"github.com/wuzixian/enterprise-ai-starter/internal/dify"
	"github.com/wuzixian/enterprise-ai-starter/internal/n8n"
)

const (
	maxWebhookBodyBytes = 1 << 20 // 1 MiB
	maxAPIResponseBytes = 512 << 10
	defaultAPITimeout   = 10 * time.Second

	escalationReplyText = "已为您转接人工支持并生成工单，值班同事将尽快跟进。"
	fallbackReplyText   = "智能助手暂时无法响应，已自动记录工单并通知人工客服为您跟进。"
)

var mentionPlaceholderRe = regexp.MustCompile(`@_user_\d+`)

// DifyClient defines the subset of Dify API needed by the Feishu handler.
type DifyClient interface {
	Chat(ctx context.Context, req dify.ChatRequest) (*dify.ChatResponse, error)
}

// EscalationClient defines the subset of n8n client needed by the Feishu handler.
type EscalationClient interface {
	Trigger(ctx context.Context, event n8n.EscalationEvent) error
}

// Messenger delivers text replies back to Feishu.
type Messenger interface {
	ReplyText(ctx context.Context, messageID, chatID, text string) error
}

// Handler processes Feishu event subscription webhooks asynchronously.
type Handler struct {
	cfg       *config.Config
	dedup     *dedup.Cache
	pool      *bridge.Pool
	dify      DifyClient
	n8n       EscalationClient
	messenger Messenger
	logger    *slog.Logger
}

// NewHandler constructs a Feishu webhook Handler.
func NewHandler(
	cfg *config.Config,
	cache *dedup.Cache,
	pool *bridge.Pool,
	difyClient DifyClient,
	n8nClient EscalationClient,
	messenger Messenger,
	logger *slog.Logger,
) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	if messenger == nil {
		messenger = NewAPIClient(cfg.FeishuBaseURL, cfg.FeishuAppID, cfg.FeishuAppSecret, nil)
	}
	return &Handler{
		cfg:       cfg,
		dedup:     cache,
		pool:      pool,
		dify:      difyClient,
		n8n:       n8nClient,
		messenger: messenger,
		logger:    logger,
	}
}

type encryptedEnvelope struct {
	Encrypt string `json:"encrypt"`
}

type eventEnvelope struct {
	Schema    string       `json:"schema"`
	Type      string       `json:"type"`
	Challenge string       `json:"challenge"`
	Token     string       `json:"token"`
	Header    *eventHeader `json:"header"`
	Event     *eventBody   `json:"event"`
}

type eventHeader struct {
	EventID   string `json:"event_id"`
	EventType string `json:"event_type"`
	Token     string `json:"token"`
	AppID     string `json:"app_id"`
}

type eventBody struct {
	Sender  eventSender  `json:"sender"`
	Message eventMessage `json:"message"`
}

type eventSender struct {
	SenderID struct {
		OpenID  string `json:"open_id"`
		UserID  string `json:"user_id"`
		UnionID string `json:"union_id"`
	} `json:"sender_id"`
	SenderType string `json:"sender_type"`
}

type eventMessage struct {
	MessageID   string `json:"message_id"`
	ChatID      string `json:"chat_id"`
	ChatType    string `json:"chat_type"`
	MessageType string `json:"message_type"`
	Content     string `json:"content"`
}

type textContent struct {
	Text string `json:"text"`
}

// ServeHTTP handles POST /webhooks/feishu callbacks.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "msg": "method not allowed"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "invalid request body"})
		return
	}

	var enc encryptedEnvelope
	_ = json.Unmarshal(rawBody, &enc)

	// Verify signature when EncryptKey is configured.
	if h.cfg.FeishuEncryptKey != "" {
		sig := strings.TrimSpace(r.Header.Get("X-Lark-Signature"))
		ts := strings.TrimSpace(r.Header.Get("X-Lark-Request-Timestamp"))
		nonce := strings.TrimSpace(r.Header.Get("X-Lark-Request-Nonce"))
		if sig != "" {
			if !VerifySignature(ts, nonce, h.cfg.FeishuEncryptKey, rawBody, sig) {
				h.logger.Warn("feishu webhook signature verification failed")
				writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "invalid signature"})
				return
			}
		} else if enc.Encrypt == "" {
			// Neither encrypted envelope nor signature header was supplied while EncryptKey is enforced.
			h.logger.Warn("feishu webhook missing signature header")
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "missing signature"})
			return
		}
	}

	payload := rawBody
	if enc.Encrypt != "" {
		if h.cfg.FeishuEncryptKey == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "encrypt key not configured"})
			return
		}
		decrypted, err := DecryptEvent(h.cfg.FeishuEncryptKey, enc.Encrypt)
		if err != nil {
			h.logger.Warn("feishu event decryption failed", slog.String("error", err.Error()))
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "decryption failed"})
			return
		}
		payload = decrypted
	}

	var env eventEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "malformed json payload"})
		return
	}

	// Verify verification token when configured.
	if h.cfg.FeishuVerificationToken != "" {
		token := env.Token
		if env.Header != nil && env.Header.Token != "" {
			token = env.Header.Token
		}
		if !secureEqual(token, h.cfg.FeishuVerificationToken) {
			h.logger.Warn("feishu verification token mismatch")
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "invalid verification token"})
			return
		}
	}

	// Handle URL verification challenge synchronously.
	if env.Type == "url_verification" {
		writeJSON(w, http.StatusOK, map[string]string{"challenge": env.Challenge})
		return
	}

	if env.Header == nil || env.Event == nil {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "ignored"})
		return
	}
	if env.Header.EventType != "im.message.receive_v1" {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "event type ignored"})
		return
	}
	if env.Event.Sender.SenderType == "app" {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "bot message ignored"})
		return
	}
	if env.Event.Message.MessageType != "text" {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "non-text message ignored"})
		return
	}

	query := parseFeishuText(env.Event.Message.Content)
	if query == "" {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "empty text ignored"})
		return
	}

	eventID := strings.TrimSpace(env.Header.EventID)
	if eventID == "" {
		eventID = strings.TrimSpace(env.Event.Message.MessageID)
	}
	dedupKey := "feishu:" + eventID
	if h.dedup != nil && eventID != "" && h.dedup.SeenOrAdd(dedupKey) {
		h.logger.Info("duplicate feishu event ignored", slog.String("event_id", eventID))
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "duplicate ignored"})
		return
	}

	userID := firstNonEmpty(
		env.Event.Sender.SenderID.OpenID,
		env.Event.Sender.SenderID.UserID,
		env.Event.Sender.SenderID.UnionID,
		"feishu-unknown",
	)
	messageID := env.Event.Message.MessageID
	chatID := env.Event.Message.ChatID

	ok := h.pool.Submit(func(ctx context.Context) {
		h.processMessage(ctx, eventID, userID, messageID, chatID, query)
	})
	if !ok {
		if h.dedup != nil && eventID != "" {
			h.dedup.Delete(dedupKey)
		}
		h.logger.Warn("worker pool queue full or shutting down; rejecting feishu event",
			slog.String("event_id", eventID),
		)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": 503, "msg": "bridge overloaded"})
		return
	}

	// Acknowledge immediately to stay well within Feishu's 3-second callback deadline.
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "accepted"})
}

func (h *Handler) processMessage(ctx context.Context, eventID, userID, messageID, chatID, query string) {
	if kw, matched := h.cfg.MatchEscalationKeyword(query); matched {
		h.logger.Info("feishu message matched escalation keyword",
			slog.String("event_id", eventID),
			slog.String("keyword", kw),
		)
		h.triggerEscalation(ctx, n8n.EscalationEvent{
			EventID:        eventID,
			Channel:        "feishu",
			UserID:         userID,
			ChatID:         chatID,
			Query:          query,
			Reason:         "keyword_match",
			MatchedKeyword: kw,
			Metadata:       map[string]string{"message_id": messageID},
		})
		h.safeReply(ctx, eventID, messageID, chatID, escalationReplyText)
		return
	}

	difyCtx, cancel := context.WithTimeout(ctx, h.cfg.DifyTimeout)
	defer cancel()

	resp, err := h.dify.Chat(difyCtx, dify.ChatRequest{
		Query: query,
		User:  "feishu:" + userID,
		Inputs: map[string]any{
			"channel": "feishu",
			"chat_id": chatID,
		},
	})
	if err != nil {
		h.logger.Error("dify chat failed for feishu message; escalating to n8n",
			slog.String("event_id", eventID),
			slog.String("error", err.Error()),
		)
		h.triggerEscalation(ctx, n8n.EscalationEvent{
			EventID:     eventID,
			Channel:     "feishu",
			UserID:      userID,
			ChatID:      chatID,
			Query:       query,
			Reason:      "dify_error",
			ErrorDetail: err.Error(),
			Metadata:    map[string]string{"message_id": messageID},
		})
		h.safeReply(ctx, eventID, messageID, chatID, fallbackReplyText)
		return
	}

	h.safeReply(ctx, eventID, messageID, chatID, resp.Answer)
}

func (h *Handler) triggerEscalation(ctx context.Context, event n8n.EscalationEvent) {
	if h.n8n == nil {
		return
	}
	n8nCtx, cancel := context.WithTimeout(ctx, h.cfg.N8nTimeout)
	defer cancel()
	if err := h.n8n.Trigger(n8nCtx, event); err != nil && !errors.Is(err, n8n.ErrNotConfigured) {
		h.logger.Error("failed to trigger n8n escalation webhook",
			slog.String("event_id", event.EventID),
			slog.String("error", err.Error()),
		)
	}
}

func (h *Handler) safeReply(ctx context.Context, eventID, messageID, chatID, text string) {
	if h.messenger == nil {
		return
	}
	if err := h.messenger.ReplyText(ctx, messageID, chatID, text); err != nil {
		h.logger.Error("failed to send feishu reply",
			slog.String("event_id", eventID),
			slog.String("error", err.Error()),
		)
	}
}

// ComputeSignature computes Feishu's event callback SHA-256 signature.
func ComputeSignature(timestamp, nonce, encryptKey string, rawBody []byte) string {
	h := sha256.New()
	h.Write([]byte(timestamp))
	h.Write([]byte(nonce))
	h.Write([]byte(encryptKey))
	h.Write(rawBody)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifySignature validates Feishu's X-Lark-Signature header in constant time.
func VerifySignature(timestamp, nonce, encryptKey string, rawBody []byte, expectedSig string) bool {
	if encryptKey == "" || expectedSig == "" {
		return false
	}
	actual := ComputeSignature(timestamp, nonce, encryptKey, rawBody)
	return secureEqual(actual, strings.ToLower(strings.TrimSpace(expectedSig)))
}

// DecryptEvent decrypts a Feishu AES-256-CBC encrypted event payload.
func DecryptEvent(encryptKey, b64Ciphertext string) ([]byte, error) {
	if encryptKey == "" {
		return nil, errors.New("empty encrypt key")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Ciphertext))
	if err != nil {
		return nil, fmt.Errorf("base64 decode ciphertext: %w", err)
	}
	if len(raw) < aes.BlockSize*2 || (len(raw)-aes.BlockSize)%aes.BlockSize != 0 {
		return nil, errors.New("invalid ciphertext length")
	}

	key := sha256.Sum256([]byte(encryptKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	iv := raw[:aes.BlockSize]
	ciphertext := make([]byte, len(raw)-aes.BlockSize)
	copy(ciphertext, raw[aes.BlockSize:])
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(ciphertext, ciphertext)

	plain, err := pkcs7Unpad(ciphertext, aes.BlockSize)
	if err != nil {
		return nil, err
	}
	return plain, nil
}

// EncryptEvent encrypts a Feishu JSON payload with a deterministic or caller-provided 16-byte IV.
// Exported primarily for testing and tooling.
func EncryptEvent(encryptKey string, plaintext, iv []byte) (string, error) {
	if len(iv) != aes.BlockSize {
		return "", fmt.Errorf("iv must be %d bytes", aes.BlockSize)
	}
	key := sha256.Sum256([]byte(encryptKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	out := make([]byte, aes.BlockSize+len(padded))
	copy(out[:aes.BlockSize], iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[aes.BlockSize:], padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padded data length")
	}
	padLen := int(data[len(data)-1])
	if padLen <= 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid pkcs7 padding")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, errors.New("invalid pkcs7 padding bytes")
		}
	}
	return data[:len(data)-padLen], nil
}

func parseFeishuText(rawContent string) string {
	var tc textContent
	if err := json.Unmarshal([]byte(rawContent), &tc); err != nil {
		return strings.TrimSpace(rawContent)
	}
	cleaned := mentionPlaceholderRe.ReplaceAllString(tc.Text, "")
	return strings.TrimSpace(cleaned)
}

func secureEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// APIClient sends messages through the Feishu Open Platform API with cached tenant tokens.
type APIClient struct {
	baseURL    string
	appID      string
	appSecret  string
	httpClient *http.Client

	mu          sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

// NewAPIClient creates a Feishu Open API client.
func NewAPIClient(baseURL, appID, appSecret string, hc *http.Client) *APIClient {
	if hc == nil {
		hc = &http.Client{Timeout: defaultAPITimeout}
	}
	return &APIClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		appID:      strings.TrimSpace(appID),
		appSecret:  strings.TrimSpace(appSecret),
		httpClient: hc,
	}
}

// ReplyText replies to a specific Feishu message (or posts to chatID if messageID is empty).
func (c *APIClient) ReplyText(ctx context.Context, messageID, chatID, text string) error {
	if c.appID == "" || c.appSecret == "" {
		return errors.New("feishu app_id or app_secret is not configured")
	}

	token, err := c.getTenantAccessToken(ctx)
	if err != nil {
		return err
	}

	contentBytes, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return err
	}

	var endpoint string
	var bodyMap map[string]any
	if strings.TrimSpace(messageID) != "" {
		endpoint = fmt.Sprintf("%s/open-apis/im/v1/messages/%s/reply", c.baseURL, messageID)
		bodyMap = map[string]any{
			"msg_type": "text",
			"content":  string(contentBytes),
		}
	} else {
		endpoint = fmt.Sprintf("%s/open-apis/im/v1/messages?receive_id_type=chat_id", c.baseURL)
		bodyMap = map[string]any{
			"receive_id": chatID,
			"msg_type":   "text",
			"content":    string(contentBytes),
		}
	}

	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("feishu reply request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("feishu reply http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var apiResp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(respBody, &apiResp); err == nil && apiResp.Code != 0 {
		return fmt.Errorf("feishu reply api error (code=%d): %s", apiResp.Code, apiResp.Msg)
	}
	return nil
}

func (c *APIClient) getTenantAccessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.cachedToken != "" && time.Now().Before(c.tokenExpiry) {
		tok := c.cachedToken
		c.mu.Unlock()
		return tok, nil
	}
	c.mu.Unlock()

	reqBody, _ := json.Marshal(map[string]string{
		"app_id":     c.appID,
		"app_secret": c.appSecret,
	})
	endpoint := c.baseURL + "/open-apis/auth/v3/tenant_access_token/internal"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("feishu get tenant_access_token: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("feishu token http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var tokenResp struct {
		Code              int    `json:"code"`
		Msg               string `json:"msg"`
		TenantAccessToken string `json:"tenant_access_token"`
		Expire            int    `json:"expire"`
	}
	if err := json.Unmarshal(respBody, &tokenResp); err != nil {
		return "", fmt.Errorf("decode feishu token response: %w", err)
	}
	if tokenResp.Code != 0 || tokenResp.TenantAccessToken == "" {
		return "", fmt.Errorf("feishu token api error (code=%d): %s", tokenResp.Code, tokenResp.Msg)
	}

	ttl := time.Duration(tokenResp.Expire)*time.Second - 2*time.Minute
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}

	c.mu.Lock()
	c.cachedToken = tokenResp.TenantAccessToken
	c.tokenExpiry = time.Now().Add(ttl)
	c.mu.Unlock()
	return tokenResp.TenantAccessToken, nil
}
