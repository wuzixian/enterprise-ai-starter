package feishu

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/config"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
	"github.com/wuzixian/enterprise-ai-starter/internal/dify"
	"github.com/wuzixian/enterprise-ai-starter/internal/n8n"
	"github.com/wuzixian/enterprise-ai-starter/internal/secutil"
)

const (
	maxWebhookBodyBytes     = 1 << 20 // 1 MiB
	maxAPIResponseBytes     = 512 << 10
	defaultAPITimeout       = 10 * time.Second
	defaultMaxTimestampSkew = 5 * time.Minute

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

// HandlerOption customizes a Feishu Handler.
type HandlerOption func(*Handler)

// WithClock overrides the clock used for webhook replay timestamp checks.
func WithClock(now func() time.Time) HandlerOption {
	return func(h *Handler) {
		if now != nil {
			h.now = now
		}
	}
}

// WithMaxTimestampSkew overrides the allowed clock skew for X-Lark-Request-Timestamp.
func WithMaxTimestampSkew(d time.Duration) HandlerOption {
	return func(h *Handler) {
		if d > 0 {
			h.maxTimestampSkew = d
		}
	}
}

// Handler processes Feishu event subscription webhooks asynchronously.
type Handler struct {
	cfg              *config.Config
	dedup            *dedup.Cache
	pool             *bridge.Pool
	dify             DifyClient
	n8n              EscalationClient
	messenger        Messenger
	logger           *slog.Logger
	now              func() time.Time
	maxTimestampSkew time.Duration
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
	opts ...HandlerOption,
) *Handler {
	if cfg == nil {
		cfg = &config.Config{
			DifyTimeout: 30 * time.Second,
			N8nTimeout:  10 * time.Second,
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	if messenger == nil {
		messenger = NewAPIClient(cfg.FeishuBaseURL, cfg.FeishuAppID, cfg.FeishuAppSecret, nil)
	}
	h := &Handler{
		cfg:              cfg,
		dedup:            cache,
		pool:             pool,
		dify:             difyClient,
		n8n:              n8nClient,
		messenger:        messenger,
		logger:           logger,
		now:              time.Now,
		maxTimestampSkew: defaultMaxTimestampSkew,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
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
	encryptKey := strings.TrimSpace(h.cfg.FeishuEncryptKey)
	verifyToken := strings.TrimSpace(h.cfg.FeishuVerificationToken)
	if encryptKey == "" && verifyToken == "" {
		h.logger.Warn("[Feishu] callback credentials not configured; rejecting request")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": 503, "msg": "feishu callback credentials are not configured"})
		return
	}

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "msg": "method not allowed"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"code": 413, "msg": "request body too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "invalid request body"})
		return
	}
	if len(bytes.TrimSpace(rawBody)) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "empty request body"})
		return
	}

	// Verify signature and timestamp replay window before parsing or decrypting untrusted JSON.
	sig := strings.TrimSpace(r.Header.Get("X-Lark-Signature"))
	ts := strings.TrimSpace(r.Header.Get("X-Lark-Request-Timestamp"))
	nonce := strings.TrimSpace(r.Header.Get("X-Lark-Request-Nonce"))
	hasVerifiedSig := false
	if encryptKey != "" && sig != "" {
		if nonce == "" {
			h.logger.Warn("[Feishu] webhook missing nonce header")
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "missing nonce"})
			return
		}
		if err := secutil.ValidateTimestamp(ts, h.now(), h.maxTimestampSkew); err != nil {
			h.logger.Warn("[Feishu] webhook timestamp rejected", slog.String("error", err.Error()))
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "invalid timestamp"})
			return
		}
		if !VerifySignature(ts, nonce, encryptKey, rawBody, sig) {
			h.logger.Warn("[Feishu] webhook signature verification failed")
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "invalid signature"})
			return
		}
		hasVerifiedSig = true
	}

	var enc encryptedEnvelope
	if err := json.Unmarshal(rawBody, &enc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "malformed json payload"})
		return
	}

	if encryptKey != "" && !hasVerifiedSig && enc.Encrypt == "" {
		h.logger.Warn("[Feishu] webhook missing signature header")
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "missing signature"})
		return
	}

	payload := rawBody
	if enc.Encrypt != "" {
		if encryptKey == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "encrypt key not configured"})
			return
		}
		decrypted, err := DecryptEvent(encryptKey, enc.Encrypt)
		if err != nil {
			h.logger.Warn("[Feishu] event decryption failed", slog.String("error", err.Error()))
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

	// Only url_verification challenges may omit X-Lark-Signature when encrypted mode is enabled.
	if encryptKey != "" && !hasVerifiedSig && env.Type != "url_verification" {
		h.logger.Warn("[Feishu] encrypted non-challenge event missing signature header")
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "missing signature"})
		return
	}

	// Verify verification token in constant time when configured.
	if verifyToken != "" {
		token := env.Token
		if env.Header != nil && env.Header.Token != "" {
			token = env.Header.Token
		}
		if !secutil.ConstantTimeEqual(token, verifyToken) {
			h.logger.Warn("[Feishu] verification token mismatch")
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "invalid verification token"})
			return
		}
	}

	// Handle URL verification challenge synchronously.
	if env.Type == "url_verification" {
		if strings.TrimSpace(env.Challenge) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "missing challenge"})
			return
		}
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
		h.logger.Info("[Feishu] duplicate event ignored", slog.String("event_id", eventID))
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "duplicate ignored"})
		return
	}

	userID := firstNonEmpty(
		env.Event.Sender.SenderID.OpenID,
		env.Event.Sender.SenderID.UserID,
		env.Event.Sender.SenderID.UnionID,
		"feishu-unknown",
	)
	messageID := strings.TrimSpace(env.Event.Message.MessageID)
	chatID := strings.TrimSpace(env.Event.Message.ChatID)

	if h.pool == nil || !h.pool.Submit(func(ctx context.Context) {
		h.processMessage(ctx, eventID, userID, messageID, chatID, query)
	}) {
		if h.dedup != nil && eventID != "" {
			h.dedup.Delete(dedupKey)
		}
		h.logger.Warn("[Feishu] worker pool unavailable or full; rejecting event",
			slog.String("event_id", eventID),
		)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": 503, "msg": "bridge overloaded"})
		return
	}

	h.logger.Info("[Feishu] event accepted", slog.String("event_id", eventID))
	// Acknowledge immediately to stay well within Feishu's 3-second callback deadline.
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "msg": "accepted"})
}

func (h *Handler) processMessage(ctx context.Context, eventID, userID, messageID, chatID, query string) {
	if kw, matched := h.cfg.MatchEscalationKeyword(query); matched {
		h.logger.Info("[Feishu] message matched escalation keyword",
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

	if h.dify == nil {
		h.logger.Error("[Feishu] dify client not configured; escalating to n8n",
			slog.String("event_id", eventID),
		)
		h.triggerEscalation(ctx, n8n.EscalationEvent{
			EventID:     eventID,
			Channel:     "feishu",
			UserID:      userID,
			ChatID:      chatID,
			Query:       query,
			Reason:      "dify_error",
			ErrorDetail: "dify client not configured",
			Metadata:    map[string]string{"message_id": messageID},
		})
		h.safeReply(ctx, eventID, messageID, chatID, fallbackReplyText)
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
		// Abort quietly when the worker pool itself is shutting down instead of creating a spurious ticket.
		if ctx.Err() != nil {
			h.logger.Warn("[Feishu] message processing cancelled during shutdown",
				slog.String("event_id", eventID),
				slog.String("error", ctx.Err().Error()),
			)
			return
		}
		h.logger.Error("[Feishu] dify chat failed; escalating to n8n",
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
	if h.n8n == nil || ctx.Err() != nil {
		return
	}
	n8nCtx, cancel := context.WithTimeout(ctx, h.cfg.N8nTimeout)
	defer cancel()
	if err := h.n8n.Trigger(n8nCtx, event); err != nil && !errors.Is(err, n8n.ErrNotConfigured) {
		h.logger.Error("[Feishu] failed to trigger n8n escalation webhook",
			slog.String("event_id", event.EventID),
			slog.String("error", err.Error()),
		)
	}
}

func (h *Handler) safeReply(ctx context.Context, eventID, messageID, chatID, text string) {
	if h.messenger == nil || ctx.Err() != nil {
		return
	}
	if err := h.messenger.ReplyText(ctx, messageID, chatID, text); err != nil {
		h.logger.Error("[Feishu] failed to send reply",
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
	return secutil.ConstantTimeEqual(actual, strings.ToLower(strings.TrimSpace(expectedSig)))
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

	plain, err := secutil.PKCS7Unpad(ciphertext, aes.BlockSize)
	if err != nil {
		return nil, err
	}
	return plain, nil
}

// EncryptEvent encrypts a Feishu JSON payload with a caller-provided 16-byte IV.
// Exported primarily for testing and tooling.
func EncryptEvent(encryptKey string, plaintext, iv []byte) (string, error) {
	if encryptKey == "" {
		return "", errors.New("empty encrypt key")
	}
	if len(iv) != aes.BlockSize {
		return "", fmt.Errorf("iv must be %d bytes", aes.BlockSize)
	}
	key := sha256.Sum256([]byte(encryptKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	padded, err := secutil.PKCS7Pad(plaintext, aes.BlockSize)
	if err != nil {
		return "", err
	}
	out := make([]byte, aes.BlockSize+len(padded))
	copy(out[:aes.BlockSize], iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[aes.BlockSize:], padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

func parseFeishuText(rawContent string) string {
	trimmed := strings.TrimSpace(rawContent)
	if trimmed == "" {
		return ""
	}
	var tc textContent
	if err := json.Unmarshal([]byte(trimmed), &tc); err != nil {
		// Reject malformed JSON objects instead of forwarding broken JSON as a prompt.
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return ""
		}
		return trimmed
	}
	cleaned := mentionPlaceholderRe.ReplaceAllString(tc.Text, "")
	return strings.TrimSpace(cleaned)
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

	refreshMu   sync.Mutex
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
	if c == nil {
		return errors.New("feishu api client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.appID == "" || c.appSecret == "" {
		return errors.New("feishu app_id or app_secret is not configured")
	}

	messageID = strings.TrimSpace(messageID)
	chatID = strings.TrimSpace(chatID)
	if messageID == "" && chatID == "" {
		return errors.New("feishu reply requires message_id or chat_id")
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
	if messageID != "" {
		endpoint = fmt.Sprintf("%s/open-apis/im/v1/messages/%s/reply", c.baseURL, url.PathEscape(messageID))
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
		return secutil.SanitizeError(err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("feishu reply request failed: %w", secutil.SanitizeError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := secutil.ReadLimited(resp.Body, maxAPIResponseBytes)
	if err != nil {
		return fmt.Errorf("read feishu reply response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("feishu reply http %d: %s", resp.StatusCode, secutil.TruncateSnippet(string(respBody), 256))
	}

	var apiResp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return fmt.Errorf("decode feishu reply response: %w", err)
	}
	if apiResp.Code != 0 {
		return fmt.Errorf("feishu reply api error (code=%d): %s", apiResp.Code, apiResp.Msg)
	}
	return nil
}

func (c *APIClient) getTenantAccessToken(ctx context.Context) (string, error) {
	if tok := c.loadCachedToken(); tok != "" {
		return tok, nil
	}

	// Serialize token refresh to avoid stampeding the auth endpoint under worker bursts.
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	if tok := c.loadCachedToken(); tok != "" {
		return tok, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	reqBody, err := json.Marshal(map[string]string{
		"app_id":     c.appID,
		"app_secret": c.appSecret,
	})
	if err != nil {
		return "", err
	}
	endpoint := c.baseURL + "/open-apis/auth/v3/tenant_access_token/internal"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return "", secutil.SanitizeError(err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("feishu get tenant_access_token: %w", secutil.SanitizeError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := secutil.ReadLimited(resp.Body, maxAPIResponseBytes)
	if err != nil {
		return "", fmt.Errorf("read feishu token response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("feishu token http %d: %s", resp.StatusCode, secutil.TruncateSnippet(string(respBody), 256))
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

	if ttl := secutil.ComputeTokenCacheTTL(tokenResp.Expire); ttl > 0 {
		c.mu.Lock()
		c.cachedToken = tokenResp.TenantAccessToken
		c.tokenExpiry = time.Now().Add(ttl)
		c.mu.Unlock()
	}
	return tokenResp.TenantAccessToken, nil
}

func (c *APIClient) loadCachedToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cachedToken != "" && time.Now().Before(c.tokenExpiry) {
		return c.cachedToken
	}
	return ""
}
