package wecom

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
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
	maxCallbackBodyBytes    = 1 << 20 // 1 MiB
	maxEchoStrBytes         = 64 << 10
	maxAPIResponseBytes     = 512 << 10
	maxXMLDepth             = 32
	maxXMLTokens            = 1000
	defaultAPITimeout       = 10 * time.Second
	defaultMaxTimestampSkew = 5 * time.Minute

	escalationReplyText = "已为您转接人工客服并创建跟进工单，请稍候。"
	fallbackReplyText   = "智能助手暂时异常，已为您自动提交人工工单，稍后将有同事联系您。"
)

// DifyClient defines the subset of Dify API needed by the WeCom handler.
type DifyClient interface {
	Chat(ctx context.Context, req dify.ChatRequest) (*dify.ChatResponse, error)
}

// EscalationClient defines the subset of n8n client needed by the WeCom handler.
type EscalationClient interface {
	Trigger(ctx context.Context, event n8n.EscalationEvent) error
}

// Messenger delivers WeCom application text messages back to users.
type Messenger interface {
	SendText(ctx context.Context, userID, text string) error
}

// HandlerOption customizes a WeCom Handler.
type HandlerOption func(*Handler)

// WithClock overrides the clock used for webhook replay timestamp checks.
func WithClock(now func() time.Time) HandlerOption {
	return func(h *Handler) {
		if now != nil {
			h.now = now
		}
	}
}

// WithMaxTimestampSkew overrides the allowed clock skew for WeCom timestamp parameters.
func WithMaxTimestampSkew(d time.Duration) HandlerOption {
	return func(h *Handler) {
		if d > 0 {
			h.maxTimestampSkew = d
		}
	}
}

// Handler processes WeCom URL verification (GET) and encrypted XML callbacks (POST).
type Handler struct {
	cfg              *config.Config
	cipher           *Cipher
	dedup            *dedup.Cache
	pool             *bridge.Pool
	dify             DifyClient
	n8n              EscalationClient
	messenger        Messenger
	logger           *slog.Logger
	now              func() time.Time
	maxTimestampSkew time.Duration
}

// NewHandler creates a WeCom callback Handler. If EncodingAESKey is empty, the handler
// can still be instantiated (allowing Feishu-only deployments) and returns 503 on WeCom requests.
func NewHandler(
	cfg *config.Config,
	cache *dedup.Cache,
	pool *bridge.Pool,
	difyClient DifyClient,
	n8nClient EscalationClient,
	messenger Messenger,
	logger *slog.Logger,
	opts ...HandlerOption,
) (*Handler, error) {
	if cfg == nil {
		cfg = &config.Config{
			DifyTimeout: 30 * time.Second,
			N8nTimeout:  10 * time.Second,
		}
	}
	if logger == nil {
		logger = slog.Default()
	}

	var c *Cipher
	if strings.TrimSpace(cfg.WeComEncodingAESKey) != "" {
		var err error
		c, err = NewCipher(cfg.WeComCorpID, cfg.WeComEncodingAESKey)
		if err != nil {
			return nil, err
		}
	}

	if messenger == nil {
		messenger = NewAPIClient(cfg.WeComBaseURL, cfg.WeComCorpID, cfg.WeComSecret, cfg.WeComAgentID, nil)
	}

	h := &Handler{
		cfg:              cfg,
		cipher:           c,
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
	return h, nil
}

type encryptedXML struct {
	XMLName    xml.Name `xml:"xml"`
	ToUserName string   `xml:"ToUserName"`
	Encrypt    string   `xml:"Encrypt"`
	AgentID    string   `xml:"AgentID"`
}

type messageXML struct {
	XMLName      xml.Name `xml:"xml"`
	ToUserName   string   `xml:"ToUserName"`
	FromUserName string   `xml:"FromUserName"`
	CreateTime   int64    `xml:"CreateTime"`
	MsgType      string   `xml:"MsgType"`
	Content      string   `xml:"Content"`
	MsgID        string   `xml:"MsgId"`
	AgentID      int      `xml:"AgentID"`
}

// ServeHTTP dispatches GET (URL challenge) and POST (callback message) requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.cipher == nil || strings.TrimSpace(h.cfg.WeComToken) == "" {
		http.Error(w, "wecom callback credentials are not configured", http.StatusServiceUnavailable)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleVerify(w, r)
	case http.MethodPost:
		h.handleCallback(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleVerify(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	msgSig := strings.TrimSpace(q.Get("msg_signature"))
	ts := strings.TrimSpace(q.Get("timestamp"))
	nonce := strings.TrimSpace(q.Get("nonce"))
	echoStr := strings.TrimSpace(q.Get("echostr"))

	if msgSig == "" || ts == "" || nonce == "" || echoStr == "" {
		http.Error(w, "missing required query parameters", http.StatusBadRequest)
		return
	}
	if len(echoStr) > maxEchoStrBytes {
		http.Error(w, "echostr exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
		return
	}
	if err := secutil.ValidateTimestamp(ts, h.now(), h.maxTimestampSkew); err != nil {
		h.logger.Warn("[WeCom] url verification timestamp rejected", slog.String("error", err.Error()))
		http.Error(w, "invalid timestamp", http.StatusUnauthorized)
		return
	}
	if !VerifySignature(h.cfg.WeComToken, ts, nonce, echoStr, msgSig) {
		h.logger.Warn("[WeCom] url verification signature mismatch")
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	plain, err := h.cipher.Decrypt(echoStr)
	if err != nil {
		h.logger.Warn("[WeCom] echostr decryption failed", slog.String("error", err.Error()))
		http.Error(w, "decryption failed", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(plain)
}

func (h *Handler) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	msgSig := strings.TrimSpace(q.Get("msg_signature"))
	ts := strings.TrimSpace(q.Get("timestamp"))
	nonce := strings.TrimSpace(q.Get("nonce"))

	if msgSig == "" || ts == "" || nonce == "" {
		http.Error(w, "missing signature query parameters", http.StatusBadRequest)
		return
	}
	if err := secutil.ValidateTimestamp(ts, h.now(), h.maxTimestampSkew); err != nil {
		h.logger.Warn("[WeCom] callback timestamp rejected", slog.String("error", err.Error()))
		http.Error(w, "invalid timestamp", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	var outer encryptedXML
	if err := decodeSafeXML(rawBody, &outer); err != nil {
		http.Error(w, "malformed encrypted xml payload", http.StatusBadRequest)
		return
	}
	encryptPayload := strings.TrimSpace(outer.Encrypt)
	if encryptPayload == "" {
		http.Error(w, "malformed encrypted xml payload", http.StatusBadRequest)
		return
	}

	if !VerifySignature(h.cfg.WeComToken, ts, nonce, encryptPayload, msgSig) {
		h.logger.Warn("[WeCom] callback signature verification failed")
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	plainXML, err := h.cipher.Decrypt(encryptPayload)
	if err != nil {
		h.logger.Warn("[WeCom] callback decryption failed", slog.String("error", err.Error()))
		http.Error(w, "decryption failed", http.StatusUnauthorized)
		return
	}

	var msg messageXML
	if err := decodeSafeXML(plainXML, &msg); err != nil {
		http.Error(w, "malformed decrypted xml message", http.StatusBadRequest)
		return
	}

	if strings.ToLower(strings.TrimSpace(msg.MsgType)) != "text" {
		writePlain(w, http.StatusOK, "success")
		return
	}

	query := strings.TrimSpace(msg.Content)
	userID := strings.TrimSpace(msg.FromUserName)
	if query == "" || userID == "" {
		writePlain(w, http.StatusOK, "success")
		return
	}

	eventID := strings.TrimSpace(msg.MsgID)
	if eventID == "" {
		eventID = userID + ":" + strconv.FormatInt(msg.CreateTime, 10)
	}
	dedupKey := "wecom:" + eventID
	if h.dedup != nil && h.dedup.SeenOrAdd(dedupKey) {
		h.logger.Info("[WeCom] duplicate callback ignored", slog.String("event_id", eventID))
		writePlain(w, http.StatusOK, "success")
		return
	}

	if h.pool == nil || !h.pool.Submit(func(ctx context.Context) {
		h.processMessage(ctx, eventID, userID, query)
	}) {
		if h.dedup != nil {
			h.dedup.Delete(dedupKey)
		}
		h.logger.Warn("[WeCom] worker pool unavailable or full; rejecting callback",
			slog.String("event_id", eventID),
		)
		http.Error(w, "bridge overloaded", http.StatusServiceUnavailable)
		return
	}

	h.logger.Info("[WeCom] callback accepted", slog.String("event_id", eventID))
	// Return immediately to comply with WeCom's 5-second callback timeout.
	writePlain(w, http.StatusOK, "success")
}

func (h *Handler) processMessage(ctx context.Context, eventID, userID, query string) {
	if kw, matched := h.cfg.MatchEscalationKeyword(query); matched {
		h.logger.Info("[WeCom] message matched escalation keyword",
			slog.String("event_id", eventID),
			slog.String("keyword", kw),
		)
		h.triggerEscalation(ctx, n8n.EscalationEvent{
			EventID:        eventID,
			Channel:        "wecom",
			UserID:         userID,
			Query:          query,
			Reason:         "keyword_match",
			MatchedKeyword: kw,
		})
		h.safeSend(ctx, eventID, userID, escalationReplyText)
		return
	}

	if h.dify == nil {
		h.logger.Error("[WeCom] dify client not configured; escalating to n8n",
			slog.String("event_id", eventID),
		)
		h.triggerEscalation(ctx, n8n.EscalationEvent{
			EventID:     eventID,
			Channel:     "wecom",
			UserID:      userID,
			Query:       query,
			Reason:      "dify_error",
			ErrorDetail: "dify client not configured",
		})
		h.safeSend(ctx, eventID, userID, fallbackReplyText)
		return
	}

	difyCtx, cancel := context.WithTimeout(ctx, h.cfg.DifyTimeout)
	defer cancel()

	resp, err := h.dify.Chat(difyCtx, dify.ChatRequest{
		Query: query,
		User:  "wecom:" + userID,
		Inputs: map[string]any{
			"channel": "wecom",
		},
	})
	if err != nil {
		// Abort quietly when the worker pool itself is shutting down instead of creating a spurious ticket.
		if ctx.Err() != nil {
			h.logger.Warn("[WeCom] message processing cancelled during shutdown",
				slog.String("event_id", eventID),
				slog.String("error", ctx.Err().Error()),
			)
			return
		}
		h.logger.Error("[WeCom] dify chat failed; escalating to n8n",
			slog.String("event_id", eventID),
			slog.String("error", err.Error()),
		)
		h.triggerEscalation(ctx, n8n.EscalationEvent{
			EventID:     eventID,
			Channel:     "wecom",
			UserID:      userID,
			Query:       query,
			Reason:      "dify_error",
			ErrorDetail: err.Error(),
		})
		h.safeSend(ctx, eventID, userID, fallbackReplyText)
		return
	}

	h.safeSend(ctx, eventID, userID, resp.Answer)
}

func (h *Handler) triggerEscalation(ctx context.Context, event n8n.EscalationEvent) {
	if h.n8n == nil || ctx.Err() != nil {
		return
	}
	n8nCtx, cancel := context.WithTimeout(ctx, h.cfg.N8nTimeout)
	defer cancel()
	if err := h.n8n.Trigger(n8nCtx, event); err != nil && !errors.Is(err, n8n.ErrNotConfigured) {
		h.logger.Error("[WeCom] failed to trigger n8n escalation webhook",
			slog.String("event_id", event.EventID),
			slog.String("error", err.Error()),
		)
	}
}

func (h *Handler) safeSend(ctx context.Context, eventID, userID, text string) {
	if h.messenger == nil || ctx.Err() != nil {
		return
	}
	if err := h.messenger.SendText(ctx, userID, text); err != nil {
		h.logger.Error("[WeCom] failed to send message",
			slog.String("event_id", eventID),
			slog.String("error", err.Error()),
		)
	}
}

// decodeSafeXML rejects XML directives (DOCTYPE/ENTITY), excessive depth/tokens,
// and trailing elements before unmarshaling into dst.
func decodeSafeXML(data []byte, dst any) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("empty xml payload")
	}

	scanner := xml.NewDecoder(bytes.NewReader(data))
	scanner.Strict = true
	scanner.Entity = map[string]string{}
	depth, tokens := 0, 0
	for {
		tok, err := scanner.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		tokens++
		if tokens > maxXMLTokens {
			return errors.New("xml token limit exceeded")
		}
		switch tok.(type) {
		case xml.Directive:
			return errors.New("xml directives are forbidden")
		case xml.StartElement:
			depth++
			if depth > maxXMLDepth {
				return errors.New("xml nesting depth exceeded")
			}
		case xml.EndElement:
			depth--
		}
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = map[string]string{}
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject any trailing non-whitespace content after the root element.
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if cd, ok := tok.(xml.CharData); ok && len(bytes.TrimSpace(cd)) == 0 {
			continue
		}
		return errors.New("unexpected trailing xml content")
	}
}

func writePlain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// APIClient sends WeCom application messages using cached access tokens.
type APIClient struct {
	baseURL    string
	corpID     string
	secret     string
	agentID    int
	httpClient *http.Client

	refreshMu   sync.Mutex
	mu          sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

// NewAPIClient creates a WeCom Open API client.
func NewAPIClient(baseURL, corpID, secret string, agentID int, hc *http.Client) *APIClient {
	if hc == nil {
		hc = &http.Client{Timeout: defaultAPITimeout}
	}
	return &APIClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		corpID:     strings.TrimSpace(corpID),
		secret:     strings.TrimSpace(secret),
		agentID:    agentID,
		httpClient: hc,
	}
}

// SendText delivers a text message to a WeCom user via the configured application agent.
func (c *APIClient) SendText(ctx context.Context, userID, text string) error {
	if c == nil {
		return errors.New("wecom api client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.corpID == "" || c.secret == "" || c.agentID <= 0 {
		return errors.New("wecom corp_id, secret, or agent_id is not configured")
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return errors.New("wecom user_id must not be empty")
	}

	token, err := c.getAccessToken(ctx)
	if err != nil {
		return err
	}

	body := map[string]any{
		"touser":  userID,
		"msgtype": "text",
		"agentid": c.agentID,
		"text": map[string]string{
			"content": text,
		},
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/cgi-bin/message/send?access_token=%s", c.baseURL, url.QueryEscape(token))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return secutil.SanitizeError(err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		// Scrub access_token from *url.Error before returning or logging.
		return fmt.Errorf("wecom message send failed: %w", secutil.SanitizeError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := secutil.ReadLimited(resp.Body, maxAPIResponseBytes)
	if err != nil {
		return fmt.Errorf("read wecom message send response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("wecom message send http %d: %s", resp.StatusCode, secutil.TruncateSnippet(string(respBody), 256))
	}

	var apiResp struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return fmt.Errorf("decode wecom message send response: %w", err)
	}
	if apiResp.ErrCode != 0 {
		return fmt.Errorf("wecom api error (errcode=%d): %s", apiResp.ErrCode, apiResp.ErrMsg)
	}
	return nil
}

func (c *APIClient) getAccessToken(ctx context.Context) (string, error) {
	if tok := c.loadCachedToken(); tok != "" {
		return tok, nil
	}

	// Serialize token refresh to avoid stampeding gettoken under worker bursts.
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	if tok := c.loadCachedToken(); tok != "" {
		return tok, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	params := url.Values{}
	params.Set("corpid", c.corpID)
	params.Set("corpsecret", c.secret)
	endpoint := fmt.Sprintf("%s/cgi-bin/gettoken?%s", c.baseURL, params.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", secutil.SanitizeError(err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		// Scrub corpsecret from *url.Error before returning or logging.
		return "", fmt.Errorf("wecom gettoken failed: %w", secutil.SanitizeError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := secutil.ReadLimited(resp.Body, maxAPIResponseBytes)
	if err != nil {
		return "", fmt.Errorf("read wecom gettoken response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("wecom gettoken http %d: %s", resp.StatusCode, secutil.TruncateSnippet(string(respBody), 256))
	}

	var tokenResp struct {
		ErrCode     int    `json:"errcode"`
		ErrMsg      string `json:"errmsg"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(respBody, &tokenResp); err != nil {
		return "", fmt.Errorf("decode wecom gettoken response: %w", err)
	}
	if tokenResp.ErrCode != 0 || tokenResp.AccessToken == "" {
		return "", fmt.Errorf("wecom gettoken error (errcode=%d): %s", tokenResp.ErrCode, tokenResp.ErrMsg)
	}

	if ttl := secutil.ComputeTokenCacheTTL(tokenResp.ExpiresIn); ttl > 0 {
		c.mu.Lock()
		c.cachedToken = tokenResp.AccessToken
		c.tokenExpiry = time.Now().Add(ttl)
		c.mu.Unlock()
	}
	return tokenResp.AccessToken, nil
}

func (c *APIClient) loadCachedToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cachedToken != "" && time.Now().Before(c.tokenExpiry) {
		return c.cachedToken
	}
	return ""
}
