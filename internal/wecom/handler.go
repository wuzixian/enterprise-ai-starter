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
)

const (
	maxCallbackBodyBytes = 1 << 20 // 1 MiB
	maxAPIResponseBytes  = 512 << 10
	defaultAPITimeout    = 10 * time.Second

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

// Handler processes WeCom URL verification (GET) and encrypted XML callbacks (POST).
type Handler struct {
	cfg       *config.Config
	cipher    *Cipher
	dedup     *dedup.Cache
	pool      *bridge.Pool
	dify      DifyClient
	n8n       EscalationClient
	messenger Messenger
	logger    *slog.Logger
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
) (*Handler, error) {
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

	return &Handler{
		cfg:       cfg,
		cipher:    c,
		dedup:     cache,
		pool:      pool,
		dify:      difyClient,
		n8n:       n8nClient,
		messenger: messenger,
		logger:    logger,
	}, nil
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
	msgSig := q.Get("msg_signature")
	ts := q.Get("timestamp")
	nonce := q.Get("nonce")
	echoStr := q.Get("echostr")

	if msgSig == "" || ts == "" || nonce == "" || echoStr == "" {
		http.Error(w, "missing required query parameters", http.StatusBadRequest)
		return
	}
	if !VerifySignature(h.cfg.WeComToken, ts, nonce, echoStr, msgSig) {
		h.logger.Warn("wecom url verification signature mismatch")
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	plain, err := h.cipher.Decrypt(echoStr)
	if err != nil {
		h.logger.Warn("wecom echostr decryption failed", slog.String("error", err.Error()))
		http.Error(w, "decryption failed", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(plain)
}

func (h *Handler) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	msgSig := q.Get("msg_signature")
	ts := q.Get("timestamp")
	nonce := q.Get("nonce")

	if msgSig == "" || ts == "" || nonce == "" {
		http.Error(w, "missing signature query parameters", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	var outer encryptedXML
	if err := xml.Unmarshal(rawBody, &outer); err != nil || strings.TrimSpace(outer.Encrypt) == "" {
		http.Error(w, "malformed encrypted xml payload", http.StatusBadRequest)
		return
	}

	if !VerifySignature(h.cfg.WeComToken, ts, nonce, outer.Encrypt, msgSig) {
		h.logger.Warn("wecom callback signature verification failed")
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	plainXML, err := h.cipher.Decrypt(outer.Encrypt)
	if err != nil {
		h.logger.Warn("wecom callback decryption failed", slog.String("error", err.Error()))
		http.Error(w, "decryption failed", http.StatusUnauthorized)
		return
	}

	var msg messageXML
	if err := xml.Unmarshal(plainXML, &msg); err != nil {
		http.Error(w, "malformed decrypted xml message", http.StatusBadRequest)
		return
	}

	if strings.ToLower(strings.TrimSpace(msg.MsgType)) != "text" {
		writePlain(w, http.StatusOK, "success")
		return
	}

	query := strings.TrimSpace(msg.Content)
	if query == "" {
		writePlain(w, http.StatusOK, "success")
		return
	}

	eventID := strings.TrimSpace(msg.MsgID)
	if eventID == "" {
		eventID = msg.FromUserName + ":" + strconv.FormatInt(msg.CreateTime, 10)
	}
	dedupKey := "wecom:" + eventID
	if h.dedup != nil && h.dedup.SeenOrAdd(dedupKey) {
		h.logger.Info("duplicate wecom callback ignored", slog.String("event_id", eventID))
		writePlain(w, http.StatusOK, "success")
		return
	}

	userID := strings.TrimSpace(msg.FromUserName)
	ok := h.pool.Submit(func(ctx context.Context) {
		h.processMessage(ctx, eventID, userID, query)
	})
	if !ok {
		if h.dedup != nil {
			h.dedup.Delete(dedupKey)
		}
		h.logger.Warn("worker pool queue full or shutting down; rejecting wecom callback",
			slog.String("event_id", eventID),
		)
		http.Error(w, "bridge overloaded", http.StatusServiceUnavailable)
		return
	}

	// Return immediately to comply with WeCom's 5-second callback timeout.
	writePlain(w, http.StatusOK, "success")
}

func (h *Handler) processMessage(ctx context.Context, eventID, userID, query string) {
	if kw, matched := h.cfg.MatchEscalationKeyword(query); matched {
		h.logger.Info("wecom message matched escalation keyword",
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
		h.logger.Error("dify chat failed for wecom message; escalating to n8n",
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

func (h *Handler) safeSend(ctx context.Context, eventID, userID, text string) {
	if h.messenger == nil {
		return
	}
	if err := h.messenger.SendText(ctx, userID, text); err != nil {
		h.logger.Error("failed to send wecom message",
			slog.String("event_id", eventID),
			slog.String("error", err.Error()),
		)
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
	if c.corpID == "" || c.secret == "" || c.agentID <= 0 {
		return errors.New("wecom corp_id, secret, or agent_id is not configured")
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
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("wecom message send failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("wecom message send http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var apiResp struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(respBody, &apiResp); err == nil && apiResp.ErrCode != 0 {
		return fmt.Errorf("wecom api error (errcode=%d): %s", apiResp.ErrCode, apiResp.ErrMsg)
	}
	return nil
}

func (c *APIClient) getAccessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.cachedToken != "" && time.Now().Before(c.tokenExpiry) {
		tok := c.cachedToken
		c.mu.Unlock()
		return tok, nil
	}
	c.mu.Unlock()

	params := url.Values{}
	params.Set("corpid", c.corpID)
	params.Set("corpsecret", c.secret)
	endpoint := fmt.Sprintf("%s/cgi-bin/gettoken?%s", c.baseURL, params.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("wecom gettoken failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("wecom gettoken http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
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

	ttl := time.Duration(tokenResp.ExpiresIn)*time.Second - 2*time.Minute
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}

	c.mu.Lock()
	c.cachedToken = tokenResp.AccessToken
	c.tokenExpiry = time.Now().Add(ttl)
	c.mu.Unlock()
	return tokenResp.AccessToken, nil
}
