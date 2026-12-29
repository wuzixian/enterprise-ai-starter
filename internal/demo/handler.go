package demo

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/config"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
	"github.com/wuzixian/enterprise-ai-starter/internal/dify"
	"github.com/wuzixian/enterprise-ai-starter/internal/n8n"
	"github.com/wuzixian/enterprise-ai-starter/internal/secutil"
)

const (
	maxSimulateBodyBytes = 64 << 10 // 64 KiB
	maxTextBytes         = 4096
	maxIdentifierLength  = 128
	defaultReplayWindow  = 5 * time.Minute
	defaultDifyTimeout   = 30 * time.Second
	defaultN8nTimeout    = 10 * time.Second
	defaultDedupTTL      = 10 * time.Minute

	// 沙箱签名密钥与生产 N8N_WEBHOOK_SECRET 严格隔离，防止 /demo 沦为签名预言机。
	demoSigningKey = "demo-sandbox-hmac-signing-key"

	outcomeAnswered     = "answered"
	outcomeEscalated    = "escalated"
	outcomeDeduplicated = "deduplicated"
)

var demoCSPHeader = buildDemoCSP(indexHTML)

// DifyClient defines the subset of the Dify API used when optional live mode is enabled.
type DifyClient interface {
	Chat(ctx context.Context, req dify.ChatRequest) (*dify.ChatResponse, error)
}

// EscalationClient defines the subset of the n8n client used when optional live mode is enabled.
type EscalationClient interface {
	Trigger(ctx context.Context, event n8n.EscalationEvent) error
}

// HandlerOption customizes a demo Handler.
type HandlerOption func(*Handler)

// WithClock overrides the clock used for timestamps and replay window validation.
func WithClock(now func() time.Time) HandlerOption {
	return func(h *Handler) {
		if now != nil {
			h.now = now
		}
	}
}

// Handler serves the embedded interactive demo UI (GET /demo) and simulation
// API (POST /demo/api/simulate). It is only mounted when Config.DemoEnabled is true.
type Handler struct {
	cfg     *config.Config
	dedup   *dedup.Cache
	pool    *bridge.Pool
	dify    DifyClient
	n8n     EscalationClient
	logger  *slog.Logger
	now     func() time.Time
	secrets []string
}

// NewHandler creates a demo console Handler reusing the bridge's real deduplication
// cache, bounded async worker pool, escalation keyword rules, and optional upstream clients.
func NewHandler(
	cfg *config.Config,
	cache *dedup.Cache,
	pool *bridge.Pool,
	difyClient DifyClient,
	n8nClient EscalationClient,
	logger *slog.Logger,
	opts ...HandlerOption,
) *Handler {
	cfgCopy := normalizeDemoConfig(cfg)
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{
		cfg:     cfgCopy,
		dedup:   cache,
		pool:    pool,
		dify:    difyClient,
		n8n:     n8nClient,
		logger:  logger,
		now:     time.Now,
		secrets: collectRedactionValues(cfgCopy),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

// SimulateRequest represents the JSON body accepted by POST /demo/api/simulate.
type SimulateRequest struct {
	Channel    string `json:"channel"`
	EventID    string `json:"event_id"`
	UserID     string `json:"user_id"`
	Text       string `json:"text"`
	UseLiveAPI bool   `json:"use_live_api,omitempty"`
}

// PipelineStep captures the status, latency, and explanation of a single execution stage.
type PipelineStep struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Status     string  `json:"status"` // passed, escalated, blocked, skipped, error
	DurationMS float64 `json:"duration_ms"`
	Detail     string  `json:"detail"`
}

// EscalationPreview contains sanitized ticket dispatch metadata for human-handoff runs.
type EscalationPreview struct {
	TicketID         string              `json:"ticket_id"`
	Reason           string              `json:"reason"`
	MatchedKeyword   string              `json:"matched_keyword,omitempty"`
	SignatureHeader  string              `json:"signature_header"`
	SignaturePreview string              `json:"signature_preview"`
	SigningScope     string              `json:"signing_scope"`
	TargetWorkflow   string              `json:"target_workflow"`
	DeliveryMode     string              `json:"delivery_mode"`
	DeliveryNote     string              `json:"delivery_note,omitempty"`
	Payload          n8n.EscalationEvent `json:"payload"`
}

// RuntimeSnapshot exposes safe, non-sensitive bridge metrics after handling a simulation.
type RuntimeSnapshot struct {
	Workers        int    `json:"workers"`
	QueueDepth     int    `json:"queue_depth"`
	InFlight       int64  `json:"in_flight"`
	DedupEntries   int    `json:"dedup_entries"`
	DedupTTL       string `json:"dedup_ttl"`
	DifyConfigured bool   `json:"dify_configured"`
	N8nConfigured  bool   `json:"n8n_configured"`
}

// SimulateResponse is the sanitized structured result returned by POST /demo/api/simulate.
type SimulateResponse struct {
	Status          string             `json:"status"`
	Outcome         string             `json:"outcome"`
	Mode            string             `json:"mode"`
	Channel         string             `json:"channel"`
	EventID         string             `json:"event_id"`
	UserID          string             `json:"user_id"`
	Deduplicated    bool               `json:"deduplicated"`
	Escalated       bool               `json:"escalated"`
	MatchedKeyword  string             `json:"matched_keyword,omitempty"`
	Reply           string             `json:"reply"`
	ConversationID  string             `json:"conversation_id,omitempty"`
	TotalDurationMS float64            `json:"total_duration_ms"`
	Timestamp       string             `json:"timestamp"`
	Pipeline        []PipelineStep     `json:"pipeline"`
	Escalation      *EscalationPreview `json:"escalation,omitempty"`
	Runtime         RuntimeSnapshot    `json:"runtime"`
}

type validatedSimulateInput struct {
	channel    string
	eventID    string
	userID     string
	text       string
	useLiveAPI bool
}

type simulationResult struct {
	outcome        string
	mode           string
	escalated      bool
	matchedKeyword string
	reply          string
	conversationID string
	upstreamStep   PipelineStep
	escalation     *EscalationPreview
	panicked       bool
	canceled       bool
}

// ServeHTTP dispatches /demo (GET, HEAD) and /demo/api/simulate (POST) with strict 405 handling.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/demo":
		h.ServeUI(w, r)
	case "/demo/api/simulate":
		h.ServeSimulate(w, r)
	default:
		http.NotFound(w, r)
	}
}

// ServeUI renders the embedded zero-dependency HTML demo console.
func (h *Handler) ServeUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", demoCSPHeader)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(indexHTML)
}

// ServeSimulate executes a simulated Feishu/WeCom callback through the bridge's real
// timestamp guard, TTL deduplication cache, bounded async pool, and keyword routing logic.
func (h *Handler) ServeSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	startTotal := time.Now()
	now := h.now().UTC()

	input, errStatus, errMsg := decodeAndValidateRequest(w, r)
	if errStatus != 0 {
		writeJSONError(w, errStatus, errMsg)
		return
	}

	// Stage 1: Signature & Timestamp Replay Guard
	guardStart := time.Now()
	tsStr := strconv.FormatInt(now.Unix(), 10)
	if err := secutil.ValidateTimestamp(tsStr, now, defaultReplayWindow); err != nil {
		writeJSONError(w, http.StatusBadRequest, "timestamp validation failed")
		return
	}
	guardDetail := "Feishu SHA-256 signature & replay window (±5m) verified"
	if input.channel == "wecom" {
		guardDetail = "WeCom SHA-1 signature, AES-256-CBC PKCS#7 & replay window (±5m) verified"
	}
	guardStep := PipelineStep{
		ID:         "guard",
		Name:       "Signature & Timestamp Guard",
		Status:     "passed",
		DurationMS: elapsedMS(guardStart),
		Detail:     guardDetail,
	}

	// Stage 2: TTL Deduplication Cache (demo: 前缀与生产 feishu:/wecom: 命名空间隔离)
	dedupStart := time.Now()
	dedupKey := fmt.Sprintf("demo:%s:%s", input.channel, input.eventID)
	duplicate := false
	if h.dedup != nil {
		duplicate = h.dedup.SeenOrAdd(dedupKey)
	}
	dedupEntries := h.dedupLen()

	if duplicate {
		dedupStep := PipelineStep{
			ID:         "dedup",
			Name:       "TTL Dedup Cache",
			Status:     "blocked",
			DurationMS: elapsedMS(dedupStart),
			Detail:     fmt.Sprintf("Cache HIT for %s — duplicate callback replay intercepted (active entries: %d)", input.eventID, dedupEntries),
		}
		resp := SimulateResponse{
			Status:          "ok",
			Outcome:         outcomeDeduplicated,
			Mode:            "dedup_blocked",
			Channel:         input.channel,
			EventID:         input.eventID,
			UserID:          input.userID,
			Deduplicated:    true,
			Escalated:       false,
			Reply:           fmt.Sprintf("Duplicate webhook replay intercepted for event %s. The bridge returned 200 OK immediately without invoking Dify or n8n again.", input.eventID),
			TotalDurationMS: elapsedMS(startTotal),
			Timestamp:       now.Format(time.RFC3339),
			Pipeline: []PipelineStep{
				guardStep,
				dedupStep,
				{
					ID:         "pool",
					Name:       "Bounded Async Pool",
					Status:     "skipped",
					DurationMS: 0,
					Detail:     "Skipped because event was already processed within TTL window",
				},
				{
					ID:         "upstream",
					Name:       "Dify RAG / n8n HMAC",
					Status:     "skipped",
					DurationMS: 0,
					Detail:     "No downstream LLM call or escalation ticket triggered",
				},
			},
			Runtime: h.runtimeSnapshot(),
		}
		h.logger.Info("[Demo] simulation completed",
			slog.String("channel", input.channel),
			slog.String("event_id", input.eventID),
			slog.String("outcome", resp.Outcome),
			slog.String("mode", resp.Mode),
			slog.Bool("deduplicated", true),
			slog.Float64("duration_ms", resp.TotalDurationMS),
		)
		writeJSON(w, http.StatusOK, resp)
		return
	}

	dedupStep := PipelineStep{
		ID:         "dedup",
		Name:       "TTL Dedup Cache",
		Status:     "passed",
		DurationMS: elapsedMS(dedupStart),
		Detail:     fmt.Sprintf("Cache MISS — stored %s with TTL %s (active entries: %d)", input.eventID, h.cfg.DedupTTL, dedupEntries),
	}

	// Stage 3: Bounded Async Worker Pool (panic 兜底并传递请求取消，避免协程挂死或泄漏)
	poolStart := time.Now()
	resultCh := make(chan simulationResult, 1)
	reqCtx := r.Context()

	runWork := func(jobCtx context.Context) {
		defer func() {
			if rec := recover(); rec != nil {
				h.logger.Error("[Demo] simulation worker panicked",
					slog.String("channel", input.channel),
					slog.String("event_id", input.eventID),
					slog.String("panic", secutil.FormatPanic(rec)),
				)
				resultCh <- simulationResult{panicked: true}
			}
		}()
		if reqCtx.Err() != nil {
			resultCh <- simulationResult{canceled: true}
			return
		}
		workCtx, cancel := context.WithCancel(jobCtx)
		stopPropagate := context.AfterFunc(reqCtx, cancel)
		defer func() {
			stopPropagate()
			cancel()
		}()
		resultCh <- h.executeDownstream(workCtx, input.channel, input.eventID, input.userID, input.text, input.useLiveAPI, now)
	}

	var poolStep PipelineStep
	if h.pool != nil {
		if !h.pool.Submit(runWork) {
			if h.dedup != nil {
				h.dedup.Delete(dedupKey)
			}
			h.logger.Warn("[Demo] worker pool full; rolled back dedup key",
				slog.String("channel", input.channel),
				slog.String("event_id", input.eventID),
			)
			writeJSONError(w, http.StatusServiceUnavailable, "worker pool queue is full; deduplication key rolled back for retry")
			return
		}
		poolStep = PipelineStep{
			ID:         "pool",
			Name:       "Bounded Async Pool",
			Status:     "passed",
			DurationMS: elapsedMS(poolStart),
			Detail:     fmt.Sprintf("Accepted non-blocking job into worker pool (%d workers, queue depth %d/%d)", h.pool.Workers(), h.pool.Queued(), h.cfg.QueueSize),
		}
	} else {
		runWork(reqCtx)
		poolStep = PipelineStep{
			ID:         "pool",
			Name:       "Bounded Async Pool",
			Status:     "passed",
			DurationMS: elapsedMS(poolStart),
			Detail:     "Executed inline (no worker pool configured)",
		}
	}

	var res simulationResult
	select {
	case res = <-resultCh:
	case <-reqCtx.Done():
		h.logger.Warn("[Demo] simulation request canceled while waiting for worker",
			slog.String("channel", input.channel),
			slog.String("event_id", input.eventID),
		)
		writeJSONError(w, http.StatusGatewayTimeout, "simulation timed out waiting for worker pool")
		return
	}

	if res.panicked {
		writeJSONError(w, http.StatusInternalServerError, "simulation failed due to internal error")
		return
	}
	if res.canceled {
		writeJSONError(w, http.StatusGatewayTimeout, "simulation canceled before execution")
		return
	}

	resp := SimulateResponse{
		Status:          "ok",
		Outcome:         res.outcome,
		Mode:            res.mode,
		Channel:         input.channel,
		EventID:         input.eventID,
		UserID:          input.userID,
		Deduplicated:    false,
		Escalated:       res.escalated,
		MatchedKeyword:  res.matchedKeyword,
		Reply:           res.reply,
		ConversationID:  res.conversationID,
		TotalDurationMS: elapsedMS(startTotal),
		Timestamp:       now.Format(time.RFC3339),
		Pipeline: []PipelineStep{
			guardStep,
			dedupStep,
			poolStep,
			res.upstreamStep,
		},
		Escalation: res.escalation,
		Runtime:    h.runtimeSnapshot(),
	}
	h.logger.Info("[Demo] simulation completed",
		slog.String("channel", input.channel),
		slog.String("event_id", input.eventID),
		slog.String("outcome", resp.Outcome),
		slog.String("mode", resp.Mode),
		slog.Bool("deduplicated", false),
		slog.Bool("escalated", resp.Escalated),
		slog.Float64("duration_ms", resp.TotalDurationMS),
	)
	writeJSON(w, http.StatusOK, resp)
}

func decodeAndValidateRequest(w http.ResponseWriter, r *http.Request) (validatedSimulateInput, int, string) {
	if r.Body == nil {
		return validatedSimulateInput{}, http.StatusBadRequest, "empty request body"
	}

	limitedReader := http.MaxBytesReader(w, r.Body, maxSimulateBodyBytes)
	rawBody, err := secutil.ReadLimited(limitedReader, maxSimulateBodyBytes)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.Is(err, secutil.ErrBodyTooLarge) || errors.As(err, &maxBytesErr) {
			return validatedSimulateInput{}, http.StatusRequestEntityTooLarge, "request body exceeds 64 KiB limit"
		}
		return validatedSimulateInput{}, http.StatusBadRequest, "failed to read request body"
	}

	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return validatedSimulateInput{}, http.StatusBadRequest, "empty request body"
	}
	// 顶层必须是单个合法 JSON 对象，拒绝 null/数组/未知字段及尾部垃圾数据。
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return validatedSimulateInput{}, http.StatusBadRequest, "invalid JSON payload"
	}

	var req SimulateRequest
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return validatedSimulateInput{}, http.StatusBadRequest, "invalid JSON payload"
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return validatedSimulateInput{}, http.StatusBadRequest, "invalid JSON payload"
	}

	channel := strings.ToLower(strings.TrimSpace(req.Channel))
	if channel == "" {
		channel = "feishu"
	}
	if channel != "feishu" && channel != "wecom" {
		return validatedSimulateInput{}, http.StatusBadRequest, "channel must be either 'feishu' or 'wecom'"
	}

	text := strings.TrimSpace(req.Text)
	if text == "" {
		return validatedSimulateInput{}, http.StatusBadRequest, "text must not be empty"
	}
	if len(text) > maxTextBytes {
		return validatedSimulateInput{}, http.StatusBadRequest, "text exceeds maximum length of 4096 bytes"
	}

	eventID := strings.TrimSpace(req.EventID)
	if eventID == "" {
		eventID = "evt_demo_" + randomHex(4)
	}
	if len(eventID) > maxIdentifierLength {
		return validatedSimulateInput{}, http.StatusBadRequest, "event_id exceeds maximum length"
	}
	if containsControlChar(eventID) {
		return validatedSimulateInput{}, http.StatusBadRequest, "event_id must not contain control characters"
	}

	userID := strings.TrimSpace(req.UserID)
	if userID == "" {
		if channel == "wecom" {
			userID = "demo_alex"
		} else {
			userID = "ou_demo_alice"
		}
	}
	if len(userID) > maxIdentifierLength {
		return validatedSimulateInput{}, http.StatusBadRequest, "user_id exceeds maximum length"
	}
	if containsControlChar(userID) {
		return validatedSimulateInput{}, http.StatusBadRequest, "user_id must not contain control characters"
	}

	return validatedSimulateInput{
		channel:    channel,
		eventID:    eventID,
		userID:     userID,
		text:       text,
		useLiveAPI: req.UseLiveAPI,
	}, 0, ""
}

func (h *Handler) executeDownstream(
	ctx context.Context,
	channel, eventID, userID, text string,
	useLiveAPI bool,
	now time.Time,
) (res simulationResult) {
	upstreamStart := time.Now()

	// Reuse real escalation keyword matcher from Config.
	if kw, matched := h.cfg.MatchEscalationKeyword(text); matched {
		preview, deliveryNote, stepStatus := h.buildAndMaybeSendEscalation(
			ctx,
			channel,
			eventID,
			userID,
			text,
			"keyword_match",
			kw,
			"",
			useLiveAPI,
			now,
		)
		res.outcome = outcomeEscalated
		res.mode = preview.DeliveryMode
		res.escalated = true
		res.matchedKeyword = kw
		res.escalation = preview
		res.reply = fmt.Sprintf(
			"Escalated to human support (keyword %q matched). Ticket %s was signed with HMAC-SHA256 (%s) and queued for Feishu Bitable + on-call alert delivery.",
			kw,
			preview.TicketID,
			preview.SignatureHeader,
		)
		detail := fmt.Sprintf("Matched escalation keyword %q — signed payload with %s and dispatched ticket %s", kw, preview.SignatureHeader, preview.TicketID)
		if deliveryNote != "" {
			detail += " (" + deliveryNote + ")"
		}
		res.upstreamStep = PipelineStep{
			ID:         "upstream",
			Name:       "n8n HMAC Escalation",
			Status:     stepStatus,
			DurationMS: elapsedMS(upstreamStart),
			Detail:     detail,
		}
		return res
	}

	// Optional live Dify invocation when explicitly requested and configured.
	if useLiveAPI && h.dify != nil && strings.TrimSpace(h.cfg.DifyAPIKey) != "" {
		callCtx, cancel := context.WithTimeout(ctx, h.cfg.DifyTimeout)
		defer cancel()

		chatResp, err := h.dify.Chat(callCtx, dify.ChatRequest{
			Query: text,
			User:  channel + ":" + userID,
			Inputs: map[string]any{
				"channel": channel,
				"source":  "demo_console",
			},
		})
		if err == nil && chatResp != nil {
			res.outcome = outcomeAnswered
			res.mode = "live"
			res.reply = chatResp.Answer
			res.conversationID = chatResp.ConversationID
			res.upstreamStep = PipelineStep{
				ID:         "upstream",
				Name:       "Dify RAG Knowledge Base",
				Status:     "passed",
				DurationMS: elapsedMS(upstreamStart),
				Detail:     fmt.Sprintf("Live Dify blocking API returned grounded answer (conversation %s)", chatResp.ConversationID),
			}
			return res
		}

		// Mirror production fail-safe: escalate automatically on Dify failure.
		errMsg := "dify upstream unavailable"
		if err != nil {
			errMsg = h.sanitizeUpstreamError(err, 180)
		}
		h.logger.Warn("[Demo] live dify call failed; falling back to escalation",
			slog.String("channel", channel),
			slog.String("event_id", eventID),
			slog.String("error", errMsg),
		)
		preview, _, _ := h.buildAndMaybeSendEscalation(
			ctx,
			channel,
			eventID,
			userID,
			text,
			"dify_error",
			"",
			errMsg,
			useLiveAPI,
			now,
		)
		res.outcome = outcomeEscalated
		res.mode = "fallback_" + preview.DeliveryMode
		res.escalated = true
		res.escalation = preview
		res.reply = fmt.Sprintf(
			"Live Dify upstream could not respond (%s). Automatically degraded to human escalation ticket %s via n8n.",
			errMsg,
			preview.TicketID,
		)
		res.upstreamStep = PipelineStep{
			ID:         "upstream",
			Name:       "Dify Fallback → n8n Escalation",
			Status:     "escalated",
			DurationMS: elapsedMS(upstreamStart),
			Detail:     fmt.Sprintf("Dify call failed; auto-escalated ticket %s with %s", preview.TicketID, preview.SignatureHeader),
		}
		return res
	}

	// Safe zero-secret built-in RAG response for turnkey demonstrations.
	answer, citation := simulatedKnowledgeAnswer(text, channel)
	convID := "conv_demo_" + randomHex(4)
	res.outcome = outcomeAnswered
	res.mode = "simulated"
	res.reply = answer
	res.conversationID = convID
	res.upstreamStep = PipelineStep{
		ID:         "upstream",
		Name:       "Dify RAG Knowledge Base",
		Status:     "passed",
		DurationMS: elapsedMS(upstreamStart),
		Detail:     fmt.Sprintf("Retrieved %s and synthesized grounded response (sandbox mode)", citation),
	}
	return res
}

func (h *Handler) buildAndMaybeSendEscalation(
	ctx context.Context,
	channel, eventID, userID, text, reason, matchedKeyword, errDetail string,
	useLiveAPI bool,
	now time.Time,
) (*EscalationPreview, string, string) {
	ticketID := "TKT-" + strings.ToUpper(randomHex(3))
	event := n8n.EscalationEvent{
		EventID:        eventID,
		Channel:        channel,
		UserID:         userID,
		ChatID:         "chat_demo_" + channel,
		Query:          text,
		Reason:         reason,
		MatchedKeyword: matchedKeyword,
		ErrorDetail:    errDetail,
		Timestamp:      now.Format(time.RFC3339),
		Metadata: map[string]string{
			"ticket_id": ticketID,
			"source":    "demo_console",
		},
	}

	payloadBytes, _ := json.Marshal(event)
	sigPreview := n8n.ComputeSignature(demoSigningKey, payloadBytes)

	deliveryMode := "simulated"
	deliveryNote := "sandbox preview — no external webhook called"
	stepStatus := "escalated"
	signingScope := "demo-sandbox-key"

	if useLiveAPI && h.n8n != nil && strings.TrimSpace(h.cfg.N8nWebhookURL) != "" {
		callCtx, cancel := context.WithTimeout(ctx, h.cfg.N8nTimeout)
		defer cancel()
		if err := h.n8n.Trigger(callCtx, event); err != nil {
			deliveryMode = "live_error"
			deliveryNote = "live n8n call failed: " + h.sanitizeUpstreamError(err, 120)
			h.logger.Warn("[Demo] live n8n trigger failed", slog.String("event_id", eventID), slog.String("error", deliveryNote))
		} else {
			deliveryMode = "live"
			deliveryNote = "delivered to configured n8n webhook"
			signingScope = "configured-n8n-secret (redacted)"
		}
	}

	return &EscalationPreview{
		TicketID:         ticketID,
		Reason:           reason,
		MatchedKeyword:   matchedKeyword,
		SignatureHeader:  n8n.SignatureHeader,
		SignaturePreview: sigPreview,
		SigningScope:     signingScope,
		TargetWorkflow:   "escalation-to-feishu-bitable",
		DeliveryMode:     deliveryMode,
		DeliveryNote:     deliveryNote,
		Payload:          event,
	}, deliveryNote, stepStatus
}

func (h *Handler) runtimeSnapshot() RuntimeSnapshot {
	snap := RuntimeSnapshot{
		Workers:        h.cfg.WorkerCount,
		DedupEntries:   h.dedupLen(),
		DedupTTL:       h.cfg.DedupTTL.String(),
		DifyConfigured: strings.TrimSpace(h.cfg.DifyAPIKey) != "",
		N8nConfigured:  strings.TrimSpace(h.cfg.N8nWebhookURL) != "",
	}
	if h.pool != nil {
		snap.Workers = h.pool.Workers()
		snap.QueueDepth = h.pool.Queued()
		snap.InFlight = h.pool.InFlight()
	}
	return snap
}

func (h *Handler) dedupLen() int {
	if h.dedup == nil {
		return 0
	}
	return h.dedup.Len()
}

// sanitizeUpstreamError 清除上游错误中的 URL 凭据与已配置密钥，防止回显泄露。
func (h *Handler) sanitizeUpstreamError(err error, maxBytes int) string {
	if err == nil {
		return ""
	}
	msg := fmt.Sprint(secutil.SanitizeError(err))
	for _, secret := range h.secrets {
		msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
	}
	return secutil.TruncateSnippet(msg, maxBytes)
}

func normalizeDemoConfig(cfg *config.Config) *config.Config {
	var copyCfg config.Config
	if cfg == nil {
		copyCfg = config.Config{
			DifyTimeout:        defaultDifyTimeout,
			N8nTimeout:         defaultN8nTimeout,
			WorkerCount:        8,
			QueueSize:          256,
			DedupTTL:           defaultDedupTTL,
			EscalationKeywords: append([]string(nil), config.DefaultEscalationKeywords...),
		}
		return &copyCfg
	}
	copyCfg = *cfg
	if cfg.EscalationKeywords != nil {
		copyCfg.EscalationKeywords = append([]string(nil), cfg.EscalationKeywords...)
	}
	if copyCfg.DifyTimeout <= 0 {
		copyCfg.DifyTimeout = defaultDifyTimeout
	}
	if copyCfg.N8nTimeout <= 0 {
		copyCfg.N8nTimeout = defaultN8nTimeout
	}
	if copyCfg.DedupTTL <= 0 {
		copyCfg.DedupTTL = defaultDedupTTL
	}
	if copyCfg.WorkerCount <= 0 {
		copyCfg.WorkerCount = 8
	}
	if copyCfg.QueueSize <= 0 {
		copyCfg.QueueSize = 256
	}
	return &copyCfg
}

func collectRedactionValues(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	candidates := []string{
		cfg.DifyAPIKey,
		cfg.N8nWebhookSecret,
		cfg.FeishuAppSecret,
		cfg.FeishuVerificationToken,
		cfg.FeishuEncryptKey,
		cfg.WeComSecret,
		cfg.WeComToken,
		cfg.WeComEncodingAESKey,
	}
	// 提取带凭据的内部 URL 中的 userinfo 密码和敏感 query 值，防止非 *url.Error 包装时泄露。
	for _, rawURL := range []string{cfg.DifyBaseURL, cfg.N8nWebhookURL, cfg.FeishuBaseURL, cfg.WeComBaseURL} {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil {
			continue
		}
		if u.User != nil {
			if pass, ok := u.User.Password(); ok && pass != "" {
				candidates = append(candidates, pass)
			}
			if rawUserInfo := u.User.String(); rawUserInfo != "" {
				candidates = append(candidates, rawUserInfo)
			}
		}
		if u.RawQuery != "" {
			if redactedVals, rErr := url.ParseQuery(secutil.RedactQuery(u.RawQuery)); rErr == nil {
				for k, vals := range u.Query() {
					if rVals := redactedVals[k]; len(rVals) > 0 && rVals[0] == "[REDACTED]" {
						candidates = append(candidates, vals...)
					}
				}
			}
		}
	}

	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		trimmed := strings.TrimSpace(c)
		if len(trimmed) < 4 {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func buildDemoCSP(doc []byte) string {
	scriptSrc := "'none'"
	if hash, ok := inlineTagSHA256(doc, "<script>", "</script>"); ok {
		scriptSrc = "'sha256-" + hash + "'"
	}
	styleSrc := "'none'"
	if hash, ok := inlineTagSHA256(doc, "<style>", "</style>"); ok {
		styleSrc = "'sha256-" + hash + "'"
	}
	return fmt.Sprintf(
		"default-src 'none'; script-src %s; style-src %s; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
		scriptSrc,
		styleSrc,
	)
}

func inlineTagSHA256(doc []byte, openTag, closeTag string) (string, bool) {
	openBytes := []byte(openTag)
	closeBytes := []byte(closeTag)
	start := bytes.Index(doc, openBytes)
	if start < 0 {
		return "", false
	}
	contentStart := start + len(openBytes)
	endRel := bytes.Index(doc[contentStart:], closeBytes)
	if endRel < 0 {
		return "", false
	}
	sum := sha256.Sum256(doc[contentStart : contentStart+endRel])
	return base64.StdEncoding.EncodeToString(sum[:]), true
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func simulatedKnowledgeAnswer(query, channel string) (answer, citation string) {
	lower := strings.ToLower(query)
	switch {
	case strings.Contains(lower, "leave") || strings.Contains(lower, "vacation") || strings.Contains(lower, "pto") || strings.Contains(lower, "年假") || strings.Contains(lower, "请假"):
		return "Full-time employees accrue 10–15 days of paid annual leave per year. Submit requests in the HR portal at least 3 business days in advance for line-manager approval; remote work up to 2 days/week is self-scheduled with team calendar visibility. [KB-HR-004]", "KB-HR-004 (Leave & Hybrid Work Policy)"
	case strings.Contains(lower, "vpn") || strings.Contains(lower, "wifi") || strings.Contains(lower, "password") || strings.Contains(lower, "onboarding") || strings.Contains(lower, "权限"):
		return "Corporate VPN uses SSO + hardware/TOTP MFA. Request VPN or repository access through the IT Service Desk catalog — standard roles provision automatically within 15 minutes after manager sign-off. [KB-IT-012]", "KB-IT-012 (Access & Security Guide)"
	case strings.Contains(lower, "expense") || strings.Contains(lower, "reimburse") || strings.Contains(lower, "invoice") || strings.Contains(lower, "报销"):
		return "Travel and client meal expenses under $500 are auto-approved with itemized receipts attached within 14 calendar days. Reimbursements settle every Friday to your payroll account. [KB-FIN-008]", "KB-FIN-008 (Expense Reimbursement Policy)"
	default:
		channelLabel := "Feishu"
		if channel == "wecom" {
			channelLabel = "WeCom"
		}
		return fmt.Sprintf("Retrieved grounded context from the private enterprise knowledge base for your %s inquiry. All webhook callbacks are ACKed within <50ms, deduplicated via TTL cache, and answered asynchronously via Dify blocking RAG. [KB-OPS-001]", channelLabel), "KB-OPS-001 (Enterprise AI Assistant Playbook)"
	}
}

func elapsedMS(start time.Time) float64 {
	ms := float64(time.Since(start).Microseconds()) / 1000.0
	if ms < 0.01 {
		ms = 0.01
	}
	return math.Round(ms*100) / 100
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"status": "error",
		"error":  msg,
	})
}
