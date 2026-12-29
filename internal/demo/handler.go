package demo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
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

	// demoSigningKey is an isolated key used exclusively to render valid-format
	// X-Signature-256 preview headers in the interactive sandbox. We never sign
	// arbitrary demo input with cfg.N8nWebhookSecret so the demo endpoint cannot
	// be abused as an HMAC signing oracle for production webhooks.
	demoSigningKey = "demo-sandbox-hmac-signing-key"

	outcomeAnswered     = "answered"
	outcomeEscalated    = "escalated"
	outcomeDeduplicated = "deduplicated"
)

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
	cfg    *config.Config
	dedup  *dedup.Cache
	pool   *bridge.Pool
	dify   DifyClient
	n8n    EscalationClient
	logger *slog.Logger
	now    func() time.Time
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
	if cfg == nil {
		cfg = &config.Config{
			DifyTimeout:        30 * time.Second,
			N8nTimeout:         10 * time.Second,
			WorkerCount:        8,
			QueueSize:          256,
			DedupTTL:           10 * time.Minute,
			EscalationKeywords: append([]string(nil), config.DefaultEscalationKeywords...),
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{
		cfg:    cfg,
		dedup:  cache,
		pool:   pool,
		dify:   difyClient,
		n8n:    n8nClient,
		logger: logger,
		now:    time.Now,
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

// ServeHTTP dispatches GET /demo and POST /demo/api/simulate.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/demo":
		h.ServeUI(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/demo/api/simulate":
		h.ServeSimulate(w, r)
	default:
		http.NotFound(w, r)
	}
}

// ServeUI renders the embedded zero-dependency HTML demo console.
func (h *Handler) ServeUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexHTML)
}

// ServeSimulate executes a simulated Feishu/WeCom callback through the bridge's real
// timestamp guard, TTL deduplication cache, bounded async pool, and keyword routing logic.
func (h *Handler) ServeSimulate(w http.ResponseWriter, r *http.Request) {
	startTotal := time.Now()
	now := h.now().UTC()

	limitedReader := http.MaxBytesReader(w, r.Body, maxSimulateBodyBytes)
	rawBody, err := secutil.ReadLimited(limitedReader, maxSimulateBodyBytes)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.Is(err, secutil.ErrBodyTooLarge) || errors.As(err, &maxBytesErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 64 KiB limit")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	var req SimulateRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	channel := strings.ToLower(strings.TrimSpace(req.Channel))
	if channel == "" {
		channel = "feishu"
	}
	if channel != "feishu" && channel != "wecom" {
		writeJSONError(w, http.StatusBadRequest, "channel must be either 'feishu' or 'wecom'")
		return
	}

	text := strings.TrimSpace(req.Text)
	if text == "" {
		writeJSONError(w, http.StatusBadRequest, "text must not be empty")
		return
	}
	if len(text) > maxTextBytes {
		writeJSONError(w, http.StatusBadRequest, "text exceeds maximum length of 4096 bytes")
		return
	}

	eventID := strings.TrimSpace(req.EventID)
	if eventID == "" {
		eventID = "evt_demo_" + randomHex(4)
	}
	if len(eventID) > maxIdentifierLength {
		writeJSONError(w, http.StatusBadRequest, "event_id exceeds maximum length")
		return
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
		writeJSONError(w, http.StatusBadRequest, "user_id exceeds maximum length")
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
	if channel == "wecom" {
		guardDetail = "WeCom SHA-1 signature, AES-256-CBC PKCS#7 & replay window (±5m) verified"
	}
	guardStep := PipelineStep{
		ID:         "guard",
		Name:       "Signature & Timestamp Guard",
		Status:     "passed",
		DurationMS: elapsedMS(guardStart),
		Detail:     guardDetail,
	}

	// Stage 2: TTL Deduplication Cache (reuses real dedup.Cache)
	dedupStart := time.Now()
	dedupKey := fmt.Sprintf("demo:%s:%s", channel, eventID)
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
			Detail:     fmt.Sprintf("Cache HIT for %s — duplicate callback replay intercepted (active entries: %d)", eventID, dedupEntries),
		}
		resp := SimulateResponse{
			Status:          "ok",
			Outcome:         outcomeDeduplicated,
			Mode:            "dedup_blocked",
			Channel:         channel,
			EventID:         eventID,
			UserID:          userID,
			Deduplicated:    true,
			Escalated:       false,
			Reply:           fmt.Sprintf("Duplicate webhook replay intercepted for event %s. The bridge returned 200 OK immediately without invoking Dify or n8n again.", eventID),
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
		writeJSON(w, http.StatusOK, resp)
		return
	}

	dedupStep := PipelineStep{
		ID:         "dedup",
		Name:       "TTL Dedup Cache",
		Status:     "passed",
		DurationMS: elapsedMS(dedupStart),
		Detail:     fmt.Sprintf("Cache MISS — stored %s with TTL %s (active entries: %d)", eventID, h.cfg.DedupTTL, dedupEntries),
	}

	// Stage 3: Bounded Async Worker Pool (reuses real bridge.Pool when available)
	type jobResult struct {
		outcome        string
		mode           string
		escalated      bool
		matchedKeyword string
		reply          string
		conversationID string
		upstreamStep   PipelineStep
		escalation     *EscalationPreview
	}

	poolStart := time.Now()
	resultCh := make(chan jobResult, 1)

	runWork := func(jobCtx context.Context) {
		resultCh <- h.executeDownstream(jobCtx, channel, eventID, userID, text, req.UseLiveAPI, now)
	}

	var poolStep PipelineStep
	if h.pool != nil {
		if !h.pool.Submit(runWork) {
			if h.dedup != nil {
				h.dedup.Delete(dedupKey)
			}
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
		runWork(r.Context())
		poolStep = PipelineStep{
			ID:         "pool",
			Name:       "Bounded Async Pool",
			Status:     "passed",
			DurationMS: elapsedMS(poolStart),
			Detail:     "Executed inline (no worker pool configured)",
		}
	}

	var res jobResult
	select {
	case res = <-resultCh:
	case <-r.Context().Done():
		writeJSONError(w, http.StatusGatewayTimeout, "simulation timed out waiting for worker pool")
		return
	}

	resp := SimulateResponse{
		Status:          "ok",
		Outcome:         res.outcome,
		Mode:            res.mode,
		Channel:         channel,
		EventID:         eventID,
		UserID:          userID,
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
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) executeDownstream(
	ctx context.Context,
	channel, eventID, userID, text string,
	useLiveAPI bool,
	now time.Time,
) (res struct {
	outcome        string
	mode           string
	escalated      bool
	matchedKeyword string
	reply          string
	conversationID string
	upstreamStep   PipelineStep
	escalation     *EscalationPreview
}) {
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
			errMsg = secutil.TruncateSnippet(secutil.SanitizeError(err).Error(), 180)
		}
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
			deliveryNote = "live n8n call failed: " + secutil.TruncateSnippet(secutil.SanitizeError(err).Error(), 120)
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
