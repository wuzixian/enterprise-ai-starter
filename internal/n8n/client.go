package n8n

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/secutil"
)

const (
	// SignatureHeader is the HTTP header carrying the HMAC-SHA256 signature.
	SignatureHeader = "X-Signature-256"

	defaultTimeout          = 10 * time.Second
	defaultMaxRetries       = 2
	defaultBaseBackoff      = 200 * time.Millisecond
	maxRetryBackoff         = 10 * time.Second
	defaultMaxResponseBytes = 64 << 10 // 64 KiB
)

// ErrNotConfigured is returned when no n8n webhook URL has been configured.
var ErrNotConfigured = errors.New("n8n webhook url is not configured")

// EscalationEvent represents a human-handoff or fallback ticket event sent to n8n.
type EscalationEvent struct {
	EventID        string            `json:"event_id"`
	Channel        string            `json:"channel"`
	UserID         string            `json:"user_id"`
	ChatID         string            `json:"chat_id,omitempty"`
	Query          string            `json:"query"`
	Reason         string            `json:"reason"`
	MatchedKeyword string            `json:"matched_keyword,omitempty"`
	ErrorDetail    string            `json:"error_detail,omitempty"`
	ConversationID string            `json:"conversation_id,omitempty"`
	Timestamp      string            `json:"timestamp"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// Option customizes a Client.
type Option func(*Client)

// WithHTTPClient injects a custom *http.Client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout configures the default HTTP client timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithMaxRetries sets the number of retry attempts after an initial failure.
func WithMaxRetries(n int) Option {
	return func(c *Client) {
		if n >= 0 {
			c.maxRetries = n
		}
	}
}

// WithBaseBackoff sets the initial retry backoff duration (doubles per attempt, capped at 10s).
func WithBaseBackoff(d time.Duration) Option {
	return func(c *Client) {
		if d >= 0 {
			c.baseBackoff = d
		}
	}
}

// Client triggers n8n webhooks with optional HMAC-SHA256 signatures and retries.
type Client struct {
	webhookURL  string
	secret      string
	timeout     time.Duration
	maxRetries  int
	baseBackoff time.Duration
	httpClient  *http.Client
}

// NewClient creates an n8n webhook client.
func NewClient(webhookURL, secret string, opts ...Option) *Client {
	c := &Client{
		webhookURL:  strings.TrimSpace(webhookURL),
		secret:      strings.TrimSpace(secret),
		timeout:     defaultTimeout,
		maxRetries:  defaultMaxRetries,
		baseBackoff: defaultBaseBackoff,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: c.timeout}
	}
	return c
}

// Trigger sends an escalation event to the configured n8n webhook.
func (c *Client) Trigger(ctx context.Context, event EscalationEvent) error {
	if c == nil {
		return errors.New("n8n client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.webhookURL == "" {
		return ErrNotConfigured
	}
	if event.Timestamp == "" {
		event.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal n8n event: %w", err)
	}

	var sig string
	if c.secret != "" {
		sig = ComputeSignature(c.secret, payload)
	}

	var lastErr error
	attempts := c.maxRetries + 1
	backoff := c.baseBackoff
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := sleepWithContext(ctx, backoff); err != nil {
				return fmt.Errorf("n8n retry cancelled: %w", err)
			}
			// Double without bit-shift overflow, capped at maxRetryBackoff.
			if backoff > 0 {
				if backoff > maxRetryBackoff/2 {
					backoff = maxRetryBackoff
				} else {
					backoff *= 2
				}
			}
		}

		retryable, err := c.doOnce(ctx, payload, sig)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable {
			return lastErr
		}
	}
	return fmt.Errorf("n8n webhook failed after %d attempt(s): %w", attempts, lastErr)
}

func (c *Client) doOnce(ctx context.Context, payload []byte, sig string) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.webhookURL, bytes.NewReader(payload))
	if err != nil {
		return false, fmt.Errorf("build n8n request: %w", secutil.SanitizeError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	if sig != "" {
		req.Header.Set(SignatureHeader, sig)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		// Stop retrying immediately if the caller's own context expired or was cancelled.
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return true, fmt.Errorf("post n8n webhook: %w", secutil.SanitizeError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := secutil.ReadLimited(resp.Body, defaultMaxResponseBytes)
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return false, nil
	}

	snippet := secutil.TruncateSnippet(string(body), 256)
	if readErr != nil && !errors.Is(readErr, secutil.ErrBodyTooLarge) && snippet == "" {
		snippet = readErr.Error()
	}
	statusErr := fmt.Errorf("n8n webhook returned status %d: %s", resp.StatusCode, snippet)

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
		return true, statusErr
	}
	return false, statusErr
}

// ComputeSignature returns the X-Signature-256 header value ("sha256=<hex>").
func ComputeSignature(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature validates an X-Signature-256 header in constant time.
func VerifySignature(secret string, payload []byte, sigHeader string) bool {
	if secret == "" || sigHeader == "" {
		return false
	}
	expected := ComputeSignature(secret, payload)
	actual := strings.ToLower(strings.TrimSpace(sigHeader))
	return secutil.ConstantTimeEqual(expected, actual)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
