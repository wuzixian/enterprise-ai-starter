package dify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/wuzixian/enterprise-ai-starter/internal/secutil"
)

const (
	defaultTimeout          = 30 * time.Second
	defaultMaxResponseBytes = 2 << 20 // 2 MiB
)

// ErrResponseTooLarge indicates the upstream Dify response exceeded the configured safety cap.
var ErrResponseTooLarge = errors.New("dify response body exceeds maximum allowed size")

// APIError captures a non-2xx error returned by the Dify API.
type APIError struct {
	StatusCode int
	Code       string `json:"code"`
	Message    string `json:"message"`
	RawBody    string `json:"-"`
}

func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return fmt.Sprintf("dify api error (status=%d, code=%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("dify api error (status=%d): %s", e.StatusCode, e.RawBody)
}

// ChatRequest is the request payload for Dify's /chat-messages endpoint.
type ChatRequest struct {
	Inputs         map[string]any `json:"inputs"`
	Query          string         `json:"query"`
	ResponseMode   string         `json:"response_mode"`
	ConversationID string         `json:"conversation_id,omitempty"`
	User           string         `json:"user"`
}

// ChatResponse is the structured response from Dify's blocking /chat-messages API.
type ChatResponse struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
	Mode           string `json:"mode"`
	Answer         string `json:"answer"`
	CreatedAt      int64  `json:"created_at"`
}

// Option customizes a Client.
type Option func(*Client)

// WithHTTPClient injects a custom *http.Client (for custom transports or offline tests).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout sets the timeout on the default HTTP client.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithMaxResponseBytes sets the upper bound for reading Dify response bodies.
func WithMaxResponseBytes(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxResponseBytes = n
		}
	}
}

// Client calls Dify's Chat Messages API in blocking mode.
type Client struct {
	baseURL          string
	apiKey           string
	timeout          time.Duration
	maxResponseBytes int64
	httpClient       *http.Client
}

// NewClient creates a Dify Chat API client.
func NewClient(baseURL, apiKey string, opts ...Option) *Client {
	c := &Client{
		baseURL:          strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:           strings.TrimSpace(apiKey),
		timeout:          defaultTimeout,
		maxResponseBytes: defaultMaxResponseBytes,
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

// Chat sends a user query to Dify in blocking mode and returns the parsed answer.
func (c *Client) Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	if c == nil {
		return nil, errors.New("dify client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(c.baseURL) == "" {
		return nil, errors.New("dify base url is not configured")
	}
	if strings.TrimSpace(req.Query) == "" {
		return nil, errors.New("dify query must not be empty")
	}
	if strings.TrimSpace(req.User) == "" {
		req.User = "anonymous"
	}
	if req.Inputs == nil {
		req.Inputs = map[string]any{}
	}
	req.ResponseMode = "blocking"

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal dify request: %w", err)
	}

	endpoint := c.baseURL + "/chat-messages"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build dify request: %w", secutil.SanitizeError(err))
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("send dify request: %w", secutil.SanitizeError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := secutil.ReadLimited(resp.Body, c.maxResponseBytes)
	if err != nil {
		if errors.Is(err, secutil.ErrBodyTooLarge) {
			return nil, ErrResponseTooLarge
		}
		return nil, fmt.Errorf("read dify response: %w", err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			RawBody:    secutil.TruncateSnippet(string(body), 512),
		}
		_ = json.Unmarshal(body, apiErr)
		return nil, apiErr
	}

	var out ChatResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode dify response: %w", err)
	}
	if strings.TrimSpace(out.Answer) == "" {
		return nil, errors.New("dify returned empty answer")
	}
	return &out, nil
}
