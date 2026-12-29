package n8n

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTriggerSignsAndSucceedsWithRetry(t *testing.T) {
	const secret = "webhook-hmac-secret"
	var attempts atomic.Int32
	var lastSig string
	var lastBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		body, _ := io.ReadAll(r.Body)
		lastBody = body
		lastSig = r.Header.Get(SignatureHeader)

		if n < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary outage"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	client := NewClient(
		srv.URL,
		secret,
		WithHTTPClient(srv.Client()),
		WithMaxRetries(2),
		WithBaseBackoff(5*time.Millisecond),
	)

	err := client.Trigger(context.Background(), EscalationEvent{
		EventID:        "evt-99",
		Channel:        "feishu",
		UserID:         "ou_abc",
		Query:          "请转人工",
		Reason:         "keyword_match",
		MatchedKeyword: "转人工",
	})
	if err != nil {
		t.Fatalf("Trigger() error: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2", attempts.Load())
	}
	if !VerifySignature(secret, lastBody, lastSig) {
		t.Fatalf("signature %q failed verification", lastSig)
	}
	if VerifySignature("wrong-secret", lastBody, lastSig) {
		t.Fatal("wrong secret should not verify")
	}
}

func TestTriggerNoRetryOn400(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad payload"))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "", WithHTTPClient(srv.Client()), WithMaxRetries(3), WithBaseBackoff(time.Millisecond))
	err := client.Trigger(context.Background(), EscalationEvent{EventID: "e1", Query: "test"})
	if err == nil {
		t.Fatal("expected error on 400")
	}
	if attempts.Load() != 1 {
		t.Fatalf("attempts = %d, want 1 (no retry on 400)", attempts.Load())
	}
}

func TestTriggerNotConfigured(t *testing.T) {
	client := NewClient("", "")
	if err := client.Trigger(context.Background(), EscalationEvent{}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}
}

func TestTriggerStopsOnParentDeadlineAndSanitizesURLErrors(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		time.Sleep(80 * time.Millisecond)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "sec", WithHTTPClient(srv.Client()), WithMaxRetries(5), WithBaseBackoff(0))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	err := client.Trigger(ctx, EscalationEvent{EventID: "e-deadline", Query: "q"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected no retry after parent context deadline, got %d attempts", attempts.Load())
	}

	// Ensure URL query secrets never leak in error messages.
	badClient := NewClient("http://user:N8N_PASS@127.0.0.1:1/webhook?token=N8N_QS_SECRET", "sec", WithTimeout(40*time.Millisecond), WithMaxRetries(0))
	err = badClient.Trigger(context.Background(), EscalationEvent{EventID: "e-scrub", Query: "q"})
	if err == nil {
		t.Fatal("expected error for unreachable webhook")
	}
	if strings.Contains(err.Error(), "N8N_PASS") || strings.Contains(err.Error(), "N8N_QS_SECRET") {
		t.Fatalf("webhook URL secret leaked into error: %v", err)
	}

	// Uppercase hex signature verification.
	sig := strings.ToUpper(ComputeSignature("sec", []byte("body")))
	if !VerifySignature("sec", []byte("body"), sig) {
		t.Fatal("expected case-insensitive hex signature verification to succeed")
	}

	var nilClient *Client
	if err := nilClient.Trigger(context.Background(), EscalationEvent{}); err == nil {
		t.Fatal("expected error from nil Client")
	}
}
