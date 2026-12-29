package n8n

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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
