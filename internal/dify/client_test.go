package dify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChatSuccess(t *testing.T) {
	var gotAuth string
	var gotReq ChatRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat-messages" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"message_id": "msg-101",
			"conversation_id": "conv-202",
			"mode": "chat",
			"answer": "请登录内部 OA 提交报销单。",
			"created_at": 1730000000
		}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL+"/v1", "app-secret-key", WithHTTPClient(srv.Client()))
	resp, err := client.Chat(context.Background(), ChatRequest{
		Query: "如何报销差旅费？",
		User:  "feishu:ou_123",
	})
	if err != nil {
		t.Fatalf("Chat() error: %v", err)
	}

	if gotAuth != "Bearer app-secret-key" {
		t.Fatalf("Authorization = %q, want Bearer app-secret-key", gotAuth)
	}
	if gotReq.ResponseMode != "blocking" {
		t.Fatalf("ResponseMode = %q, want blocking", gotReq.ResponseMode)
	}
	if resp.Answer != "请登录内部 OA 提交报销单。" || resp.ConversationID != "conv-202" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestChatAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"code":"rate_limit_exceeded","message":"too many requests"}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "k", WithHTTPClient(srv.Client()))
	_, err := client.Chat(context.Background(), ChatRequest{Query: "hi", User: "u1"})
	if err == nil {
		t.Fatal("expected error on 429")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusTooManyRequests || apiErr.Code != "rate_limit_exceeded" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
}

func TestChatResponseSizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"answer":"` + strings.Repeat("A", 2048) + `"}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "k", WithHTTPClient(srv.Client()), WithMaxResponseBytes(512))
	_, err := client.Chat(context.Background(), ChatRequest{Query: "hi", User: "u1"})
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestChatTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte(`{"answer":"late"}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "k", WithTimeout(30*time.Millisecond))
	_, err := client.Chat(context.Background(), ChatRequest{Query: "slow", User: "u1"})
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestChatSanitizesURLErrorAndRejectsMalformedResponses(t *testing.T) {
	// URL credentials must never appear in transport error strings.
	badClient := NewClient("http://user:DIFY_URL_SECRET@127.0.0.1:1/v1?api_key=DIFY_QS_SECRET", "k", WithTimeout(50*time.Millisecond))
	_, err := badClient.Chat(context.Background(), ChatRequest{Query: "hi", User: "u1"})
	if err == nil {
		t.Fatal("expected connection error")
	}
	if strings.Contains(err.Error(), "DIFY_URL_SECRET") || strings.Contains(err.Error(), "DIFY_QS_SECRET") {
		t.Fatalf("URL credentials leaked in dify error: %v", err)
	}

	// Malformed 200 responses must never succeed silently.
	malformedBodies := []string{
		"",
		"<html>502 Bad Gateway</html>",
		`{"answer":"ok"} trailing`,
		`{"answer":"   "}`,
	}
	for _, body := range malformedBodies {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		}))
		c := NewClient(srv.URL, "k", WithHTTPClient(srv.Client()))
		_, err := c.Chat(context.Background(), ChatRequest{Query: "q", User: "u1"})
		srv.Close()
		if err == nil {
			t.Fatalf("expected error for malformed 200 body %q", body)
		}
	}

	// Nil receiver guards.
	var nilAPI *APIError
	if nilAPI.Error() != "<nil>" {
		t.Fatalf("nil APIError.Error() = %q", nilAPI.Error())
	}
	var nilClient *Client
	if _, err := nilClient.Chat(context.Background(), ChatRequest{Query: "q"}); err == nil {
		t.Fatal("expected error from nil Client")
	}
}
