package config

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestLoadPrecedenceFlagOverEnvOverDefault(t *testing.T) {
	envMap := map[string]string{
		"BRIDGE_LISTEN_ADDR":         "0.0.0.0:9000",
		"DIFY_BASE_URL":              "http://env-dify:8080/v1/",
		"DIFY_API_KEY":               "env-dify-secret",
		"N8N_WEBHOOK_URL":            "http://env-n8n:5678/webhook/escalate",
		"N8N_WEBHOOK_SECRET":         "env-n8n-secret",
		"FEISHU_APP_ID":              "cli_env_app",
		"FEISHU_APP_SECRET":          "env-feishu-secret",
		"FEISHU_VERIFICATION_TOKEN":  "env-verify-token",
		"FEISHU_ENCRYPT_KEY":         "env-encrypt-key",
		"WECOM_CORP_ID":              "ww_env_corp",
		"WECOM_AGENT_ID":             "1000002",
		"WECOM_SECRET":               "env-wecom-secret",
		"WECOM_TOKEN":                "env-wecom-token",
		"WECOM_ENCODING_AES_KEY":     strings.Repeat("a", 43),
		"BRIDGE_WORKER_COUNT":        "12",
		"BRIDGE_QUEUE_SIZE":          "512",
		"BRIDGE_DEDUP_TTL":           "5m",
		"BRIDGE_ESCALATION_KEYWORDS": "人工,VIP,投诉",
		"BRIDGE_DEMO_ENABLED":        "true",
	}

	args := []string{
		"-listen", "127.0.0.1:9999",
		"-dify-api-key", "flag-dify-secret",
		"-worker-count", "4",
		"-escalation-keywords", "人工,投诉,人工",
		"--demo-enabled=false",
	}

	cfg, err := Load(args, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.ListenAddr != "127.0.0.1:9999" {
		t.Fatalf("ListenAddr = %q, want flag value 127.0.0.1:9999", cfg.ListenAddr)
	}
	if cfg.DifyAPIKey != "flag-dify-secret" {
		t.Fatalf("DifyAPIKey = %q, want flag override", cfg.DifyAPIKey)
	}
	if cfg.DifyBaseURL != "http://env-dify:8080/v1" {
		t.Fatalf("DifyBaseURL = %q, want trimmed env value", cfg.DifyBaseURL)
	}
	if cfg.WorkerCount != 4 {
		t.Fatalf("WorkerCount = %d, want 4", cfg.WorkerCount)
	}
	if cfg.QueueSize != 512 {
		t.Fatalf("QueueSize = %d, want env value 512", cfg.QueueSize)
	}
	if cfg.DedupTTL != 5*time.Minute {
		t.Fatalf("DedupTTL = %v, want 5m", cfg.DedupTTL)
	}
	if cfg.WeComAgentID != 1000002 {
		t.Fatalf("WeComAgentID = %d, want 1000002", cfg.WeComAgentID)
	}
	if len(cfg.EscalationKeywords) != 2 {
		t.Fatalf("EscalationKeywords = %v, want deduplicated 2 entries", cfg.EscalationKeywords)
	}
	if cfg.DemoEnabled {
		t.Fatalf("DemoEnabled = true, want flag override false")
	}
}

func TestLoadDemoEnabledEnvAndDefault(t *testing.T) {
	cfgDefault, err := Load(nil, nil)
	if err != nil {
		t.Fatalf("Load(nil, nil) error: %v", err)
	}
	if cfgDefault.DemoEnabled {
		t.Fatalf("default DemoEnabled = true, want false (fail-closed)")
	}

	cfgEnv, err := Load(nil, func(k string) string {
		if k == "BRIDGE_DEMO_ENABLED" {
			return "true"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("Load(env BRIDGE_DEMO_ENABLED=true) error: %v", err)
	}
	if !cfgEnv.DemoEnabled {
		t.Fatalf("DemoEnabled = false, want true from env")
	}

	if _, err := Load(nil, func(k string) string {
		if k == "BRIDGE_DEMO_ENABLED" {
			return "not-a-bool"
		}
		return ""
	}); err == nil {
		t.Fatalf("expected error for invalid BRIDGE_DEMO_ENABLED")
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(nil, nil)
	if err != nil {
		t.Fatalf("Load(nil, nil) error: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8090" {
		t.Fatalf("default ListenAddr = %q, want 127.0.0.1:8090", cfg.ListenAddr)
	}
	if cfg.WorkerCount <= 0 || cfg.QueueSize <= 0 || cfg.DedupTTL <= 0 {
		t.Fatalf("invalid defaults: %+v", cfg)
	}
}

func TestValidateErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"zero workers", []string{"-worker-count", "0"}},
		{"excessive workers", []string{"-worker-count", "2048"}},
		{"zero queue", []string{"-queue-size", "0"}},
		{"excessive queue", []string{"-queue-size", "200000"}},
		{"bad aes key length", []string{"-wecom-encoding-aes-key", "short"}},
		{"aes key without corp id", []string{"-wecom-encoding-aes-key", strings.Repeat("a", 43)}},
		{"aes key invalid base64", []string{"-wecom-corp-id", "ww_1", "-wecom-encoding-aes-key", strings.Repeat("!", 43)}},
		{"negative retries", []string{"-n8n-max-retries", "-1"}},
		{"excessive retries", []string{"-n8n-max-retries", "11"}},
		{"invalid listen addr", []string{"-listen", "not-a-host-port"}},
		{"invalid log level", []string{"-log-level", "verbose"}},
		{"invalid dify url scheme", []string{"-dify-base-url", "ftp://dify.local/v1"}},
		{"invalid n8n url", []string{"-n8n-webhook-url", "://bad-url"}},
		{"negative wecom agent id", []string{"-wecom-agent-id", "-1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(tc.args, nil); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestMatchEscalationKeyword(t *testing.T) {
	cfg, err := Load(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if kw, ok := cfg.MatchEscalationKeyword("你好，请帮我转人工处理"); !ok || kw != "转人工" {
		t.Fatalf("expected match '转人工', got (%q, %v)", kw, ok)
	}
	if kw, ok := cfg.MatchEscalationKeyword("Please connect to HUMAN support"); !ok || kw != "human" {
		t.Fatalf("expected case-insensitive match 'human', got (%q, %v)", kw, ok)
	}
	if _, ok := cfg.MatchEscalationKeyword("请问年假如何申请？"); ok {
		t.Fatalf("expected no match for normal FAQ query")
	}
}

func TestLogValuerRedactsAllSecrets(t *testing.T) {
	secrets := []string{
		"SUPER_SECRET_DIFY_KEY",
		"SUPER_SECRET_N8N_HMAC",
		"SUPER_SECRET_FEISHU_APP",
		"SUPER_SECRET_FEISHU_VERIFY",
		"SUPER_SECRET_FEISHU_ENCRYPT",
		"SUPER_SECRET_WECOM_APP",
		"SUPER_SECRET_WECOM_TOKEN",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg",
	}

	cfg := Config{
		ListenAddr:              "127.0.0.1:8090",
		DifyBaseURL:             "http://user:URL_DIFY_PASS@127.0.0.1:8080/v1?api_key=URL_DIFY_QS",
		DifyAPIKey:              secrets[0],
		N8nWebhookURL:           "http://127.0.0.1:5678/webhook/test?token=URL_N8N_QS#URL_FRAG",
		N8nWebhookSecret:        secrets[1],
		FeishuAppID:             "cli_public_id",
		FeishuAppSecret:         secrets[2],
		FeishuVerificationToken: secrets[3],
		FeishuEncryptKey:        secrets[4],
		WeComCorpID:             "ww_public_corp",
		WeComAgentID:            1000001,
		WeComSecret:             secrets[5],
		WeComToken:              secrets[6],
		WeComEncodingAESKey:     secrets[7],
		WorkerCount:             4,
		QueueSize:               64,
		DedupTTL:                time.Minute,
		DedupMaxEntries:         1000,
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("startup", slog.Any("config", cfg))

	out := buf.String()
	urlSecrets := []string{"URL_DIFY_PASS", "URL_DIFY_QS", "URL_N8N_QS", "URL_FRAG"}
	for _, s := range append(secrets, urlSecrets...) {
		if strings.Contains(out, s) {
			t.Fatalf("secret %q leaked into slog output: %s", s, out)
		}
	}
	if !strings.Contains(out, redactedValue) {
		t.Fatalf("expected %q placeholder in slog output: %s", redactedValue, out)
	}
	if !strings.Contains(out, "cli_public_id") || !strings.Contains(out, "ww_public_corp") {
		t.Fatalf("expected non-secret fields to remain visible: %s", out)
	}
}
