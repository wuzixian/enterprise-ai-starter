package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

const redactedValue = "[REDACTED]"

// DefaultEscalationKeywords defines the default triggers that route a conversation
// directly to human support via n8n.
var DefaultEscalationKeywords = []string{
	"转人工",
	"人工客服",
	"找人工",
	"投诉",
	"human",
	"agent",
}

// Config holds all runtime settings for the enterprise IM bridge gateway.
// Precedence: CLI flags > environment variables > built-in defaults.
type Config struct {
	ListenAddr      string
	LogLevel        string
	ShutdownTimeout time.Duration

	// Dify Chat API settings
	DifyBaseURL string
	DifyAPIKey  string
	DifyTimeout time.Duration

	// n8n Webhook settings
	N8nWebhookURL    string
	N8nWebhookSecret string
	N8nTimeout       time.Duration
	N8nMaxRetries    int

	// Feishu (Lark) settings
	FeishuBaseURL           string
	FeishuAppID             string
	FeishuAppSecret         string
	FeishuVerificationToken string
	FeishuEncryptKey        string

	// WeCom (Enterprise WeChat) settings
	WeComBaseURL        string
	WeComCorpID         string
	WeComAgentID        int
	WeComSecret         string
	WeComToken          string
	WeComEncodingAESKey string

	// Async execution & deduplication
	WorkerCount        int
	QueueSize          int
	DedupTTL           time.Duration
	DedupMaxEntries    int
	EscalationKeywords []string
}

// LoadDefault parses configuration from os.Args[1:] and os.Getenv.
func LoadDefault() (*Config, error) {
	return Load(os.Args[1:], os.Getenv)
}

// Load parses configuration with priority: CLI flags > getenv > defaults.
func Load(args []string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	cfg := defaultConfig()
	if err := applyEnv(cfg, getenv); err != nil {
		return nil, err
	}

	fs := flag.NewFlagSet("enterprise-ai-bridge", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	keywordsCSV := strings.Join(cfg.EscalationKeywords, ",")

	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "HTTP listen address")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level (debug, info, warn, error)")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", cfg.ShutdownTimeout, "Graceful shutdown timeout")

	fs.StringVar(&cfg.DifyBaseURL, "dify-base-url", cfg.DifyBaseURL, "Dify API base URL")
	fs.StringVar(&cfg.DifyAPIKey, "dify-api-key", cfg.DifyAPIKey, "Dify API key")
	fs.DurationVar(&cfg.DifyTimeout, "dify-timeout", cfg.DifyTimeout, "Dify HTTP request timeout")

	fs.StringVar(&cfg.N8nWebhookURL, "n8n-webhook-url", cfg.N8nWebhookURL, "n8n escalation webhook URL")
	fs.StringVar(&cfg.N8nWebhookSecret, "n8n-webhook-secret", cfg.N8nWebhookSecret, "n8n HMAC-SHA256 signing secret")
	fs.DurationVar(&cfg.N8nTimeout, "n8n-timeout", cfg.N8nTimeout, "n8n webhook request timeout")
	fs.IntVar(&cfg.N8nMaxRetries, "n8n-max-retries", cfg.N8nMaxRetries, "n8n webhook max retry attempts")

	fs.StringVar(&cfg.FeishuBaseURL, "feishu-base-url", cfg.FeishuBaseURL, "Feishu Open API base URL")
	fs.StringVar(&cfg.FeishuAppID, "feishu-app-id", cfg.FeishuAppID, "Feishu application ID")
	fs.StringVar(&cfg.FeishuAppSecret, "feishu-app-secret", cfg.FeishuAppSecret, "Feishu application secret")
	fs.StringVar(&cfg.FeishuVerificationToken, "feishu-verification-token", cfg.FeishuVerificationToken, "Feishu event verification token")
	fs.StringVar(&cfg.FeishuEncryptKey, "feishu-encrypt-key", cfg.FeishuEncryptKey, "Feishu event encryption key")

	fs.StringVar(&cfg.WeComBaseURL, "wecom-base-url", cfg.WeComBaseURL, "WeCom API base URL")
	fs.StringVar(&cfg.WeComCorpID, "wecom-corp-id", cfg.WeComCorpID, "WeCom Corp ID")
	fs.IntVar(&cfg.WeComAgentID, "wecom-agent-id", cfg.WeComAgentID, "WeCom application Agent ID")
	fs.StringVar(&cfg.WeComSecret, "wecom-secret", cfg.WeComSecret, "WeCom application secret")
	fs.StringVar(&cfg.WeComToken, "wecom-token", cfg.WeComToken, "WeCom callback verification token")
	fs.StringVar(&cfg.WeComEncodingAESKey, "wecom-encoding-aes-key", cfg.WeComEncodingAESKey, "WeCom callback EncodingAESKey (43 chars)")

	fs.IntVar(&cfg.WorkerCount, "worker-count", cfg.WorkerCount, "Async worker concurrency")
	fs.IntVar(&cfg.QueueSize, "queue-size", cfg.QueueSize, "Bounded async job queue capacity")
	fs.DurationVar(&cfg.DedupTTL, "dedup-ttl", cfg.DedupTTL, "Event deduplication cache TTL")
	fs.IntVar(&cfg.DedupMaxEntries, "dedup-max-entries", cfg.DedupMaxEntries, "Maximum entries in deduplication cache")
	fs.StringVar(&keywordsCSV, "escalation-keywords", keywordsCSV, "Comma-separated keywords that trigger human escalation")

	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("parse flags: %w", err)
	}

	cfg.EscalationKeywords = splitKeywords(keywordsCSV)
	cfg.DifyBaseURL = strings.TrimRight(strings.TrimSpace(cfg.DifyBaseURL), "/")
	cfg.FeishuBaseURL = strings.TrimRight(strings.TrimSpace(cfg.FeishuBaseURL), "/")
	cfg.WeComBaseURL = strings.TrimRight(strings.TrimSpace(cfg.WeComBaseURL), "/")
	cfg.N8nWebhookURL = strings.TrimSpace(cfg.N8nWebhookURL)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func defaultConfig() *Config {
	keywords := make([]string, len(DefaultEscalationKeywords))
	copy(keywords, DefaultEscalationKeywords)
	return &Config{
		ListenAddr:         "127.0.0.1:8090",
		LogLevel:           "info",
		ShutdownTimeout:    15 * time.Second,
		DifyBaseURL:        "http://127.0.0.1:8080/v1",
		DifyTimeout:        30 * time.Second,
		N8nTimeout:         10 * time.Second,
		N8nMaxRetries:      2,
		FeishuBaseURL:      "https://open.feishu.cn",
		WeComBaseURL:       "https://qyapi.weixin.qq.com",
		WorkerCount:        8,
		QueueSize:          256,
		DedupTTL:           10 * time.Minute,
		DedupMaxEntries:    10000,
		EscalationKeywords: keywords,
	}
}

func applyEnv(cfg *Config, getenv func(string) string) error {
	setStr := func(key string, dst *string) {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			*dst = v
		}
	}
	setInt := func(key string, dst *int) error {
		v := strings.TrimSpace(getenv(key))
		if v == "" {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid %s=%q: %w", key, v, err)
		}
		*dst = n
		return nil
	}
	setDuration := func(key string, dst *time.Duration) error {
		v := strings.TrimSpace(getenv(key))
		if v == "" {
			return nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid %s=%q: %w", key, v, err)
		}
		*dst = d
		return nil
	}

	setStr("BRIDGE_LISTEN_ADDR", &cfg.ListenAddr)
	setStr("BRIDGE_LOG_LEVEL", &cfg.LogLevel)
	if err := setDuration("BRIDGE_SHUTDOWN_TIMEOUT", &cfg.ShutdownTimeout); err != nil {
		return err
	}

	setStr("DIFY_BASE_URL", &cfg.DifyBaseURL)
	setStr("DIFY_API_KEY", &cfg.DifyAPIKey)
	if err := setDuration("DIFY_TIMEOUT", &cfg.DifyTimeout); err != nil {
		return err
	}

	setStr("N8N_WEBHOOK_URL", &cfg.N8nWebhookURL)
	setStr("N8N_WEBHOOK_SECRET", &cfg.N8nWebhookSecret)
	if err := setDuration("N8N_TIMEOUT", &cfg.N8nTimeout); err != nil {
		return err
	}
	if err := setInt("N8N_MAX_RETRIES", &cfg.N8nMaxRetries); err != nil {
		return err
	}

	setStr("FEISHU_BASE_URL", &cfg.FeishuBaseURL)
	setStr("FEISHU_APP_ID", &cfg.FeishuAppID)
	setStr("FEISHU_APP_SECRET", &cfg.FeishuAppSecret)
	setStr("FEISHU_VERIFICATION_TOKEN", &cfg.FeishuVerificationToken)
	setStr("FEISHU_ENCRYPT_KEY", &cfg.FeishuEncryptKey)

	setStr("WECOM_BASE_URL", &cfg.WeComBaseURL)
	setStr("WECOM_CORP_ID", &cfg.WeComCorpID)
	if err := setInt("WECOM_AGENT_ID", &cfg.WeComAgentID); err != nil {
		return err
	}
	setStr("WECOM_SECRET", &cfg.WeComSecret)
	setStr("WECOM_TOKEN", &cfg.WeComToken)
	setStr("WECOM_ENCODING_AES_KEY", &cfg.WeComEncodingAESKey)

	if err := setInt("BRIDGE_WORKER_COUNT", &cfg.WorkerCount); err != nil {
		return err
	}
	if err := setInt("BRIDGE_QUEUE_SIZE", &cfg.QueueSize); err != nil {
		return err
	}
	if err := setDuration("BRIDGE_DEDUP_TTL", &cfg.DedupTTL); err != nil {
		return err
	}
	if err := setInt("BRIDGE_DEDUP_MAX_ENTRIES", &cfg.DedupMaxEntries); err != nil {
		return err
	}
	if kw := strings.TrimSpace(getenv("BRIDGE_ESCALATION_KEYWORDS")); kw != "" {
		cfg.EscalationKeywords = splitKeywords(kw)
	}
	return nil
}

// Validate checks configuration bounds and invariants.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen address must not be empty")
	}
	if c.ShutdownTimeout <= 0 {
		return errors.New("shutdown timeout must be positive")
	}
	if c.DifyTimeout <= 0 {
		return errors.New("dify timeout must be positive")
	}
	if c.N8nTimeout <= 0 {
		return errors.New("n8n timeout must be positive")
	}
	if c.N8nMaxRetries < 0 {
		return errors.New("n8n max retries must be >= 0")
	}
	if c.WorkerCount <= 0 {
		return errors.New("worker count must be positive")
	}
	if c.QueueSize <= 0 {
		return errors.New("queue size must be positive")
	}
	if c.DedupTTL <= 0 {
		return errors.New("dedup ttl must be positive")
	}
	if c.DedupMaxEntries <= 0 {
		return errors.New("dedup max entries must be positive")
	}
	if c.WeComEncodingAESKey != "" && len(c.WeComEncodingAESKey) != 43 {
		return fmt.Errorf("wecom encoding aes key must be 43 characters, got %d", len(c.WeComEncodingAESKey))
	}
	return nil
}

// ParseLogLevel converts the configured level string to slog.Level.
func (c *Config) ParseLogLevel() slog.Level {
	switch strings.ToLower(strings.TrimSpace(c.LogLevel)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// MatchEscalationKeyword checks whether input text matches any configured escalation trigger.
func (c *Config) MatchEscalationKeyword(text string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return "", false
	}
	for _, kw := range c.EscalationKeywords {
		trimmed := strings.TrimSpace(kw)
		if trimmed == "" {
			continue
		}
		if strings.Contains(lower, strings.ToLower(trimmed)) {
			return trimmed, true
		}
	}
	return "", false
}

// LogValue implements slog.LogValuer and redacts all secret fields so credentials
// never appear in structured logs.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("listen_addr", c.ListenAddr),
		slog.String("log_level", c.LogLevel),
		slog.Duration("shutdown_timeout", c.ShutdownTimeout),
		slog.String("dify_base_url", c.DifyBaseURL),
		slog.String("dify_api_key", redact(c.DifyAPIKey)),
		slog.Duration("dify_timeout", c.DifyTimeout),
		slog.String("n8n_webhook_url", c.N8nWebhookURL),
		slog.String("n8n_webhook_secret", redact(c.N8nWebhookSecret)),
		slog.Duration("n8n_timeout", c.N8nTimeout),
		slog.Int("n8n_max_retries", c.N8nMaxRetries),
		slog.String("feishu_base_url", c.FeishuBaseURL),
		slog.String("feishu_app_id", c.FeishuAppID),
		slog.String("feishu_app_secret", redact(c.FeishuAppSecret)),
		slog.String("feishu_verification_token", redact(c.FeishuVerificationToken)),
		slog.String("feishu_encrypt_key", redact(c.FeishuEncryptKey)),
		slog.String("wecom_base_url", c.WeComBaseURL),
		slog.String("wecom_corp_id", c.WeComCorpID),
		slog.Int("wecom_agent_id", c.WeComAgentID),
		slog.String("wecom_secret", redact(c.WeComSecret)),
		slog.String("wecom_token", redact(c.WeComToken)),
		slog.String("wecom_encoding_aes_key", redact(c.WeComEncodingAESKey)),
		slog.Int("worker_count", c.WorkerCount),
		slog.Int("queue_size", c.QueueSize),
		slog.Duration("dedup_ttl", c.DedupTTL),
		slog.Int("dedup_max_entries", c.DedupMaxEntries),
		slog.Any("escalation_keywords", c.EscalationKeywords),
	)
}

func redact(v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return redactedValue
}

func splitKeywords(csv string) []string {
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
