package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/wuzixian/enterprise-ai-starter/internal/bridge"
	"github.com/wuzixian/enterprise-ai-starter/internal/config"
	"github.com/wuzixian/enterprise-ai-starter/internal/dedup"
	"github.com/wuzixian/enterprise-ai-starter/internal/demo"
	"github.com/wuzixian/enterprise-ai-starter/internal/dify"
	"github.com/wuzixian/enterprise-ai-starter/internal/feishu"
	"github.com/wuzixian/enterprise-ai-starter/internal/n8n"
	"github.com/wuzixian/enterprise-ai-starter/internal/server"
	"github.com/wuzixian/enterprise-ai-starter/internal/wecom"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "enterprise-ai-bridge error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadDefault()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: cfg.ParseLogLevel(),
	}))
	slog.SetDefault(logger)

	logger.Info("[Bridge] starting enterprise-ai-bridge", slog.Any("config", *cfg))

	dedupCache := dedup.New(cfg.DedupTTL, cfg.DedupMaxEntries)
	pool := bridge.NewPool(cfg.WorkerCount, cfg.QueueSize, logger)
	cleanupResources := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		_ = pool.Shutdown(shutdownCtx)
		dedupCache.Close()
	}

	difyClient := dify.NewClient(
		cfg.DifyBaseURL,
		cfg.DifyAPIKey,
		dify.WithTimeout(cfg.DifyTimeout),
	)
	n8nClient := n8n.NewClient(
		cfg.N8nWebhookURL,
		cfg.N8nWebhookSecret,
		n8n.WithTimeout(cfg.N8nTimeout),
		n8n.WithMaxRetries(cfg.N8nMaxRetries),
	)

	feishuHandler := feishu.NewHandler(cfg, dedupCache, pool, difyClient, n8nClient, nil, logger)
	wecomHandler, err := wecom.NewHandler(cfg, dedupCache, pool, difyClient, n8nClient, nil, logger)
	if err != nil {
		cleanupResources()
		return fmt.Errorf("init wecom handler: %w", err)
	}

	var demoHandler *demo.Handler
	if cfg.DemoEnabled {
		demoHandler = demo.NewHandler(cfg, dedupCache, pool, difyClient, n8nClient, logger)
		logger.Warn("[Bridge] interactive demo console enabled at /demo — keep BRIDGE_DEMO_ENABLED=false in production")
	}

	srv := server.New(server.Dependencies{
		ListenAddr:    cfg.ListenAddr,
		Pool:          pool,
		Dedup:         dedupCache,
		FeishuHandler: feishuHandler,
		WeComHandler:  wecomHandler,
		DemoEnabled:   cfg.DemoEnabled,
		DemoHandler:   demoHandler,
		Logger:        logger,
	})

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start()
	}()

	select {
	case err := <-errCh:
		cleanupResources()
		return err
	case <-sigCtx.Done():
		logger.Info("[Bridge] shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		if err := <-errCh; err != nil {
			return err
		}
		logger.Info("[Bridge] enterprise-ai-bridge exited cleanly")
		return nil
	}
}
