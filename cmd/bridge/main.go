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

	logger.Info("starting enterprise-ai-bridge", slog.Any("config", *cfg))

	dedupCache := dedup.New(cfg.DedupTTL, cfg.DedupMaxEntries)
	pool := bridge.NewPool(cfg.WorkerCount, cfg.QueueSize, logger)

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
		dedupCache.Close()
		return fmt.Errorf("init wecom handler: %w", err)
	}

	srv := server.New(server.Dependencies{
		ListenAddr:    cfg.ListenAddr,
		Pool:          pool,
		Dedup:         dedupCache,
		FeishuHandler: feishuHandler,
		WeComHandler:  wecomHandler,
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
		return err
	case <-sigCtx.Done():
		logger.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		if err := <-errCh; err != nil {
			return err
		}
		logger.Info("enterprise-ai-bridge exited cleanly")
		return nil
	}
}
