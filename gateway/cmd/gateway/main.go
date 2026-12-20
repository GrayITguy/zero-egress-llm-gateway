package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/proxy"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

func main() {
	configPath := flag.String("config", os.Getenv("GATEWAY_CONFIG_PATH"), "optional path to YAML configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.New(slog.NewJSONHandler(os.Stdout, nil)).Error("config_load_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseLogLevel(cfg.LogLevel),
	}))

	reg := metrics.New()
	sessions := vault.NewSessionManager(
		cfg.PlaceholderFormat,
		cfg.SessionTTL,
		cfg.MaxSessions,
		cfg.MaxEntriesPerSession,
		reg.SetActiveSessions,
	)
	defer sessions.Shutdown()

	ner, err := redact.NewOptionalNER("")
	if err != nil {
		logger.Error("ner_init_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	pipeline := redact.NewPipeline(cfg.RedactionTimeout, cfg.TenantDictionaries, ner)
	gw := proxy.New(cfg, pipeline, sessions, reg, logger)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("gateway_starting",
			slog.String("listen_addr", cfg.ListenAddr),
			slog.String("placeholder_format", string(cfg.PlaceholderFormat)),
			slog.Duration("session_ttl", cfg.SessionTTL),
			slog.Duration("redaction_timeout", cfg.RedactionTimeout),
		)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("gateway_shutting_down", slog.String("signal", sig.String()))
	case err := <-errCh:
		logger.Error("gateway_server_error", slog.String("error", err.Error()))
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("gateway_shutdown_error", slog.String("error", err.Error()))
	}
	sessions.Shutdown()
	logger.Info("gateway_stopped")
}

func parseLogLevel(lvl string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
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
