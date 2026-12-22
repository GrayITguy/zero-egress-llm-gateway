package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"compliance-gateway/gateway/internal/admin"
	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/proxy"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/siem"
	"compliance-gateway/gateway/internal/vault"
)

func main() {
	configPath := flag.String("config", os.Getenv("GATEWAY_CONFIG_PATH"), "optional path to YAML configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("config_load_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: parseLogLevel(cfg.LogLevel),
	}))

	packReg, err := policy.NewPackRegistry(cfg.PolicyPacksDir)
	if err != nil {
		logger.Error("policy_pack_registry_init_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	var activePolicy *policy.ActivePolicy
	if len(cfg.PolicyPacks) > 0 {
		activePolicy, err = packReg.Compose(cfg.PolicyPacks)
	} else {
		activePolicy, err = policy.LoadFile(cfg.PolicyFile, cfg.PolicyProfile)
	}
	if err != nil {
		logger.Error("policy_load_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	if activePolicy.Warning != "" {
		logger.Warn("policy_startup_warning", slog.String("profile", activePolicy.ProfileID), slog.String("warning", activePolicy.Warning))
	}

	var auditWriter io.Writer = os.Stdout
	var auditFile *os.File
	if cfg.AuditLogPath != "" && cfg.AuditLogPath != "-" {
		f, err := os.OpenFile(cfg.AuditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			logger.Error("audit_log_open_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		auditFile = f
		auditWriter = f
	}
	if auditFile != nil {
		defer auditFile.Close()
	}

	var hmacKey []byte
	if cfg.AuditSigningKeyEnv != "" {
		if raw := os.Getenv(cfg.AuditSigningKeyEnv); raw != "" {
			hmacKey = []byte(raw)
		}
	}
	auditLogger, err := audit.NewLogger(auditWriter, hmacKey, cfg.AuditRequired)
	if err != nil {
		logger.Error("audit_logger_init_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	reg := metrics.New()
	var sessions *vault.SessionManager
	if cfg.IsSessionMode() {
		sessions = vault.NewSessionManager(
			cfg.PlaceholderFormat,
			cfg.SessionTTL,
			cfg.MaxSessions,
			cfg.MaxEntriesPerSession,
			reg.SetActiveSessions,
		)
		defer sessions.Shutdown()
	}

	var ner redact.NERDetector
	if cfg.NER.Enabled || strings.TrimSpace(cfg.NER.SocketPath) != "" {
		ner, err = redact.NewUDSNERClient(cfg.NER)
		if err != nil {
			logger.Error("ner_uds_init_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	} else {
		ner, err = redact.NewOptionalNER("")
		if err != nil {
			logger.Error("ner_init_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}

	if err := cfg.ValidateRegulatedLocks(activePolicy.ProfileID, activePolicy.Regulated, activePolicy.NERRequired, activePolicy.AuditRequired); err != nil {
		logger.Error("regulated_policy_lock_rejected", slog.String("error", err.Error()))
		os.Exit(1)
	}

	keyMgr, err := proxy.NewKeyManager(cfg, activePolicy, packReg)
	if err != nil {
		logger.Error("api_key_manager_init_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	pipeline := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, cfg.TenantDictionaries, ner, activePolicy)
	pipeline.SetNERRequired(cfg.EffectiveNERRequired(activePolicy.NERRequired))
	gw := proxy.NewWithAudit(cfg, pipeline, sessions, reg, logger, auditLogger)
	gw.SetPackRegistry(packReg)
	gw.SetKeyManager(keyMgr)
	siemAlerter, err := siem.New(cfg.SIEM)
	if err != nil {
		logger.Error("siem_init_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	if siemAlerter != nil {
		defer siemAlerter.Close()
		gw.SetSIEMAlerter(siemAlerter)
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var adminSrv *http.Server
	if cfg.AdminListenAddr != "" {
		adminSrv = &http.Server{
			Addr:              cfg.AdminListenAddr,
			Handler:           gw.AdminHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}

	// Dedicated Admin Console & API listener (127.0.0.1:8081, fail-closed disabled unless GATEWAY_ADMIN_TOKEN >= 32 bytes).
	adminToken, adminConsoleEnabled, err := cfg.ValidateAdminConsole()
	if err != nil {
		logger.Error("admin_console_validation_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	var adminConsole *admin.Server
	var adminConsoleSrv *http.Server
	if adminConsoleEnabled {
		tlsCfg, err := admin.BuildTLSConfig(cfg.Admin.TLS)
		if err != nil {
			logger.Error("admin_console_tls_init_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		adminConsole, err = admin.NewServer(admin.Deps{
			Config:       cfg,
			Gateway:      gw,
			AuditLogger:  auditLogger,
			AuditHMACKey: hmacKey,
			AdminToken:   adminToken,
			Logger:       logger,
			TLSEnabled:   tlsCfg != nil,
			ImageDigest:  os.Getenv("GATEWAY_IMAGE_DIGEST"),
			CosignOK:     strings.EqualFold(strings.TrimSpace(os.Getenv("GATEWAY_COSIGN_VERIFIED")), "true"),
		})
		clear(adminToken)
		if err != nil {
			logger.Error("admin_console_init_failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		defer adminConsole.Close()
		adminConsoleSrv = &http.Server{
			Addr:              cfg.Admin.ListenAddr,
			Handler:           adminConsole.Handler(),
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	} else {
		logger.Info("admin_console_disabled", slog.String("reason", "admin token env unset or shorter than 32 bytes"))
	}

	errCh := make(chan error, 3)
	go func() {
		logger.Info("gateway_starting",
			slog.String("listen_addr", cfg.ListenAddr),
			slog.String("admin_listen_addr", cfg.AdminListenAddr),
			slog.String("policy_profile", activePolicy.ProfileID),
			slog.String("vault_lifecycle", string(cfg.VaultLifecycle)),
			slog.String("placeholder_format", string(cfg.PlaceholderFormat)),
			slog.Duration("per_request_vault_ttl", cfg.PerRequestVaultTTL),
			slog.Duration("session_ttl", cfg.SessionTTL),
			slog.Duration("redaction_timeout", cfg.RedactionTimeout),
		)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	if adminSrv != nil {
		go func() {
			if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}

	if adminConsoleSrv != nil {
		go func() {
			logger.Info("admin_console_starting",
				slog.String("listen_addr", cfg.Admin.ListenAddr),
				slog.Bool("tls_enabled", adminConsoleSrv.TLSConfig != nil),
			)
			var serveErr error
			if adminConsoleSrv.TLSConfig != nil {
				serveErr = adminConsoleSrv.ListenAndServeTLS(cfg.Admin.TLS.CertFile, cfg.Admin.TLS.KeyFile)
			} else {
				serveErr = adminConsoleSrv.ListenAndServe()
			}
			if serveErr != nil && serveErr != http.ErrServerClosed {
				errCh <- serveErr
			}
		}()
	}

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
	if adminSrv != nil {
		if err := adminSrv.Shutdown(ctx); err != nil {
			logger.Error("admin_shutdown_error", slog.String("error", err.Error()))
		}
	}
	if adminConsoleSrv != nil {
		if err := adminConsoleSrv.Shutdown(ctx); err != nil {
			logger.Error("admin_console_shutdown_error", slog.String("error", err.Error()))
		}
	}
	if sessions != nil {
		sessions.Shutdown()
	}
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
