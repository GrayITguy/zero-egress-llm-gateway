package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/ner"
	"compliance-gateway/gateway/internal/nersidecar"
)

func main() {
	socketPath := flag.String("socket", envOrDefault("NER_SOCKET_PATH", "/var/run/cag/ner.sock"), "Unix domain socket path")
	modelPath := flag.String("model-path", strings.TrimSpace(os.Getenv("NER_MODEL_PATH")), "path to model weights file (required; verified by SHA-256 before the UDS socket is created)")
	modelSHA256 := flag.String("model-sha256", strings.TrimSpace(os.Getenv("NER_MODEL_SHA256")), "expected hex SHA-256 of model weights file")
	maxReqBytes := flag.Int64("max-request-bytes", envInt64OrDefault("NER_MAX_REQUEST_BYTES", config.DefaultNERMaxRequestBytes), "max request body bytes")
	maxRespBytes := flag.Int64("max-response-bytes", envInt64OrDefault("NER_MAX_RESPONSE_BYTES", config.DefaultNERMaxResponseBytes), "max response body bytes")
	showVersion := flag.Bool("version", false, "print build/runtime version info (including linked ONNX Runtime version) and exit; does not open the UDS socket")
	flag.Parse()

	if *showVersion {
		if !ner.RuntimeLinked {
			fmt.Println("ner-sidecar engine=baseline-pure-go-v0.1 onnxruntime=not-linked")
			return
		}
		v, err := ner.RuntimeVersion()
		if err != nil {
			fmt.Fprintf(os.Stderr, "ner-sidecar onnxruntime probe failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("ner-sidecar onnxruntime=%s uid=%d gid=%d\n", v, os.Getuid(), os.Getgid())
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	// CSA Condition #5: Verify model weights SHA-256 BEFORE opening the Unix Domain Socket.
	// The production binary has no bypass: it fails closed if NER_MODEL_PATH or
	// NER_MODEL_SHA256 is unset, unreadable, or mismatched.
	if err := nersidecar.VerifyModelWeightsSHA256(*modelPath, *modelSHA256); err != nil {
		logger.Error("model_weight_verification_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	logger.Info("model_weight_verified", slog.Bool("sha256_ok", true))

	// PR #5 ships the Tier 2 NER UDS protocol & fail-closed scaffold only. The engine below
	// is the deterministic pure-Go baseline ("baseline-pure-go-v0.1"); it is NOT ML inference.
	// Gateways whose policy sets ner_required: true reject this engine (fail closed, HTTP 503).
	// The real ONNX INT8 runtime and weights land in PR #6 behind the Engine interface.
	engine := nersidecar.NewBaselineEngine()
	srv, err := nersidecar.NewServer(nersidecar.ServerConfig{
		SocketPath:       *socketPath,
		MaxRequestBytes:  *maxReqBytes,
		MaxResponseBytes: *maxRespBytes,
		Logger:           logger,
	}, engine)
	if err != nil {
		logger.Error("ner_sidecar_init_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	ln, err := srv.Listen()
	if err != nil {
		logger.Error("ner_sidecar_listen_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("ner_sidecar_started",
			slog.String("socket_path", *socketPath),
			slog.String("engine", engine.Name()),
		)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("ner_sidecar_shutting_down", slog.String("signal", sig.String()))
	case err := <-errCh:
		logger.Error("ner_sidecar_error", slog.String("error", err.Error()))
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("ner_sidecar_shutdown_error", slog.String("error", err.Error()))
	}
	logger.Info("ner_sidecar_stopped")
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt64OrDefault(key string, def int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return def
}
