package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// CSA #5 hardening: the default production ner-sidecar binary must not expose any
// weight-verification bypass flag and must refuse to start without verified weights.
func TestProductionSidecarHasNoBuiltinTestEngineBypass(t *testing.T) {
	if testing.Short() {
		t.Skip("builds binary")
	}
	bin := filepath.Join(t.TempDir(), "ner-sidecar")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	help := exec.Command(bin, "-h")
	out, _ := help.CombinedOutput()
	if strings.Contains(string(out), "allow-builtin-test-engine") {
		t.Fatalf("production binary exposes --allow-builtin-test-engine:\n%s", out)
	}

	for _, args := range [][]string{{"--allow-builtin-test-engine"}, {"-allow-builtin-test-engine=true"}} {
		sock := filepath.Join(t.TempDir(), "ner.sock")
		cmd := exec.Command(bin, append(args, "--socket", sock)...)
		cmd.Env = append(os.Environ(), "NER_MODEL_PATH=", "NER_MODEL_SHA256=", "NER_SOCKET_PATH=")
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("expected non-zero exit for %v", args)
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatalf("sidecar kept running without verified weights for %v", args)
		}
		if _, err := os.Stat(sock); err == nil {
			t.Fatalf("UDS socket was created despite failed weight verification")
		}
		if c, err := net.Dial("unix", sock); err == nil {
			_ = c.Close()
			t.Fatalf("UDS socket accepted connections despite failed weight verification")
		}
	}
}
