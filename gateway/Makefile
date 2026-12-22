GO ?= $(shell if [ -x "$$HOME/.local/go/bin/go" ]; then echo "$$HOME/.local/go/bin/go"; else echo "go"; fi)
BINARY := bin/gateway
VERIFIER := bin/gateway-audit-verify
SIDECAR := bin/ner-sidecar

.PHONY: build build-onnx test fuzz cve-check docker-build clean

build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux $(GO) build -trimpath -ldflags="-s -w -buildid=" -o $(BINARY) ./cmd/gateway
	CGO_ENABLED=0 GOOS=linux $(GO) build -trimpath -ldflags="-s -w -buildid=" -o $(VERIFIER) ./cmd/gateway-audit-verify
	CGO_ENABLED=0 GOOS=linux $(GO) build -trimpath -ldflags="-s -w -buildid=" -o $(SIDECAR) ./cmd/ner-sidecar

build-onnx:
	CGO_ENABLED=0 GOOS=linux $(GO) build -tags onnx -trimpath -ldflags="-s -w -buildid=" ./...

test:
	$(GO) test -race -count=1 -v ./...

fuzz:
	$(GO) test -fuzz=FuzzSSEReInjector -fuzztime=10s ./internal/sse/...

cve-check:
	./scripts/cve-check.sh

docker-build:
	docker build -t compliance-gateway:v0.1-local .

clean:
	rm -rf bin
