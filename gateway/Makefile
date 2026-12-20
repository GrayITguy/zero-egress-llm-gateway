GO ?= $(shell if [ -x "$$HOME/.local/go/bin/go" ]; then echo "$$HOME/.local/go/bin/go"; else echo "go"; fi)
BINARY := bin/gateway

.PHONY: build test fuzz cve-check docker-build clean

build:
	CGO_ENABLED=0 GOOS=linux $(GO) build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/gateway

test:
	$(GO) test -race -v ./...

fuzz:
	$(GO) test -fuzz=FuzzSSEReInjector -fuzztime=10s ./internal/sse/...

cve-check:
	./scripts/cve-check.sh

docker-build:
	docker build -t compliance-gateway:v0.1-local .

clean:
	rm -rf bin
