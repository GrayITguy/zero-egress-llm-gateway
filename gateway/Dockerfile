# syntax=docker/dockerfile:1.7
# The builder image is pinned by immutable @sha256 digest and verified against
# the Zero Listed NIST NVD CVE Gate (scripts/cve-check.sh). The runtime stage is
# FROM scratch (no OS packages at all: zero OS-layer CVE surface).

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS builder

# Refresh CA roots and prepare minimal non-root identity files for the scratch runtime.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && printf 'nonroot:x:65532:65532:nonroot:/:/sbin/nologin\n' > /etc/passwd.nonroot \
    && printf 'nonroot:x:65532:\n' > /etc/group.nonroot

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/gateway ./cmd/gateway && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/gateway-audit-verify ./cmd/gateway-audit-verify

# Zero-shell, zero-package-manager, non-root static runtime image (scratch).
FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /etc/passwd.nonroot /etc/passwd
COPY --from=builder /etc/group.nonroot /etc/group
COPY --from=builder /out/gateway /gateway
COPY --from=builder /out/gateway-audit-verify /gateway-audit-verify

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/gateway"]
