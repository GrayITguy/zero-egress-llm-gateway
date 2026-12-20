# syntax=docker/dockerfile:1.7
# Both FROM images are pinned by immutable @sha256 digest and verified against
# the Zero Listed NIST NVD CVE Gate (scripts/cve-check.sh).

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/gateway ./cmd/gateway && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/gateway-audit-verify ./cmd/gateway-audit-verify

# Zero-shell, zero-package-manager, non-root static runtime image
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=builder /out/gateway /gateway
COPY --from=builder /out/gateway-audit-verify /gateway-audit-verify

USER nonroot:nonroot
EXPOSE 8080

ENTRYPOINT ["/gateway"]
