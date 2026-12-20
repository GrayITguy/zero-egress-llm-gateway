# syntax=docker/dockerfile:1.7
# Release builds MUST pin both FROM images by immutable @sha256 digest
# after running scripts/cve-check.sh and verifying zero listed NIST NVD CVEs.

FROM golang:1.27.5-bookworm AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64     go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway

# Zero-shell, zero-package-manager, non-root static runtime image
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/gateway /gateway

USER nonroot:nonroot
EXPOSE 8080

ENTRYPOINT ["/gateway"]
