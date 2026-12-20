#!/usr/bin/env bash
set -euo pipefail

# Cosign container image digest verification & release-tag signing readiness hook.
#
# Usage:
#   ./scripts/cosign-sign-verify.sh --verify-digest-only <image-ref>
#       PR CI mode: computes and verifies the local container image SHA256 digest
#       without requiring a signing key.
#
#   COSIGN_PRIVATE_KEY=/path/to/cosign.key COSIGN_PUBLIC_KEY=/path/to/cosign.pub \
#   ./scripts/cosign-sign-verify.sh --sign-and-verify <registry-image@sha256:...>
#       Release-tag mode: signs the pushed OCI digest with Cosign and verifies the signature.

MODE="${1:-}"
IMAGE_REF="${2:-}"

if [[ -z "$MODE" || -z "$IMAGE_REF" ]]; then
  echo "Usage: $0 <--verify-digest-only|--sign-and-verify> <image-ref>" >&2
  exit 2
fi

case "$MODE" in
  --verify-digest-only)
    IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$IMAGE_REF")
    if [[ ! "$IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "ERROR: invalid or missing SHA256 digest for image '$IMAGE_REF': '$IMAGE_ID'" >&2
      exit 1
    fi
    echo "Verified local OCI image digest: $IMAGE_REF -> $IMAGE_ID"
    if command -v cosign >/dev/null 2>&1; then
      echo "cosign available: $(cosign version 2>&1 | head -n 1)"
    else
      echo "cosign CLI not installed on PR runner (keyed signing runs on release tags when COSIGN_PRIVATE_KEY is configured)."
    fi
    ;;

  --sign-and-verify)
    if ! command -v cosign >/dev/null 2>&1; then
      echo "ERROR: cosign CLI is required for --sign-and-verify" >&2
      exit 1
    fi
    if [[ -z "${COSIGN_PRIVATE_KEY:-}" || -z "${COSIGN_PUBLIC_KEY:-}" ]]; then
      echo "ERROR: COSIGN_PRIVATE_KEY and COSIGN_PUBLIC_KEY must be set for keyed release signing." >&2
      exit 1
    fi
    if [[ ! "$IMAGE_REF" =~ @sha256:[0-9a-f]{64}$ ]]; then
      echo "ERROR: release signing requires an immutable @sha256:<digest> image reference, got '$IMAGE_REF'" >&2
      exit 1
    fi
    # --tlog-upload=false: never publish private/stealth build signatures to the public Rekor transparency log.
    cosign sign --yes --tlog-upload=false --key "$COSIGN_PRIVATE_KEY" "$IMAGE_REF"
    cosign verify --key "$COSIGN_PUBLIC_KEY" "$IMAGE_REF"
    echo "Signed and verified $IMAGE_REF with Cosign."
    ;;

  *)
    echo "ERROR: unknown mode '$MODE'" >&2
    exit 2
    ;;
esac
