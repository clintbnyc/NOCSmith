#!/usr/bin/env bash
set -euo pipefail

# Builds, tags, and pushes the ARM64 container image to GHCR.
# Usage: ./scripts/publish.sh [tag]

TAG="${1:-latest}"
IMAGE_NAME="nocsmith"
REGISTRY="ghcr.io"
NAMESPACE="clintbnyc"
FULL_IMAGE="${REGISTRY}/${NAMESPACE}/${IMAGE_NAME}:${TAG}"
REPOSITORY_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> Building ${IMAGE_NAME}:${TAG}"
docker build \
  --platform linux/arm64 \
  -t "${IMAGE_NAME}:${TAG}" \
  "${REPOSITORY_ROOT}"

echo "==> Tagging ${FULL_IMAGE}"
docker tag "${IMAGE_NAME}:${TAG}" "${FULL_IMAGE}"

echo "==> Pushing ${FULL_IMAGE}"
docker push "${FULL_IMAGE}"

echo "Done."
