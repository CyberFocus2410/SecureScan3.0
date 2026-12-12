#!/usr/bin/env bash
set -euo pipefail

echo "=== [1/6] Building primary static sandbox image (securescan-012b-static:local) ==="
docker build -f infrastructure/docker/sandbox-tools.Dockerfile -t securescan-012b-static:local .

echo "=== [2/6] Building sidecar-ops (securescan-iac-heavy, securescan-image, securescan-dast-heavy) ==="
docker build -f infrastructure/docker/sidecar-ops.Dockerfile \
  -t securescan-iac-heavy:local \
  -t securescan-image:local \
  -t securescan-dast-heavy:local .

echo "=== [3/6] Building sidecar-lang (securescan-lang:local) ==="
docker build -f infrastructure/docker/sidecar-lang.Dockerfile -t securescan-lang:local .

echo "=== [4/6] Building sidecar-ai-mobile-cloud (securescan-mobile, securescan-ai, securescan-cloud) ==="
docker build -f infrastructure/docker/sidecar-ai-mobile-cloud.Dockerfile \
  -t securescan-mobile:local \
  -t securescan-ai:local \
  -t securescan-cloud:local .

echo "=== [5/6] Building sidecar-browser (securescan-dast-browser:local) ==="
docker build -f infrastructure/docker/sidecar-browser.Dockerfile -t securescan-dast-browser:local .

echo "=== [6/6] Pulling pinned ZAP & building sidecar-sast-heavy (optional if >= 4.5GB free) ==="
docker pull ghcr.io/zaproxy/zaproxy:stable && docker tag ghcr.io/zaproxy/zaproxy:stable securescan-zap:local || true
docker build -f infrastructure/docker/sidecar-sast-heavy.Dockerfile -t securescan-sast-heavy:local . || true

echo "=== Sidecar image build complete ==="
