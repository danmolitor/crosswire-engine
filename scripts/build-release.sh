#!/usr/bin/env bash
# Cross-compile the crosswire CLI for the common platforms.
# Usage: scripts/build-release.sh [version]
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-dev}"
OUT="dist"
mkdir -p "$OUT"

# Fully static (CGO off), stripped, reproducible-ish. One binary per platform.
build() {
  local goos="$1" goarch="$2" ext="${3:-}"
  local bin="$OUT/crosswire-${goos}-${goarch}${ext}"
  echo "-> $bin"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "$bin" ./cmd/crosswire
}

build darwin  amd64
build darwin  arm64
build linux   amd64
build windows amd64 .exe

echo
echo "built ${VERSION}:"
ls -la "$OUT"
