#!/usr/bin/env bash
# Cross-compile the crosswire single binary for common platforms and emit SHA256SUMS.
# Usage: scripts/build-release.sh [version]
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-dev}"
OUT="dist"
rm -rf "$OUT"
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
build linux   arm64
build windows amd64 .exe

(
  cd "$OUT"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum crosswire-* > SHA256SUMS
  else
    shasum -a 256 crosswire-* > SHA256SUMS
  fi
)

echo
echo "built ${VERSION}:"
ls -la "$OUT"
