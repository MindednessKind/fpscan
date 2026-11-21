#!/usr/bin/env bash
# Cross-compile fpscan into standalone, statically linked binaries.
set -euo pipefail

cd "$(dirname "$0")"
export CGO_ENABLED=0
mkdir -p dist

LDFLAGS="-s -w"
TARGETS=(
  windows/amd64
  linux/amd64
  linux/arm64
  linux/386
  darwin/arm64
  darwin/amd64
)

for t in "${TARGETS[@]}"; do
  os="${t%/*}"
  arch="${t#*/}"
  out="dist/fpscan_${os}_${arch}"
  [ "$os" = "windows" ] && out="${out}.exe"
  GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$LDFLAGS" -o "$out" .
  printf 'built %-32s %s\n' "$out" "$(du -h "$out" | cut -f1)"
done
