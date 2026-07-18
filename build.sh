#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

OUTPUT_DIR="${OUTPUT_DIR:-dist}"
if [[ "${1:-}" == "--clean" ]]; then
  rm -rf "$OUTPUT_DIR"
fi
mkdir -p "$OUTPUT_DIR"

build_target() {
  local goos="$1"
  local goarch="$2"
  local name="$3"
  local goarm="${4:-}"

  echo "Building $name ..."
  if [[ -n "$goarm" ]]; then
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOARM="$goarm" \
      go build -trimpath -ldflags="-s -w" -o "$OUTPUT_DIR/$name" .
  else
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      go build -trimpath -ldflags="-s -w" -o "$OUTPUT_DIR/$name" .
  fi
}

build_target windows amd64 vlmcsd-go-windows-amd64.exe
build_target windows 386   vlmcsd-go-windows-386.exe
build_target windows arm64 vlmcsd-go-windows-arm64.exe

build_target linux amd64 vlmcsd-go-linux-amd64
build_target linux 386   vlmcsd-go-linux-386
build_target linux arm64 vlmcsd-go-linux-arm64
build_target linux arm   vlmcsd-go-linux-armv7 7

build_target darwin amd64 vlmcsd-go-darwin-amd64
build_target darwin arm64 vlmcsd-go-darwin-arm64

build_target freebsd amd64 vlmcsd-go-freebsd-amd64
build_target freebsd arm64 vlmcsd-go-freebsd-arm64
build_target openbsd amd64 vlmcsd-go-openbsd-amd64
build_target netbsd  amd64 vlmcsd-go-netbsd-amd64

echo "Done. Artifacts are in $OUTPUT_DIR"
