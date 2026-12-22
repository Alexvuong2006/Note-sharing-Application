#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DIR="$REPO_ROOT/project_02_source"
BIN_DIR="$REPO_ROOT/bin"
WASM_OUT_DIR="$SOURCE_DIR/web/wasm"

mkdir -p "$BIN_DIR"

echo "Building server and client..."
(
  cd "$SOURCE_DIR"
  go build -o "$BIN_DIR/server" ./cmd/server
  go build -o "$BIN_DIR/client" ./cmd/client

  if [ -d "$SOURCE_DIR/cmd/wasm" ]; then
    mkdir -p "$WASM_OUT_DIR"
    echo "Building WebAssembly (noteshare_crypto.wasm)..."
    GOOS=js GOARCH=wasm go build -ldflags="-s -w" -o "$WASM_OUT_DIR/noteshare_crypto.wasm" ./cmd/wasm

    GOROOT_DIR="$(go env GOROOT)"
    if [ -f "$GOROOT_DIR/lib/wasm/wasm_exec.js" ]; then
      cp "$GOROOT_DIR/lib/wasm/wasm_exec.js" "$WASM_OUT_DIR/wasm_exec.js"
    elif [ -f "$GOROOT_DIR/misc/wasm/wasm_exec.js" ]; then
      cp "$GOROOT_DIR/misc/wasm/wasm_exec.js" "$WASM_OUT_DIR/wasm_exec.js"
    else
      echo "Error: wasm_exec.js not found in GOROOT=$GOROOT_DIR" >&2
      exit 1
    fi
    echo "  - $WASM_OUT_DIR/noteshare_crypto.wasm"
    echo "  - $WASM_OUT_DIR/wasm_exec.js"
  fi
)

echo "Build succeeded:"
echo "  - $BIN_DIR/server"
echo "  - $BIN_DIR/client"
