#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DIR="$REPO_ROOT/project_02_source"
BIN_DIR="$REPO_ROOT/bin"

mkdir -p "$BIN_DIR"

echo "Building server and client..."
(
  cd "$SOURCE_DIR"
  go build -o "$BIN_DIR/server" ./cmd/server
  go build -o "$BIN_DIR/client" ./cmd/client
)

echo "Build succeeded:"
echo "  - $BIN_DIR/server"
echo "  - $BIN_DIR/client"
