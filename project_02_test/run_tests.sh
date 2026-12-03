#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== 1. Unit tests (project_02_source) ==="
(cd "$REPO_ROOT/project_02_source" && go test -v ./...)

echo ""
echo "=== 2. Integration tests (project_02_test) ==="
(cd "$REPO_ROOT/project_02_test" && go test -v ./...)

echo ""
echo "All tests PASSED!"
