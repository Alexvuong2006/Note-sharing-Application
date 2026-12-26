#!/usr/bin/env bash
# Chạy thử server và client CLI thật (không qua httptest) trên một thư mục tạm.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
PORT="${SMOKE_PORT:-18089}"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_fail() { if "$@" >"$WORK/out" 2>&1; then cat "$WORK/out"; fail "lệnh phải thất bại: $*"; fi; }

(cd "$REPO_ROOT/project_02_source" && go build -o "$WORK/server" ./cmd/server && go build -o "$WORK/client" ./cmd/client)
cd "$WORK"

export JWT_SECRET="smoke-test-jwt-secret-0123456789abcdef"
expect_fail env AUTH_PEPPER="change-me-to-a-random-server-pepper-at-least-32-chars" ./server
grep -q AUTH_PEPPER out || fail "server phải nêu tên biến còn giá trị mẫu"

AUTH_PEPPER="smoke-test-pepper-0123456789abcdef" SERVER_ADDR="127.0.0.1:$PORT" DATA_DIR="$WORK/data" \
  WEB_DIR="$REPO_ROOT/project_02_source/web" ./server >server.log 2>&1 &
SERVER_PID=$!
export NOTESHARE_SERVER="http://127.0.0.1:$PORT"
for _ in $(seq 1 120); do curl -fs "$NOTESHARE_SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fs "$NOTESHARE_SERVER/api/health" >/dev/null || { cat server.log; fail "server không khởi động"; }

alice() { NOTESHARE_CONFIG_DIR="$WORK/alice" NOTESHARE_PASSWORD="AliceSmoke2026!" ./client "$@"; }
bob()   { NOTESHARE_CONFIG_DIR="$WORK/bob" NOTESHARE_PASSWORD="BobSmoke2026!" ./client "$@"; }

alice register -u alice && alice login -u alice
bob register -u bob && bob login -u bob
head -c 100000 /dev/urandom > secret.bin
NOTE_ID="$(alice upload secret.bin | sed -n 's/.*id=\([^ ]*\) .*/\1/p')"
[ -n "$NOTE_ID" ] || fail "không lấy được note_id"

alice download "$NOTE_ID" -o copy.bin && cmp secret.bin copy.bin
expect_fail alice download "$NOTE_ID" -o copy.bin
alice download "$NOTE_ID" -o copy.bin --force

URL="$(alice share "$NOTE_ID" --expire 10m --max-views 1 | sed -n 's/^Share URL: //p')"
expect_fail bob open "$URL" -o copy.bin          # tệp đã tồn tại: không được trừ lượt xem
bob open "$URL" -o shared.bin && cmp secret.bin shared.bin
expect_fail bob open "$URL" -o again.bin
grep -q SHARE_VIEW_LIMIT_REACHED out || fail "sai mã lỗi khi hết lượt xem"

alice send "$NOTE_ID" --to bob
MSG_ID="$(bob receive | awk 'NR==1{print $1}')"
bob receive "$MSG_ID" -o received.bin && cmp secret.bin received.bin
bob receive | grep -q "Inbox is empty" || fail "gói tin chưa được xóa sau khi nhận"

if grep -rq "AliceSmoke2026" data; then fail "mật khẩu xuất hiện trong dữ liệu máy chủ"; fi

TOKEN="$(sed -n 's/.*"token": "\([^"]*\)".*/\1/p' alice/session.json)"
alice logout
STATUS="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$NOTESHARE_SERVER/api/me")"
[ "$STATUS" = 401 ] || fail "token vẫn dùng được sau khi đăng xuất ($STATUS)"
echo "Smoke test PASSED"
