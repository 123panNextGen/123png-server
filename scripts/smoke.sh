#!/usr/bin/env bash
# End-to-end smoke test for a running 123png-server instance.
#
# Usage:
#   BASE_URL=http://127.0.0.1:8080 TOKEN=pnk_... ./scripts/smoke.sh
#
# Requires: curl, sha256sum (coreutils), mktemp.
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
TOKEN="${TOKEN:?TOKEN is required (create one with: admin create-key -name smoke -scopes read,write)}"
AUTH="Authorization: Bearer ${TOKEN}"

workdir="$(mktemp -d)"
cleanup() {
  rm -rf "$workdir"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

json_field() {
  # Extract the first occurrence of a string field from a JSON document.
  grep -o "\"$1\":\"[^\"]*\"" | head -n 1 | cut -d'"' -f4
}

status_code() {
  curl -sS -o /dev/null -w '%{http_code}' "$@"
}

echo "==> health"
curl -fsS "$BASE_URL/healthz" >/dev/null || fail "healthz"
curl -fsS "$BASE_URL/readyz" >/dev/null || fail "readyz"

echo "==> authentication is enforced"
code="$(status_code "$BASE_URL/api/v1/files")"
[ "$code" = "401" ] || fail "expected 401 without token, got $code"

echo "==> prepare payload"
head -c 262144 /dev/urandom > "$workdir/payload.bin"
sha_before="$(sha256sum "$workdir/payload.bin" | cut -d' ' -f1)"

echo "==> upload"
upload_headers="$workdir/upload.headers"
code="$(curl -sS -o "$workdir/upload.json" -D "$upload_headers" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/files" \
  -H "$AUTH" -H "X-File-Name: smoke-$(date +%s).bin" \
  -H "Content-Type: application/octet-stream" \
  --data-binary "@$workdir/payload.bin")"
[ "$code" = "201" ] || fail "upload returned $code: $(cat "$workdir/upload.json")"
file_id="$(json_field id < "$workdir/upload.json")"
file_hash="$(json_field hash < "$workdir/upload.json")"
etag="\"${file_hash}\""
[ -n "$file_id" ] || fail "upload response has no id"
grep -qi '^Location: /api/v1/files/' "$upload_headers" || fail "missing Location header"

echo "==> deduplication"
code="$(curl -sS -o "$workdir/upload2.json" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/files" \
  -H "$AUTH" -H "X-File-Name: smoke-copy.bin" \
  --data-binary "@$workdir/payload.bin")"
[ "$code" = "201" ] || fail "second upload returned $code"
grep -q '"deduplicated":true' "$workdir/upload2.json" || fail "content was not deduplicated"
second_id="$(json_field id < "$workdir/upload2.json")"

echo "==> download and verify checksum"
curl -fsS -H "$AUTH" "$BASE_URL/api/v1/files/$file_id/content" -o "$workdir/download.bin"
sha_after="$(sha256sum "$workdir/download.bin" | cut -d' ' -f1)"
[ "$sha_before" = "$sha_after" ] || fail "checksum mismatch: $sha_before != $sha_after"

echo "==> conditional GET"
code="$(status_code -H "$AUTH" -H "If-None-Match: $etag" "$BASE_URL/api/v1/files/$file_id/content")"
[ "$code" = "304" ] || fail "expected 304, got $code"

echo "==> metadata and list"
code="$(status_code -H "$AUTH" "$BASE_URL/api/v1/files/$file_id")"
[ "$code" = "200" ] || fail "metadata returned $code"
curl -fsS -H "$AUTH" "$BASE_URL/api/v1/files?limit=10" | grep -q "$file_id" || fail "file missing from list"

echo "==> delete"
for id in "$file_id" "$second_id"; do
  code="$(status_code -X DELETE -H "$AUTH" "$BASE_URL/api/v1/files/$id")"
  [ "$code" = "204" ] || fail "delete $id returned $code"
done
code="$(status_code -H "$AUTH" "$BASE_URL/api/v1/files/$file_id")"
[ "$code" = "404" ] || fail "deleted file still readable ($code)"

echo "OK: smoke test passed"
