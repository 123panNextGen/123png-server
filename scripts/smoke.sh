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

echo "==> user registration and session"
username="smoke$(date +%s)$$"
register_body="{\"username\":\"$username\",\"email\":\"$username@example.com\",\"password\":\"smoke-password-123\"}"
code="$(curl -sS -o "$workdir/register.json" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/auth/register" -H "Content-Type: application/json" \
  -d "$register_body")"
[ "$code" = "201" ] || fail "registration returned $code: $(cat "$workdir/register.json")"
session_token="$(json_field token < "$workdir/register.json")"
[ -n "$session_token" ] || fail "registration response has no session token"
code="$(curl -sS -o "$workdir/me.json" -w '%{http_code}' \
  -H "Authorization: Bearer $session_token" "$BASE_URL/api/v1/me")"
[ "$code" = "200" ] || fail "session /me returned $code"
grep -q "\"username\":\"$username\"" "$workdir/me.json" || fail "unexpected /me profile"
code="$(status_code -X POST -H "Authorization: Bearer $session_token" "$BASE_URL/api/v1/auth/logout")"
[ "$code" = "204" ] || fail "logout returned $code"
code="$(status_code -H "Authorization: Bearer $session_token" "$BASE_URL/api/v1/me")"
[ "$code" = "401" ] || fail "session still valid after logout ($code)"

echo "==> self-service API key"
code="$(curl -sS -o "$workdir/key.json" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/me/api-keys" -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"name":"smoke-tmp","scopes":["read"],"expires_in_seconds":3600}')"
[ "$code" = "201" ] || fail "create API key returned $code: $(cat "$workdir/key.json")"
temp_key="$(json_field token < "$workdir/key.json")"
temp_key_id="$(json_field id < "$workdir/key.json")"
grep -q '"expires_at"' "$workdir/key.json" || fail "API key response has no expiry"
code="$(status_code -H "Authorization: Bearer $temp_key" "$BASE_URL/api/v1/me")"
[ "$code" = "200" ] || fail "new API key /me returned $code"

# Rotation atomically replaces the key; the old token stops working.
code="$(curl -sS -o "$workdir/rotate.json" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/me/api-keys/$temp_key_id/rotate" -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"expires_in_seconds":3600}')"
[ "$code" = "201" ] || fail "rotate API key returned $code: $(cat "$workdir/rotate.json")"
rotated_key="$(json_field token < "$workdir/rotate.json")"
rotated_id="$(json_field id < "$workdir/rotate.json")"
code="$(status_code -H "Authorization: Bearer $temp_key" "$BASE_URL/api/v1/me")"
[ "$code" = "401" ] || fail "old API key still valid after rotation ($code)"
code="$(status_code -H "Authorization: Bearer $rotated_key" "$BASE_URL/api/v1/me")"
[ "$code" = "200" ] || fail "rotated API key rejected ($code)"
code="$(status_code -X DELETE -H "$AUTH" "$BASE_URL/api/v1/me/api-keys/$rotated_id")"
[ "$code" = "204" ] || fail "revoke API key returned $code"
code="$(status_code -H "Authorization: Bearer $rotated_key" "$BASE_URL/api/v1/me")"
[ "$code" = "401" ] || fail "revoked API key still valid ($code)"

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

echo "==> multipart upload"
payload_size="$(wc -c < "$workdir/payload.bin" | tr -d ' ')"
mp_body="{\"name\":\"smoke-multipart.bin\",\"content_type\":\"application/octet-stream\",\"size\":${payload_size},\"hash\":\"${sha_before}\"}"
code="$(curl -sS -o "$workdir/mp-create.json" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/uploads" -H "$AUTH" -H "Content-Type: application/json" \
  -d "$mp_body")"
[ "$code" = "201" ] || fail "multipart create returned $code: $(cat "$workdir/mp-create.json")"
mp_id="$(json_field id < "$workdir/mp-create.json")"
[ -n "$mp_id" ] || fail "multipart response has no id"
grep -q '"part_size":' "$workdir/mp-create.json" || fail "multipart response has no part_size"
code="$(curl -sS -o "$workdir/mp-part.json" -w '%{http_code}' \
  -X PUT "$BASE_URL/api/v1/uploads/$mp_id/parts/1" \
  -H "$AUTH" -H "Content-Type: application/octet-stream" \
  --data-binary "@$workdir/payload.bin")"
[ "$code" = "200" ] || fail "multipart part returned $code: $(cat "$workdir/mp-part.json")"
code="$(curl -sS -o "$workdir/mp-status.json" -w '%{http_code}' -H "$AUTH" "$BASE_URL/api/v1/uploads/$mp_id")"
[ "$code" = "200" ] || fail "multipart status returned $code"
grep -q "\"uploaded_bytes\":$payload_size" "$workdir/mp-status.json" || fail "multipart status missing bytes"
code="$(curl -sS -o "$workdir/mp-complete.json" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/uploads/$mp_id/complete" -H "$AUTH")"
[ "$code" = "201" ] || fail "multipart complete returned $code: $(cat "$workdir/mp-complete.json")"
mp_file_id="$(json_field id < "$workdir/mp-complete.json")"
curl -fsS -H "$AUTH" "$BASE_URL/api/v1/files/$mp_file_id/content" -o "$workdir/mp-download.bin"
mp_sha="$(sha256sum "$workdir/mp-download.bin" | cut -d' ' -f1)"
[ "$sha_before" = "$mp_sha" ] || fail "multipart checksum mismatch"
# Completion is idempotent.
code="$(status_code -X POST -H "$AUTH" "$BASE_URL/api/v1/uploads/$mp_id/complete")"
[ "$code" = "200" ] || fail "repeat multipart complete returned $code"
code="$(status_code -X DELETE -H "$AUTH" "$BASE_URL/api/v1/uploads/$mp_id")"
[ "$code" = "409" ] || fail "aborting completed upload returned $code"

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

echo "==> range request"
head -c 16 "$workdir/payload.bin" > "$workdir/expected-prefix.bin"
code="$(curl -sS -o "$workdir/range.bin" -w '%{http_code}'   -H "$AUTH" -H "Range: bytes=0-15" "$BASE_URL/api/v1/files/$file_id/content")"
[ "$code" = "206" ] || fail "range request returned $code"
cmp -s "$workdir/expected-prefix.bin" "$workdir/range.bin" || fail "range content mismatch"

echo "==> hash probe (owner scoped)"
code="$(status_code -I -H "$AUTH" "$BASE_URL/api/v1/blobs/$file_hash")"
[ "$code" = "200" ] || fail "hash probe returned $code"

echo "==> share link"
code="$(curl -sS -o "$workdir/share.json" -w '%{http_code}' \
  -X POST "$BASE_URL/api/v1/files/$file_id/shares" \
  -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"expires_in_seconds": 3600, "max_downloads": 1}')"
[ "$code" = "201" ] || fail "share create returned $code: $(cat "$workdir/share.json")"
share_token="$(json_field token < "$workdir/share.json")"
share_id="$(json_field id < "$workdir/share.json")"
[ -n "$share_token" ] || fail "share response has no token"
share_url="$BASE_URL/api/v1/shares/$share_token/content"
curl -fsS "$share_url" -o "$workdir/share.bin" || fail "public share download failed"
share_sha="$(sha256sum "$workdir/share.bin" | cut -d' ' -f1)"
[ "$sha_before" = "$share_sha" ] || fail "share checksum mismatch"
code="$(status_code "$share_url")"
[ "$code" = "410" ] || fail "exhausted share returned $code (expected 410)"
code="$(status_code -X DELETE -H "$AUTH" "$BASE_URL/api/v1/shares/$share_id")"
[ "$code" = "204" ] || fail "revoke share returned $code"

echo "==> metadata and list"
code="$(status_code -H "$AUTH" "$BASE_URL/api/v1/files/$file_id")"
[ "$code" = "200" ] || fail "metadata returned $code"
curl -fsS -H "$AUTH" "$BASE_URL/api/v1/files?limit=10" | grep -q "$file_id" || fail "file missing from list"

echo "==> recycle bin (soft delete + restore)"
code="$(status_code -X DELETE -H "$AUTH" "$BASE_URL/api/v1/files/$file_id")"
[ "$code" = "204" ] || fail "soft delete returned $code"
# Administrators may still inspect recycle-bin entries, so the trash listing is
# the authoritative check here.
curl -fsS -H "$AUTH" "$BASE_URL/api/v1/files?state=deleted" | grep -q "$file_id" || fail "file missing from trash"
code="$(status_code -X POST -H "$AUTH" "$BASE_URL/api/v1/files/$file_id/restore")"
[ "$code" = "200" ] || fail "restore returned $code"

echo "==> purge"
for id in "$file_id" "$second_id" "$mp_file_id"; do
  code="$(status_code -X DELETE -H "$AUTH" "$BASE_URL/api/v1/files/$id?purge=true")"
  [ "$code" = "204" ] || fail "purge $id returned $code"
done
code="$(status_code -H "$AUTH" "$BASE_URL/api/v1/files/$file_id")"
[ "$code" = "404" ] || fail "purged file still readable ($code)"

echo "OK: smoke test passed"
