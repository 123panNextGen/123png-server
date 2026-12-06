#!/usr/bin/env bash
# Create a consistent backup of the database and blob storage.
#
# Usage:
#   DATABASE_URL=... STORAGE_DIR=/data/blobs BACKUP_DIR=/backups ./scripts/backup.sh
#
# The script writes <BACKUP_DIR>/<UTC timestamp>/ containing:
#   db.dump          PostgreSQL custom-format dump
#   blobs.tar.zst    blob directory archive (blobs.tar.gz when zstd is absent)
#   SHA256SUMS       checksums of the above
#   manifest.txt     metadata about the backup
#
# Consistency notes:
#   - Deletes are always committed to the database before payload files are
#     removed, so "file on disk without database row" is a safe orphan.
#   - To guarantee a strict point-in-time pair, pause the GC (or set
#     STORAGE_GC_INTERVAL=0) and/or snapshot the blob volume before running.
#   - Use a database snapshot (pg_basebackup/LVM) instead of pg_dump for large
#     installations; the database dump is the slow part for big metadata sets.
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL is required}"
: "${STORAGE_DIR:?STORAGE_DIR is required}"
: "${BACKUP_DIR:?BACKUP_DIR is required}"

command -v pg_dump >/dev/null 2>&1 || { echo "pg_dump not found in PATH" >&2; exit 1; }
[ -d "$STORAGE_DIR" ] || { echo "STORAGE_DIR $STORAGE_DIR does not exist" >&2; exit 1; }

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
dest="${BACKUP_DIR}/${timestamp}"
mkdir -p "$dest"

echo "==> dumping database to $dest/db.dump"
pg_dump --format=custom --no-owner --no-privileges --file "$dest/db.dump" "$DATABASE_URL"

echo "==> archiving blobs (excluding tmp/)"
if command -v zstd >/dev/null 2>&1; then
  tar -C "$STORAGE_DIR" --exclude=./tmp -cf - . | zstd -q -T0 -o "$dest/blobs.tar.zst" -
  blob_archive="blobs.tar.zst"
else
  tar -C "$STORAGE_DIR" --exclude=./tmp -czf "$dest/blobs.tar.gz" .
  blob_archive="blobs.tar.gz"
fi

(
  cd "$dest"
  sha256sum db.dump "$blob_archive" > SHA256SUMS
)

{
  echo "created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host=$(hostname)"
  echo "storage_dir=$STORAGE_DIR"
  echo "database_url_redacted=$(printf '%s' "$DATABASE_URL" | sed -E 's#(://[^:/@]+):[^@]*@#\1:***@#')"
  echo "blob_archive=$blob_archive"
  echo "bytes_db=$(wc -c < "$dest/db.dump")"
  echo "bytes_blobs=$(wc -c < "$dest/$blob_archive")"
} > "$dest/manifest.txt"

echo "==> backup complete: $dest"
ls -lh "$dest"
