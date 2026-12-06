#!/usr/bin/env bash
# Restore a backup produced by scripts/backup.sh.
#
# Usage:
#   DATABASE_URL=... STORAGE_DIR=/data/blobs ./scripts/restore.sh <backup-dir> --force
#
# This is destructive: it overwrites the blob directory contents and uses
# pg_restore --clean --if-exists on the target database. Always restore into a
# freshly provisioned environment first and verify with `admin verify` and
# `admin gc -dry-run`.
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$2" != "--force" ]; then
  echo "usage: $0 <backup-dir> --force" >&2
  echo "refusing to restore without --force" >&2
  exit 2
fi

backup_dir="$1"
: "${DATABASE_URL:?DATABASE_URL is required}"
: "${STORAGE_DIR:?STORAGE_DIR is required}"

[ -d "$backup_dir" ] || { echo "backup dir $backup_dir not found" >&2; exit 1; }
[ -f "$backup_dir/db.dump" ] || { echo "missing $backup_dir/db.dump" >&2; exit 1; }
command -v pg_restore >/dev/null 2>&1 || { echo "pg_restore not found in PATH" >&2; exit 1; }

echo "==> verifying backup checksums"
if [ -f "$backup_dir/SHA256SUMS" ]; then
  (cd "$backup_dir" && sha256sum -c SHA256SUMS)
fi

echo "==> restoring blobs into $STORAGE_DIR (existing files are overwritten, orphans are kept)"
mkdir -p "$STORAGE_DIR"
if [ -f "$backup_dir/blobs.tar.zst" ]; then
  command -v zstd >/dev/null 2>&1 || { echo "zstd required to restore blobs.tar.zst" >&2; exit 1; }
  zstd -dc "$backup_dir/blobs.tar.zst" | tar -C "$STORAGE_DIR" -xf -
elif [ -f "$backup_dir/blobs.tar.gz" ]; then
  tar -C "$STORAGE_DIR" -xzf "$backup_dir/blobs.tar.gz"
else
  echo "no blob archive found in $backup_dir" >&2
  exit 1
fi

echo "==> restoring database"
pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname "$DATABASE_URL" "$backup_dir/db.dump"

cat <<'EOF'

==> restore complete

Recommended follow-up:
  1. Run migrations:       admin migrate
  2. Inspect metadata:     admin stats
  3. Check for orphans:    admin gc -dry-run
  4. Verify payloads:      admin verify -limit 1000
  5. Run an end-to-end smoke test against the restored service.
EOF
