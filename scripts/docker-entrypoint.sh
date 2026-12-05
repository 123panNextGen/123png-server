#!/bin/sh
# Drop privileges when started as root (needed to chown the data volume), then
# exec the requested binary. The image can also be run with a fixed non-root
# user, in which case this script is a no-op passthrough.
set -eu

if [ "$(id -u)" = "0" ]; then
    if [ -n "${STORAGE_DIR:-}" ]; then
        mkdir -p "$STORAGE_DIR"
        chown -R app:app "$(dirname "$STORAGE_DIR")" "$STORAGE_DIR" 2>/dev/null || true
    fi
    exec su-exec app "$@"
fi

exec "$@"
