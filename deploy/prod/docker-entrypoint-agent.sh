#!/bin/sh
set -eu

CERT_DIR="${CERT_DIR:-/etc/panel/certs}"
STATE_DIR="${STATE_DIR:-/var/lib/edgelink-agent}"
TOKEN_FILE="${MACHINE_TOKEN_FILE:-$STATE_DIR/machine_token}"

mkdir -p "$CERT_DIR" "$STATE_DIR"

if [ ! -s "$CERT_DIR/default.crt" ] || [ ! -s "$CERT_DIR/default.key" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days 3650 -subj "/CN=edgelink.local" \
        -keyout "$CERT_DIR/default.key" -out "$CERT_DIR/default.crt" >/dev/null 2>&1
    chmod 600 "$CERT_DIR/default.key"
    chmod 644 "$CERT_DIR/default.crt"
fi

if [ -z "${MACHINE_TOKEN:-}" ] && [ -n "${TOKEN:-}" ]; then
    MACHINE_TOKEN="$TOKEN"
    export MACHINE_TOKEN
fi

if [ -z "${MACHINE_TOKEN:-}" ]; then
    echo "[entrypoint] waiting for MACHINE_TOKEN or $TOKEN_FILE..."
    trap 'exit 0' TERM INT
    while [ ! -s "$TOKEN_FILE" ]; do
        sleep 1 &
        wait $! || exit 0
    done
    MACHINE_TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"
    export MACHINE_TOKEN
fi

exec /usr/local/bin/edgelink-agent "$@"
