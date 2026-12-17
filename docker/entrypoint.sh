#!/usr/bin/env sh
# Sluice entrypoint. Prints the sign-in situation and starts the proxy.
set -eu

DATA_DIR="${SLUICE_DATA_DIR:-/data}"
CONFIG="${SLUICE_CONFIG:-/app/config.yaml}"
HOST="${SLUICE_HOST:-0.0.0.0}"
PORT="${SLUICE_PORT:-7000}"

mkdir -p "$DATA_DIR"

bar() { printf '%*s\n' 60 '' | tr ' ' '='; }

echo
bar
echo "  SLUICE"
bar
echo "  Proxy:     http://${HOST}:${PORT}"
echo "  Dashboard: http://${HOST}:${PORT}/_sluice/"
echo "  Data dir:  ${DATA_DIR}"
if [ -n "${SLUICE_SMTP_HOST:-}" ]; then
  echo "  Mail:      smtp://${SLUICE_SMTP_HOST}:${SLUICE_SMTP_PORT:-587}"
else
  echo "  Mail:      NOT CONFIGURED. Codes will appear here in this log."
  echo "             Watch for lines starting with 'SLUICE SIGN-IN'."
fi
bar
echo

case "${1:-serve}" in
  serve)
    exec sluice serve --config "$CONFIG" --host "$HOST" --port "$PORT"
    ;;
  stdio)
    shift
    exec sluice stdio --config "$CONFIG" "$@"
    ;;
  sh|bash)
    exec /bin/sh
    ;;
  *)
    exec sluice "$@"
    ;;
esac
