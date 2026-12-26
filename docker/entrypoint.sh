#!/usr/bin/env sh
# Sluice entrypoint. Prints the sign-in situation and starts the proxy.
set -eu

DATA_DIR="${SLUICE_DATA_DIR:-/data}"
CONFIG="${SLUICE_CONFIG:-/app/config.yaml}"
HOST="${SLUICE_HOST:-0.0.0.0}"
PORT="${SLUICE_PORT:-7000}"

mkdir -p "$DATA_DIR"

bar() { printf '%*s\n' 60 '' | tr ' ' '='; }

smtp_probe() {
  # EHLO against the configured SMTP endpoint. Three second timeout, never
  # fatal: a late mailpit boot or a flaky provider should not block proxy
  # startup. Prints ok or not-reachable so the first-launch surprise ("my
  # codes vanished") is impossible.
  python - <<'PY' 2>/dev/null
import os, smtplib, socket, sys
host = os.environ.get("SLUICE_SMTP_HOST", "")
if not host:
    sys.exit(2)
port = int(os.environ.get("SLUICE_SMTP_PORT", "587"))
try:
    with smtplib.SMTP(host, port, timeout=3) as s:
        s.ehlo()
except (socket.error, smtplib.SMTPException, OSError):
    sys.exit(1)
sys.exit(0)
PY
}

echo
bar
echo "  SLUICE"
bar
if [ -n "${SLUICE_EXTERNAL_URL:-}" ]; then
  echo "  Proxy:     ${SLUICE_EXTERNAL_URL}"
  echo "  Dashboard: ${SLUICE_EXTERNAL_URL}/_sluice/"
else
  echo "  Proxy:     http://${HOST}:${PORT}"
  echo "  Dashboard: http://${HOST}:${PORT}/_sluice/"
fi
echo "  Data dir:  ${DATA_DIR}"
if [ -n "${SLUICE_SMTP_HOST:-}" ]; then
  MAIL_LINE="smtp://${SLUICE_SMTP_HOST}:${SLUICE_SMTP_PORT:-587}"
  if smtp_probe; then
    echo "  Mail:      ${MAIL_LINE}  (EHLO ok)"
  else
    echo "  Mail:      ${MAIL_LINE}  (not reachable yet; will retry on first code request)"
  fi
  if [ "${SLUICE_SMTP_HOST}" = "mailpit" ]; then
    echo "  Inbox UI:  http://localhost:8025/"
  fi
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
