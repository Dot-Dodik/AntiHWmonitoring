#!/bin/sh
# Read-only preflight verification before promoting a Checkmk -> AntiHWmonitoring cutover wave.
set -eu

HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8082/healthz}"
MIN_FREE_KB="${MIN_FREE_KB:-1048576}"

echo "[1/5] Checking Docker Compose configuration..."
docker compose config --quiet

echo "[2/5] Checking free disk space on current filesystem (min ${MIN_FREE_KB} KiB)..."
AVAIL_KB=$(df -Pk . | awk 'NR==2 {print $4}')
if [ "${AVAIL_KB:-0}" -lt "$MIN_FREE_KB" ]; then
  echo "ERROR: low disk space (${AVAIL_KB:-0} KiB available < ${MIN_FREE_KB} KiB)" >&2
  exit 1
fi
echo "OK: ${AVAIL_KB} KiB free"

echo "[3/5] Checking recent PostgreSQL backup snapshot in ./backups..."
LATEST_BAK=$(ls -1t backups/*.sql backups/*.sql.gz 2>/dev/null | head -n 1 || true)
if [ -z "$LATEST_BAK" ] || [ ! -s "$LATEST_BAK" ]; then
  echo "ERROR: no non-empty backup (.sql or .sql.gz) found under ./backups/" >&2
  exit 1
fi
echo "OK: latest backup $LATEST_BAK"

echo "[4/5] Checking AntiHWmonitoring health endpoint ($HEALTH_URL)..."
curl -fsS --max-time 5 "$HEALTH_URL" >/dev/null
echo "OK: health endpoint HTTP 200"

echo "[5/5] Reporting coexistence port state (8081 Checkmk, 3010 NOC, 8082 AntiHWmonitoring, 8083 HWMonitoring)..."
for p in 8081 3010 8082 8083; do
  if ss -tln 2>/dev/null | grep -q ":${p} "; then
    echo "PORT $p: LISTENING"
  else
    echo "PORT $p: not listening"
  fi
done

echo "PREFLIGHT PASS: system meets read-only safety prerequisites for cutover review."
