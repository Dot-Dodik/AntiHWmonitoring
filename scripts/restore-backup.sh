#!/bin/sh
set -eu

# Pemulihan database PostgreSQL dari arsip cadangan pg-*.sql.gz tanpa menghapus konfigurasi .env.
# Penggunaan:
#   sh scripts/restore-backup.sh backups/pg-20261215-140000.sql.gz

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "Penggunaan: $0 <path/ke/backup.sql.gz>" >&2
  exit 1
fi

APP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$APP_DIR"

if [ -f .env ]; then
  set -a
  . ./.env
  set +a
fi

PORT=${PORT:-8080}
BACKUP_FILE=$1

docker compose stop server collector || true
docker compose up -d --wait db
docker compose exec -T db psql -U rustmon -d postgres -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='rustmon' AND pid <> pg_backend_pid();"
docker compose exec -T db psql -U rustmon -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS rustmon; CREATE DATABASE rustmon OWNER rustmon;"
gunzip -c "$BACKUP_FILE" | docker compose exec -T db psql -U rustmon -d rustmon -v ON_ERROR_STOP=1
docker compose up -d --wait
curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null
echo "Pemulihan dari $BACKUP_FILE selesai dan /healthz sehat."
