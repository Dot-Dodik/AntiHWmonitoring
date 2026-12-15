#!/bin/sh
set -eu

# Auto-update aman dengan backup PostgreSQL pra-upgrade dan rollback otomatis jika healthz gagal.
# Mode:
#   UPDATE_MODE=ghcr   -> tarik image prebuilt dari GHCR (nol kompilasi Rust di server, default)
#   UPDATE_MODE=source -> git pull + docker compose build prioritas rendah (nice -n 19)
# Penggunaan:
#   sh scripts/auto-update.sh
#   sh scripts/auto-update.sh --status
#   sh scripts/auto-update.sh --install-cron

APP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$APP_DIR"

if [ -f .env ]; then
  set -a
  . ./.env
  set +a
fi

UPDATE_MODE=${UPDATE_MODE:-ghcr}
UPDATE_CHANNEL=${UPDATE_CHANNEL:-main}
GHCR_IMAGE=${GHCR_IMAGE:-ghcr.io/dot-dodik/antihwmonitoring:latest}
BACKUP_KEEP=${BACKUP_KEEP:-7}
PORT=${PORT:-8080}

if [ "$UPDATE_MODE" = "ghcr" ]; then
  COMPOSE_ARGS="-f compose.yaml -f compose.ghcr.yaml"
else
  COMPOSE_ARGS="-f compose.yaml"
fi

case "${1:-}" in
  --status)
    echo "APP_DIR=$APP_DIR"
    echo "UPDATE_MODE=$UPDATE_MODE"
    echo "UPDATE_CHANNEL=$UPDATE_CHANNEL"
    echo "GHCR_IMAGE=$GHCR_IMAGE"
    echo "PORT=$PORT"
    git rev-parse --short HEAD 2>/dev/null || true
    docker compose $COMPOSE_ARGS ps
    exit 0
    ;;
  --install-cron)
    CRON_FILE="/etc/cron.d/antihwmonitoring-autoupdate"
    printf 'SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n*/30 * * * * root sh "%s/scripts/auto-update.sh" >> /var/log/antihwmonitoring-autoupdate.log 2>&1\n' "$APP_DIR" > "$CRON_FILE"
    chmod 644 "$CRON_FILE"
    echo "Cron auto-update terpasang di $CRON_FILE (tiap 30 menit)."
    exit 0
    ;;
esac

LOCK_FILE="/run/antihwmonitoring-autoupdate.lock"
if ! touch "$LOCK_FILE" 2>/dev/null; then
  LOCK_FILE="/tmp/antihwmonitoring-autoupdate.lock"
fi
exec 9>"$LOCK_FILE"
if command -v flock >/dev/null 2>&1; then
  flock -n 9 || exit 0
fi

log() {
  printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

backup_db() {
  tag=$1
  mkdir -p "$APP_DIR/backups"
  out="$APP_DIR/backups/pg-$(date -u +%Y%m%d-%H%M%S)-${tag}.sql.gz"
  docker compose $COMPOSE_ARGS exec -T db pg_dump -U rustmon -d rustmon | gzip > "$out"
  ls -1t "$APP_DIR/backups"/pg-*.sql.gz 2>/dev/null | tail -n +"$((BACKUP_KEEP + 1))" | xargs -r rm -f
  log "Backup PostgreSQL tersimpan di $out"
}

check_health() {
  curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1
}

if [ "$UPDATE_MODE" = "ghcr" ]; then
  OLD_ID=$(docker image inspect --format '{{.Id}}' "$GHCR_IMAGE" 2>/dev/null || true)
  docker pull --quiet "$GHCR_IMAGE"
  NEW_ID=$(docker image inspect --format '{{.Id}}' "$GHCR_IMAGE" 2>/dev/null || true)
  [ -n "$NEW_ID" ] && [ "$OLD_ID" = "$NEW_ID" ] && exit 0

  log "Image GHCR baru terdeteksi ($OLD_ID -> $NEW_ID)"
  backup_db "ghcr"
  if ! docker compose $COMPOSE_ARGS up -d --wait --remove-orphans || ! check_health; then
    log "Healthcheck gagal setelah update GHCR, melakukan rollback..."
    if [ -n "$OLD_ID" ]; then
      docker tag "$OLD_ID" "$GHCR_IMAGE"
      docker compose $COMPOSE_ARGS up -d --pull never --wait --no-build || true
    fi
    exit 1
  fi
  log "Auto-update GHCR selesai dan /healthz aktif."
  exit 0
fi

# Mode source (git pull + build lokal prioritas CPU rendah)
git fetch --quiet origin --tags
LOCAL_SHA=$(git rev-parse HEAD)
if [ "$UPDATE_CHANNEL" = "release" ]; then
  TARGET_REF=$(git describe --tags --abbrev=0 origin/main 2>/dev/null || git tag --sort=-v:refname | head -n 1)
  [ -n "$TARGET_REF" ] || exit 0
  TARGET_SHA=$(git rev-parse "${TARGET_REF}^{commit}")
else
  TARGET_REF="origin/main"
  TARGET_SHA=$(git rev-parse origin/main)
fi
[ "$LOCAL_SHA" = "$TARGET_SHA" ] && exit 0

log "Pembaruan source terdeteksi: $LOCAL_SHA -> $TARGET_SHA ($TARGET_REF)"
backup_db "${LOCAL_SHA%"${LOCAL_SHA#????????}"}"
if ! git merge --ff-only "$TARGET_SHA"; then
  log "git merge --ff-only gagal; batalkan otomatis."
  exit 1
fi

BUILD_CMD="docker compose build server"
if command -v nice >/dev/null 2>&1; then
  BUILD_CMD="nice -n 19 $BUILD_CMD"
fi
if command -v ionice >/dev/null 2>&1; then
  BUILD_CMD="ionice -c3 $BUILD_CMD"
fi

if ! sh -c "$BUILD_CMD" || ! docker compose up -d --wait --remove-orphans || ! check_health; then
  log "Build atau healthcheck gagal, rollback ke $LOCAL_SHA..."
  git reset --hard "$LOCAL_SHA"
  docker compose build server && docker compose up -d --wait || true
  exit 1
fi
log "Auto-update source selesai ke $TARGET_SHA dan /healthz aktif."
