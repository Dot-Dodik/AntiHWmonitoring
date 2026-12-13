#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then echo ".env sudah ada, tidak ditimpa"; exit 0; fi
umask 077
admin=$(openssl rand -hex 32)
agent=$(openssl rand -hex 32)
pull=$(openssl rand -hex 32)
db=$(openssl rand -hex 32)
set -C
printf 'ADMIN_TOKEN=%s\nAGENT_TOKEN=%s\nPULL_TOKEN=%s\nDB_PASSWORD=%s\nPORT=8080\n' "$admin" "$agent" "$pull" "$db" > .env
echo "Konfigurasi dibuat. Simpan .env hanya di mesin lokal."
