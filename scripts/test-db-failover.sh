#!/bin/sh
# Disposable physical replication. No externally supplied DB or agent endpoints.
set -eu
umask 077
dir=$(mktemp -d)
cleanup() {
  if [ -n "${api:-}" ]; then kill "$api" 2>/dev/null || true; wait "$api" || true; fi
  for data in "$dir/b" "$dir/a"; do
    if [ -f "$data/postmaster.pid" ]; then pg_ctl -D "$data" -m immediate stop >/dev/null; fi
  done
  rm -rf -- "$dir"
}
trap cleanup EXIT
unset PGHOSTADDR PGSERVICE PGOPTIONS PGPASSWORD
export PGHOST=127.0.0.1 PGUSER=postgres PGDATABASE=postgres PGCONNECT_TIMEOUT=2
export PGPASSFILE="$dir/pass"
pw=$(openssl rand -hex 24)
printf '%s\n' "$pw" >"$dir/init"
printf '127.0.0.1:*:*:postgres:%s\n' "$pw" >"$PGPASSFILE"
initdb -D "$dir/a" -A scram-sha-256 --pwfile="$dir/init" -U postgres >/dev/null
start_db() {
  pg_ctl -D "$dir/$1" -l "$dir/$1.log" -o "-p $2 -h 127.0.0.1 -k ''" -w start
}
start_db a 55721
pg_basebackup -p 55721 -D "$dir/b" -X stream -R
start_db b 55722
sql() { psql -X -w -At -v ON_ERROR_STOP=1 -p "$1" -c "$2"; }
test "$(sql 55722 'select pg_is_in_recovery()')" = t
# Put the read-only node first to verify writable selection.
url="postgresql://postgres:$pw@127.0.0.1:55722,127.0.0.1:55721/postgres"
admin=$(openssl rand -hex 24)
token=$(openssl rand -hex 24)
start_api() {
  env -i PATH="$PATH" DATABASE_URL="$url" ADMIN_TOKEN="$admin" AGENT_TOKEN="$token" \
    POLL_ROLE=central BIND_ADDR=127.0.0.1:18721 target/debug/server >"$dir/server" 2>&1 &
  api=$!
}
healthy() { curl --noproxy '*' --max-time 1 -fs http://127.0.0.1:18721/healthz >/dev/null; }
ready() {
  for i in $(seq 1 80); do
    kill -0 "$api"
    if healthy; then return 0; fi
    sleep .2
  done
  return 1
}
push() {
  env -i PATH="$PATH" SITE=test MONITOR_HOST=replication SERVER_ADDR=127.0.0.1:18721 \
    AGENT_TOKEN="$token" target/debug/agent --once
}
start_api
ready
push
count='select count(*) from samples'
before=$(sql 55721 "$count")
test "$before" -gt 0
lsn=$(sql 55721 'select pg_current_wal_flush_lsn()')
for i in $(seq 1 60); do
  if [ "$(sql 55722 "select pg_last_wal_replay_lsn() >= '$lsn'::pg_lsn")" = t ]; then break; fi
  sleep .2
done
test "$(sql 55722 "$count")" = "$before"
# Fence primary before promotion. Simulate the container restart policy.
pg_ctl -D "$dir/a" -m fast -w stop
for i in $(seq 1 50); do kill -0 "$api" 2>/dev/null || break; sleep .1; done
if kill -0 "$api" 2>/dev/null; then exit 1; fi
wait "$api" || test "$?" -eq 1
api=
start_api
sleep 1
if healthy; then exit 1; fi
kill -0 "$api"
pg_ctl -D "$dir/b" -w promote
ready
test "$(sql 55722 "$count")" = "$before"
push
test "$(sql 55722 "$count")" -gt "$before"
echo 'PASS standby replay, fencing, read-only rejection, promotion and agent writes'
