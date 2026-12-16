#!/bin/sh
# Disposable two-API test, using a private PostgreSQL cluster on loopback.
set -eu
umask 077
dir=$(mktemp -d)
initdb -D "$dir" -A trust -U postgres >/dev/null
postgres -D "$dir" -p 55645 -k '' -h 127.0.0.1 >"$dir/log" 2>&1 &
db=$!
cleanup(){
  kill "$db" ${one:-} ${two:-} 2>/dev/null || true
  wait || true
  rm -rf -- "$dir"
}
trap cleanup EXIT
sleep 1
kill -0 "$db"
export PGPORT=55645 PGHOST=127.0.0.1 PGUSER=postgres DATABASE_URL=postgresql://postgres@127.0.0.1:55645/postgres
export ADMIN_TOKEN=$(openssl rand -hex 24) AGENT_TOKEN=$(openssl rand -hex 24) POLL_ROLE=central
unset PULL_TARGETS
DATABASE_URL="$DATABASE_URL?application_name=api-a" BIND_ADDR=127.0.0.1:18081 target/debug/server >"$dir/a" 2>&1 &
one=$!
DATABASE_URL="$DATABASE_URL?application_name=api-b" BIND_ADDR=127.0.0.1:18082 target/debug/server >"$dir/b" 2>&1 &
two=$!
for port in 18081 18082; do
  for i in $(seq 1 60); do
    kill -0 "$one" "$two"
    if curl --noproxy '*' --max-time 1 -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; then
      break
    fi
    sleep .2
  done
  curl --noproxy '*' -fsS "http://127.0.0.1:$port/healthz" >/dev/null
done
owner(){
  psql -Atc "select pid from pg_locks where locktype='advisory' and objid=78462002 and granted"
}
before=$(owner)
test -n "$before"
# Determine which server owns the lock via the session application_name.
leader=$(psql -Atc "select application_name from pg_stat_activity where pid=$before")
push(){
  SITE=test MONITOR_HOST=ha SERVER_ADDR="127.0.0.1:$1" target/debug/agent --once
}
push 18081
push 18082
case "$leader" in
 api-a) kill "$one"; wait "$one" || true; one=; survivor=18082 ;;
 api-b) kill "$two"; wait "$two" || true; two=; survivor=18081 ;;
 *) echo "No maintenance owner"; exit 1 ;;
esac
push "$survivor"
sleep 6
after=$(owner)
test -n "$after" && test "$after" != "$before" || exit 1
test "$(psql -Atc 'select count(*) from samples')" -eq 9
echo 'PASS concurrent schema migration, shared samples, failover and maintenance re-election'
