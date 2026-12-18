#!/bin/sh
set -eu
# Run on Linux from repo root with postgres 16 tools in PATH and a debug build.
# Always create a private cluster. Abort if the chosen port cannot be bound.
umask 077
dbdir=$(mktemp -d)
initdb -D "$dbdir" -A trust -U postgres >/dev/null
pg_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    [ -f "$dbdir/log" ] && cat "$dbdir/log" >&2 || true
    [ -f "$dbdir/server.log" ] && cat "$dbdir/server.log" >&2 || true
  fi
  for p in ${srv:-} ${pull:-} ${w1:-} ${w2:-}; do
    kill "$p" 2>/dev/null || true
  done
  wait || true
  if [ -f "$dbdir/postmaster.pid" ]; then
    pg_ctl -D "$dbdir" -m immediate stop >/dev/null 2>&1 || true
  fi
  rm -rf -- "$dbdir"
}
trap cleanup EXIT
pg_ctl -D "$dbdir" -l "$dbdir/log" -o "-p $pg_port -k '' -h 127.0.0.1" -w start >/dev/null
export PGPORT="$pg_port" PGHOST=127.0.0.1 PGUSER=postgres DATABASE_URL="postgresql://postgres@127.0.0.1:$pg_port/postgres" SITE=lab ADMIN_TOKEN=$(openssl rand -hex 24) PULL_TOKEN=$(openssl rand -hex 24) AGENT_TOKEN=$(openssl rand -hex 24) PULL_TARGETS=lab/pull-demo=127.0.0.1:9878
POLL_ROLE=central BIND_ADDR=127.0.0.1:8082 target/debug/server >"$dbdir/server.log" 2>&1 &
srv=$!
PULL_BIND=127.0.0.1:9878 MONITOR_HOST=pull-demo AGENT_MODE=pull target/debug/agent &
pull=$!
for i in $(seq 1 60); do
  kill -0 "$srv" "$pull"
  if curl --noproxy '*' --max-time 1 -fsS http://127.0.0.1:8082/healthz >/dev/null 2>&1; then
    break
  fi
  sleep .2
done
curl --noproxy '*' -fsS http://127.0.0.1:8082/healthz >/dev/null
psql -v ON_ERROR_STOP=1 -c "insert into monitored_hosts(site,host,mode,next_poll) values ('lab','pull-demo','pull',now()),('other','pull-demo','pull',now());"
env -u ADMIN_TOKEN -u AGENT_TOKEN POLL_ROLE=worker WORKER_ID=a target/debug/server &
w1=$!
env -u ADMIN_TOKEN -u AGENT_TOKEN POLL_ROLE=worker WORKER_ID=b target/debug/server &
w2=$!
sleep 4
python3 - <<'PY'
import urllib.request as u,os,json
workers=json.load(u.urlopen(u.Request('http://127.0.0.1:8082/api/workers',headers={'Authorization':'Bearer '+os.environ['ADMIN_TOKEN']})))
assert len(workers)==2 and all(x['online'] and x['sites']==['lab'] for x in workers)
assert sum(x['succeeded'] for x in workers)==1 and not sum(x['failed'] for x in workers),workers
print('PASS two workers, one successful poll')
PY
test "$(psql -Atc "select count(*) from samples")" -eq 3
test "$(psql -Atc "select count(*) from monitored_hosts where site='other' and last_seen is null")" -eq 1
echo 'PASS exactly one set of core samples, unassigned site untouched'
kill "$w1"
psql -v ON_ERROR_STOP=1 -c "UPDATE monitored_hosts SET next_poll=now() WHERE site='lab';"
sleep 8
test "$(psql -Atc "select count(*) from samples")" -eq 6
echo 'PASS remaining worker handled next cycle'
