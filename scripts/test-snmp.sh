#!/bin/sh
# Disposable Net-SNMP agent restricted to a single local scalar.
set -eu
umask 077
dir=$(mktemp -d)
cleanup(){
  kill ${api:-} ${device:-} ${db:-} 2>/dev/null || true
  wait || true
  rm -rf -- "$dir"
}
trap cleanup EXIT
initdb -D "$dir/pg" -A trust -U postgres >/dev/null
postgres -D "$dir/pg" -p 55648 -k '' -h 127.0.0.1 >"$dir/pglog" 2>&1 &
db=$!
mkdir -p "$dir/conf/lab/device" "$dir/state"
auth=$(openssl rand -hex 20)
priv=$(openssl rand -hex 20)
cat > "$dir/fixture.conf" <<EOF
agentaddress udp:127.0.0.1:21161
createUser localtest SHA-256 "$auth" AES "$priv"
rouser localtest priv .1.3.6.1.2.1.1.3
EOF
cat > "$dir/conf/lab/device/snmp.conf" <<EOF
defSecurityName localtest
defAuthType SHA-256
defPrivType AES
defAuthPassphrase $auth
defPrivPassphrase $priv
EOF
SNMP_PERSISTENT_DIR="$dir/state" MIBS='' snmpd -f -Lo -C -c "$dir/fixture.conf" -p "$dir/pid" >"$dir/device.log" 2>&1 &
device=$!
sleep 1
kill -0 "$db" "$device"
export ADMIN_TOKEN=$(openssl rand -hex 24) AGENT_TOKEN=$(openssl rand -hex 24)
export DATABASE_URL=postgresql://postgres@127.0.0.1:55648/postgres BIND_ADDR=127.0.0.1:18086
export POLL_ROLE=central PULL_TARGETS=lab/device=snmpv3:127.0.0.1:21161 SNMP_CONFIG_ROOT="$dir/conf"
target/debug/server >"$dir/api.log" 2>&1 &
api=$!
for i in $(seq 1 60); do
  kill -0 "$api"
  if curl --noproxy '*' --max-time 1 -fsS http://127.0.0.1:18086/healthz >/dev/null 2>&1; then
    break
  fi
  sleep .2
done
curl --noproxy '*' -fsS http://127.0.0.1:18086/healthz >/dev/null
python3 - <<'PY'
import json,os,http.client
def call(path,data=None,expected=200):
    client=http.client.HTTPConnection("127.0.0.1",18086,timeout=12)
    client.request("POST" if data is not None else "GET","/api/"+path,
                   json.dumps(data) if data is not None else None,
                   {"Authorization":"Bearer "+os.environ["ADMIN_TOKEN"],"Content-Type":"application/json"})
    res=client.getresponse()
    assert res.status==expected,(path,res.status)
    body=res.read()
    client.close()
    if body:return json.loads(body)

cfg=dict(site="lab",host="device",mode="pull",alias="Lab",status="enabled")
call("hosts",dict(cfg,host="not-registered"),422)
path="hosts/"+str(call("hosts",cfg)["id"])
call(path+"/poll",{},204)
svc,=call(path)["services"]
assert svc["name"]=="SNMP.Uptime" and svc["unit"]=="s" and svc["value"]>=0
assert svc["decision"]=="new"
call(path+"/services/"+str(svc["id"]),dict(decision="active",previous="new",seen=svc["seen"],misses=0),204)
call(path+"/poll",{},204)
assert call("dashboard")["matches"]==1
print("PASS isolated SNMPv3 authPriv uptime, registered host, discovery and acceptance")
PY
