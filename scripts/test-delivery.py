"""Test a restart, a retry and recovery using only disposable loopback services."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import tempfile
import threading
import time

received = []


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        received.append((self.headers["Idempotency-Key"], data))
        self.send_response(503 if len(received) == 1 else 204)
        self.end_headers()


def api(path, report=None):
    with_connection = HTTPConnection("127.0.0.1", 18085, timeout=4)
    token = env["AGENT_TOKEN" if report else "ADMIN_TOKEN"]
    try:
        with_connection.request("POST" if report else "GET", "/api/" + path,
                                json.dumps(report) if report else None,
                                {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        res = with_connection.getresponse()
        assert res.status == (204 if report else 200), res.status
        if not report:
            return json.load(res)
    finally:
        with_connection.close()


def wait(predicate):
    for _ in range(120):
        try:
            if predicate():
                return
        except ConnectionRefusedError:
            pass
        time.sleep(.1)
    raise RuntimeError("delivery timeout")


with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Receiver) as mock:
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    db = Path(tmp) / "db"
    sp.run(["initdb", "-D", db, "-A", "trust", "-U", "postgres"], check=True, stdout=sp.DEVNULL)
    ctl = ["pg_ctl", "-D", db, "-s", "-w"]
    sp.run(ctl + ["-l", Path(tmp) / "log", "-o", "-p 55647 -k '' -h 127.0.0.1", "start"], check=True)
    try:
        env = dict(PATH=os.environ["PATH"], WEBHOOK_ID="lab",
                   WEBHOOK_URL=f"http://127.0.0.1:{mock.server_port}/events",
                   ADMIN_TOKEN=secrets.token_hex(24), AGENT_TOKEN=secrets.token_hex(24),
                   DATABASE_URL="postgresql://postgres@127.0.0.1:55647/postgres",
                   BIND_ADDR="127.0.0.1:18085", POLL_ROLE="central")
        critical = dict(site="lab", host="sample", cpu=98, memory=10, disk=20)
        for run in range(2):
            with sp.Popen(["target/debug/server"], env=env) as proc:
                try:
                    wait(lambda: api("delivery")["channel"] == "lab")
                    if run == 0:
                        api("ingest", critical)
                        api("ingest", critical)
                        wait(lambda: len(received) == 1)
                        assert api("delivery")["pending"] == 1
                    else:
                        wait(lambda: api("delivery")["sent"] == 1)
                        api("ingest", dict(critical, cpu=10))
                        wait(lambda: api("delivery")["sent"] == 2)
                        assert api("delivery") == dict(channel="lab", sent=2, pending=0, failed=0)
                finally:
                    proc.terminate()
        assert len(received) == 3 and received[0] == received[1]
        assert received[0][0] != received[2][0]
        assert [r["state"] for _, r in received] == ["CRIT", "CRIT", "OK"]
        assert all(set(r) == {"id","time","site","host","service","previous","state"} for _, r in received)
        print("PASS webhook recovery, stable retry key, transition deduplication and restart")
    finally:
        sp.run(ctl + ["-m", "fast", "stop"], check=True)
        mock.shutdown()
