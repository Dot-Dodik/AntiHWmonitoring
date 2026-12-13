"""Local-only LDAPS simple bind fixture and role/session/audit integration."""
import http.client
import json
import os
from pathlib import Path
import secrets
import socketserver
import ssl
import subprocess as sp
import tempfile
import threading
import time

PASSWORD = secrets.token_hex(16)
ADMIN = secrets.token_hex(24)


def tlv(tag, data):
    assert len(data) < 128
    return bytes([tag, len(data)]) + data


class Bind(socketserver.StreamRequestHandler):
    def handle(self):
        tag, size = self.rfile.read(2)
        packet = self.rfile.read(size)
        assert tag == 48 and packet[0] == 2
        mid = packet[:2 + packet[1]]
        dn = b"uid=localtest,dc=lab"
        bind = tlv(96, b"\x02\x01\x03" + tlv(4, dn) + tlv(128, PASSWORD.encode()))
        code = 0 if packet == mid + bind else 49
        self.wfile.write(tlv(48, mid + tlv(97, bytes([10, 1, code, 4, 0, 4, 0]))))


def api(path, token=None, payload=None, expected=200):
    conn = http.client.HTTPConnection("127.0.0.1", 18084, timeout=10)
    try:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        conn.request("GET" if payload is None else "POST", "/api/" + path,
                     None if payload is None else json.dumps(payload), headers)
        res = conn.getresponse()
        assert res.status == expected, (path, res.status, expected)
        body = res.read()
        return json.loads(body) if body else None
    finally:
        conn.close()


def test():
    info = dict(username="localtest", password=PASSWORD)
    for _ in range(100):
        try:
            api("dashboard", ADMIN)
            break
        except ConnectionRefusedError:
            time.sleep(.1)
    api("login", payload=dict(info, password=""), expected=401)
    api("login", payload=dict(info, password=secrets.token_hex(16)), expected=401)
    login = api("login", payload=info)
    key = login["token"]
    assert login["role"] == "operator"
    assert api("dashboard", key)["actor"] == "ldap/localtest"
    api("audit", key, expected=403)
    api("hosts", key, dict(site="lab", host="sample", alias="Node",
                            mode="push", status="enabled"), 403)
    api("logout", key, {}, 204)
    api("dashboard", key, expected=401)
    rows = api("audit", ADMIN)
    assert [(r["actor"], r["action"], r["status"]) for r in rows] == [
        ("ldap/localtest", "/api/logout", 204), ("ldap/localtest", "/api/hosts", 403)]
    assert all(s not in json.dumps(rows) for s in (PASSWORD, key, ADMIN))
    print("PASS local LDAPS bind, role, logout, audit access and redaction")


with tempfile.TemporaryDirectory() as td, socketserver.TCPServer(("127.0.0.1", 0), Bind) as fixture:
    cert, key, data = [Path(td) / name for name in ("cert", "key", "db")]
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-out", cert, "-keyout", key], check=True, stderr=sp.DEVNULL)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    fixture.socket = ctx.wrap_socket(fixture.socket, server_side=True)
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    sp.run(["initdb", "-D", data, "-A", "trust", "-U", "postgres"], check=True, stdout=sp.DEVNULL)
    ctl = ["pg_ctl", "-D", data, "-w", "-s"]
    sp.run(ctl + ["-l", Path(td) / "log", "-o", "-p 55646 -k '' -h 127.0.0.1", "start"], check=True)
    try:
        env = dict(PATH=os.environ["PATH"], SSL_CERT_FILE=str(cert),
                   LDAP_URL=f"ldaps://localhost:{fixture.server_address[1]}",
                   LDAP_ROLES="localtest=operator", LDAP_BASE_DN="dc=lab",
                   ADMIN_TOKEN=ADMIN, AGENT_TOKEN=secrets.token_hex(24),
                   DATABASE_URL="postgresql://postgres@127.0.0.1:55646/postgres",
                   BIND_ADDR="127.0.0.1:18084", POLL_ROLE="central")
        with sp.Popen(["target/debug/server"], env=env) as proc:
            try:
                test()
            finally:
                proc.terminate()
    finally:
        sp.run(ctl + ["-m", "fast", "stop"], check=True)
        fixture.shutdown()
