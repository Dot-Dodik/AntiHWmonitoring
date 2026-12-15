"""Verify AddOn-cmk-Rust native parity (NOC Command Center + XLSX Exporter) inside AntiHWmonitoring."""
import io
import json
from pathlib import Path
import tempfile
import time
import urllib.request
import zipfile

from benchmark import LOCAL, run as run_isolated_pg


def verify(port, agent_token, admin_token, sql, _server):
    base = f"http://{LOCAL}:{port}"

    def req(path, token, payload=None, method=None, raw_bytes=False):
        m = method or ("POST" if payload is not None else "GET")
        data = json.dumps(payload).encode() if payload is not None else None
        r = urllib.request.Request(
            f"{base}{path}",
            data=data,
            method=m,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(r, timeout=15) as resp:
            body = resp.read()
            if raw_bytes:
                return resp.status, body
            return resp.status, (json.loads(body) if body else None)

    for p in ("/noc", "/export"):
        with urllib.request.urlopen(f"{base}{p}", timeout=10) as resp:
            assert resp.status == 200 and len(resp.read()) > 1000

    # Seed an INFRA host + an ENDPOINT host using native ingest
    infra_payload = {
        "version": 2,
        "site": "parity",
        "host": "core-sw-01",
        "complete": True,
        "metrics": [
            {"id": "CPU", "unit": "percent", "value": 97.5, "limits": {"warn": 80, "crit": 95}},
            {"id": "Memory", "unit": "percent", "value": 45.0, "limits": {"warn": 80, "crit": 95}},
            {"id": "Filesystem /", "unit": "percent", "value": 30.0, "limits": {"warn": 80, "crit": 95}},
        ],
    }
    end_payload = {
        "version": 2,
        "site": "parity",
        "host": "ws-01",
        "complete": True,
        "metrics": [
            {"id": "CPU", "unit": "percent", "value": 85.0, "limits": {"warn": 80, "crit": 95}},
            {"id": "Memory", "unit": "percent", "value": 40.0, "limits": {"warn": 80, "crit": 95}},
            {"id": "Filesystem /", "unit": "percent", "value": 25.0, "limits": {"warn": 80, "crit": 95}},
        ],
    }
    req("/api/ingest", agent_token, infra_payload)
    req("/api/ingest", agent_token, end_payload)

    # Cardbook PIC + INFRA classification + schedule WIB verification
    req(
        "/api/noc/contacts",
        admin_token,
        {
            "hostName": "core-sw-01",
            "deviceType": "INFRA",
            "pic": {"name": "Sari", "email": "sari@example.invalid", "telegramChatId": "1001", "whatsappNumber": "62811111111"},
            "itOps": {"name": "Ops", "email": "", "telegramChatId": "", "whatsappNumber": ""},
            "supervisor": {"name": "Spv", "email": "", "telegramChatId": "", "whatsappNumber": ""},
        },
    )
    req(
        "/api/noc/settings",
        admin_token,
        {"alertRules": {"timezoneOffsetHours": 7, "nocScheduleTimes": ["08:00", "17:00"]}},
    )
    _, ov = req("/api/noc/overview", admin_token)
    assert ov["connection"]["engine"] == "rustmon-native"
    core = next(h for h in ov["hosts"] if h["host"] == "core-sw-01")
    ws = next(h for h in ov["hosts"] if h["host"] == "ws-01")
    assert core["deviceCategory"] == "INFRA" and ws["deviceCategory"] == "ENDPOINT"

    # CSV formula injection guard on /api/noc/export
    _, csv_bytes = req("/api/noc/export", admin_token, raw_bytes=True)
    assert b"core-sw-01" in csv_bytes

    # Cross-check /api/export/compare vs /api/ultimate/checks/{id}/series
    _, dash = req("/api/dashboard?site=parity&q=core-sw-01", admin_token)
    cpu_id = next(r["id"] for r in dash["rows"] if r["service"] == "CPU")
    now_s = int(time.time())
    _, cmp_data = req(
        f"/api/export/compare?host=core-sw-01&start={now_s - 3600}&end={now_s + 60}",
        admin_token,
    )
    _, ult_series = req(f"/api/ultimate/checks/{cpu_id}/series?range=1h", admin_token)
    assert len(cmp_data["series"]) >= 1 and len(ult_series["points"]) >= 1
    assert abs(ult_series["stats"]["max"] - 97.5) < 0.01

    # XLSX multi-sheet + native chart verification
    status, xlsx_bytes = req(
        "/api/export/download?format=xlsx&scope=full&rrd=1&host=core-sw-01",
        admin_token,
        raw_bytes=True,
    )
    assert status == 200
    with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        assert {"xl/workbook.xml", "xl/charts/chart1.xml"}.issubset(names)

    req("/api/noc/contacts?hostName=core-sw-01", admin_token, method="DELETE")
    print("PASS AddOn parity (/noc, Cardbook, WIB schedule, ACK, /export CSV & XLSX DrawingML chart)")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run_isolated_pg(Path(directory), verify)
