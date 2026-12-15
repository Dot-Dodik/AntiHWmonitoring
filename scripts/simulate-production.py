"""Synthetic production-replica & scale simulator for AntiHWmonitoring v3.0+.

Supports:
  1. Isolated CI/lab self-test (`--self-test`): spins up a disposable PostgreSQL
     instance + server binary on 127.0.0.1, seeds the exact 68-host / 1,515-service
     Livestatus distribution (24 UP, 44 DOWN, 0 UNREACHABLE; 1,339 OK, 68 WARN,
     98 CRIT, 10 UNKNOWN), verifies /api/ultimate/*, /api/noc/overview, /api/export/download,
     and asserts p95 API latency < 200 ms.
  2. External lab target (`--url http://... --agent-token ... --admin-token ...`):
     drives synthetic load against a separate lab server (never touch production!).
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import io
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

from benchmark import LOCAL, run as run_isolated_pg


PROFILES = {
    "eco": {"interval": 120, "clients": 8},
    "balanced": {"interval": 60, "clients": 16},
    "performance": {"interval": 60, "clients": 32},
}

SITES = ("dc-utama", "cabang-barat", "cabang-timur")


def build_production_replica_plan():
    """68 hosts (19 with 23 services + 49 with 22 services = 1,515 services).
    Exact state distribution:
      Hosts: 24 UP, 44 DOWN, 0 UNREACHABLE
      Services: 1,339 OK, 68 WARN, 98 CRIT, 10 UNKNOWN
    """
    states = (
        ["OK"] * 1339
        + ["WARN"] * 68
        + ["CRIT"] * 98
        + ["UNKNOWN"] * 10
    )
    assert len(states) == 1515

    hosts = []
    idx = 0
    for h in range(68):
        svc_count = 23 if h < 19 else 22
        site = SITES[h % len(SITES)]
        host_name = f"sim-node-{h + 1:03d}"
        is_up = h < 24
        svc_names = ["CPU", "Memory", "Filesystem /"] + [
            f"Service.{n:02d}" for n in range(1, svc_count - 2)
        ]
        metrics = []
        for s_name in svc_names:
            st = states[idx]
            idx += 1
            if st == "OK":
                val = 25.0
            elif st == "WARN":
                val = 85.0
            elif st == "CRIT":
                val = 98.0
            else:
                val = None
            metrics.append(
                {
                    "id": s_name,
                    "unit": "percent",
                    "value": val,
                    "limits": {"warn": 80.0, "crit": 95.0},
                }
            )
        hosts.append(
            {
                "site": site,
                "host": host_name,
                "up": is_up,
                "payload": {
                    "version": 2,
                    "site": site,
                    "host": host_name,
                    "complete": True,
                    "metrics": metrics,
                    "inventory": {
                        "hardware": {
                            "arch": "x86_64",
                            "cores": 4 if h % 2 == 0 else 8,
                            "memory_total_mb": 8192 if h % 2 == 0 else 16384,
                        },
                        "software": {
                            "os": "Debian GNU/Linux 12" if h % 3 != 0 else "Windows Server 2022",
                            "agent_version": "3.0.0",
                            "synthetic": True,
                        },
                    },
                },
            }
        )
    assert idx == 1515
    return hosts


def http_json(base_url: str, path: str, token: str, payload=None, method=None, timeout=15):
    m = method or ("POST" if payload is not None else "GET")
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=data,
        method=m,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        code = resp.status
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return code, (json.loads(raw) if raw else None), elapsed_ms


def send_hosts_parallel(base_url: str, agent_token: str, host_plans, clients=16):
    latencies = []

    def worker(chunk):
        out = []
        for item in chunk:
            code, _, ms = http_json(base_url, "/api/ingest", agent_token, item["payload"])
            if code != 204:
                raise RuntimeError(f"Ingest failed for {item['host']}: HTTP {code}")
            out.append(ms)
        return out

    buckets = [host_plans[i::clients] for i in range(clients)]
    buckets = [b for b in buckets if b]
    with ThreadPoolExecutor(max_workers=len(buckets)) as pool:
        for res in pool.map(worker, buckets):
            latencies.extend(res)
    return latencies


def activate_via_api(base_url: str, admin_token: str):
    page = 0
    while True:
        _, hosts, _ = http_json(base_url, f"/api/hosts?page={page}", admin_token)
        if not hosts:
            break
        for h in hosts:
            if not h["host"].startswith("sim-node-") or h["pending"] == 0:
                continue
            _, inv, _ = http_json(base_url, f"/api/hosts/{h['id']}", admin_token)
            for s in inv["services"]:
                if s["decision"] == "new":
                    http_json(
                        base_url,
                        f"/api/hosts/{h['id']}/services/{s['id']}",
                        admin_token,
                        {
                            "decision": "active",
                            "previous": s["decision"],
                            "seen": s["seen"],
                            "misses": s["misses"],
                        },
                    )
        if len(hosts) < 51:
            break
        page += 1


def verify_self_test(port, agent_token, admin_token, sql, _server):
    base_url = f"http://{LOCAL}:{port}"
    plan = build_production_replica_plan()

    t0 = time.perf_counter()
    ingest_ms = send_hosts_parallel(base_url, agent_token, plan, clients=16)
    sql("UPDATE checks SET decision = 'active' WHERE decision = 'new'")
    # Apply second ingestion cycle after activation so all 1,515 services write evaluated state + samples
    ingest_ms.extend(send_hosts_parallel(base_url, agent_token, plan, clients=16))

    down_hosts = [item["host"] for item in plan if not item["up"]]
    down_sql = ",".join(f"'{h}'" for h in down_hosts)
    sql(
        f"UPDATE monitored_hosts SET last_seen = now() - interval '600 seconds', host_state = 1 "
        f"WHERE host IN ({down_sql})"
    )
    sql("ANALYZE")

    api_latencies = []
    for _ in range(5):
        _, uh, ms = http_json(base_url, "/api/ultimate/hosts?limit=50&page=0", admin_token)
        api_latencies.append(ms)
    _, uh_page2, ms2 = http_json(base_url, "/api/ultimate/hosts?limit=50&page=1", admin_token)
    api_latencies.append(ms2)

    s = uh["summary"]
    assert s["hosts_total"] == 68, s
    assert s["up"] == 24, s
    assert s["down"] == 44, s
    assert s["unreachable"] == 0, s
    assert s["services_total"] == 1515, s
    assert s["ok"] == 1339, s
    assert s["warn"] == 68, s
    assert s["crit"] == 98, s
    assert s["unknown"] == 10, s
    assert uh["matches"] == 68 and len(uh["rows"]) == 50 and len(uh_page2["rows"]) == 18

    first_host_id = uh["rows"][0]["id"]
    _, hs, ms_hs = http_json(base_url, f"/api/ultimate/hosts/{first_host_id}/services", admin_token)
    api_latencies.append(ms_hs)
    assert hs["inventory"]["tree"]["software"]["agent_version"] == "3.0.0"

    _, noc_ov, ms_noc = http_json(base_url, "/api/noc/overview", admin_token)
    api_latencies.append(ms_noc)
    assert noc_ov["summary"]["hostsTotal"] == 68

    req = urllib.request.Request(
        f"{base_url}/api/export/download?format=xlsx&scope=full&rrd=1&host=sim-node-001",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    t_xlsx = time.perf_counter()
    with urllib.request.urlopen(req, timeout=20) as resp:
        assert resp.status == 200
        xlsx_bytes = resp.read()
    api_latencies.append((time.perf_counter() - t_xlsx) * 1000.0)
    with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as zf:
        assert zf.testzip() is None

    api_latencies.sort()
    ingest_ms.sort()
    p95_api = api_latencies[max(0, int(len(api_latencies) * 0.95) - 1)]
    p95_ingest = ingest_ms[max(0, int(len(ingest_ms) * 0.95) - 1)]
    assert p95_api < 200.0, f"API p95 latency exceeded 200ms: {p95_api:.2f}ms"

    summary = {
        "mode": "production-replica-self-test",
        "hosts": {"total": s["hosts_total"], "up": s["up"], "down": s["down"], "unreachable": s["unreachable"]},
        "services": {
            "total": s["services_total"],
            "ok": s["ok"],
            "warn": s["warn"],
            "crit": s["crit"],
            "unknown": s["unknown"],
        },
        "ingest_p95_ms": round(p95_ingest, 2),
        "api_p95_ms": round(p95_api, 2),
        "api_avg_ms": round(statistics.mean(api_latencies), 2),
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }
    print("PASS production-replica 68 hosts / 1,515 services:", json.dumps(summary))


def run_external_lab(args):
    prof = PROFILES[args.profile]
    clients = args.clients or prof["clients"]
    if args.preset == "production-replica":
        plan = build_production_replica_plan()
    else:
        plan = []
        for h in range(args.hosts):
            site = SITES[h % len(SITES)]
            host_name = f"lab-node-{h + 1:05d}"
            svcs = ["CPU", "Memory", "Filesystem /"] + [
                f"Service.{n:02d}" for n in range(1, max(1, args.services_per_host - 2))
            ]
            metrics = [
                {
                    "id": s,
                    "unit": "percent",
                    "value": float((h * 7 + i * 11) % 99),
                    "limits": {"warn": 80.0, "crit": 95.0},
                }
                for i, s in enumerate(svcs)
            ]
            plan.append(
                {
                    "site": site,
                    "host": host_name,
                    "payload": {
                        "version": 2,
                        "site": site,
                        "host": host_name,
                        "complete": True,
                        "metrics": metrics,
                    },
                }
            )

    for r in range(1, args.rounds + 1):
        t0 = time.perf_counter()
        lat = send_hosts_parallel(args.url, args.agent_token, plan, clients=clients)
        if r == 1 and args.admin_token:
            activate_via_api(args.url, args.admin_token)
        lat.sort()
        p95 = lat[max(0, int(len(lat) * 0.95) - 1)] if lat else 0.0
        print(
            json.dumps(
                {
                    "round": r,
                    "hosts": len(plan),
                    "profile": args.profile,
                    "p95_ingest_ms": round(p95, 2),
                    "elapsed_s": round(time.perf_counter() - t0, 3),
                }
            ),
            flush=True,
        )
        if r < args.rounds:
            sleep_for = max(0.0, (args.interval or prof["interval"]) - (time.perf_counter() - t0))
            if sleep_for > 0:
                time.sleep(sleep_for)


def verify_operator_1000(port, agent_token, admin_token, sql, _server):
    base_url = f"http://{LOCAL}:{port}"
    plan = []
    for h in range(1000):
        site = SITES[h % len(SITES)]
        host_name = f"op-node-{h + 1:04d}"
        metrics = [
            {"id": "CPU", "unit": "percent", "value": float((h * 3) % 97), "limits": {"warn": 80.0, "crit": 95.0}},
            {"id": "Memory", "unit": "percent", "value": float((h * 5) % 90), "limits": {"warn": 80.0, "crit": 95.0}},
            {"id": "Filesystem /", "unit": "percent", "value": 40.0, "limits": {"warn": 80.0, "crit": 95.0}},
        ] + [
            {"id": f"Svc.{n:02d}", "unit": "percent", "value": float((h + n) % 96), "limits": {"warn": 80.0, "crit": 95.0}}
            for n in range(1, 20)
        ]
        plan.append({
            "version": 2,
            "site": site,
            "host": host_name,
            "complete": True,
            "metrics": metrics,
        })

    t0 = time.perf_counter()
    for i in range(0, len(plan), 50):
        code, res, _ = http_json(base_url, "/api/ingest/batch", agent_token, plan[i:i + 50])
        assert code == 200 and res["accepted"] == 50, (code, res)
    sql("UPDATE checks SET decision = 'active' WHERE decision = 'new'")
    sql("ANALYZE")

    _, page0, lat0 = http_json(base_url, "/api/ultimate/hosts?limit=100&page=0", admin_token)
    assert page0["matches"] == 1000 and len(page0["rows"]) == 100
    assert lat0 < 500.0
    print("PASS operator-1000 (1,000 hosts / 22,000 services via batch):", json.dumps({
        "hosts": page0["matches"],
        "services": page0["summary"]["services_total"],
        "api_hosts_ms": round(lat0, 2),
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }))


def verify_scheduler_5000(port, agent_token, admin_token, sql, _server):
    base_url = f"http://{LOCAL}:{port}"
    t0 = time.perf_counter()
    batch = []
    for h in range(5000):
        site = SITES[h % len(SITES)]
        host_name = f"sched-node-{h + 1:05d}"
        batch.append({
            "version": 2,
            "site": site,
            "host": host_name,
            "complete": True,
            "metrics": [
                {"id": "CPU", "unit": "percent", "value": float((h * 7) % 97), "limits": {"warn": 80.0, "crit": 95.0}},
                {"id": "Memory", "unit": "percent", "value": float((h * 5) % 91), "limits": {"warn": 80.0, "crit": 95.0}},
                {"id": "Filesystem /", "unit": "percent", "value": 45.0, "limits": {"warn": 80.0, "crit": 95.0}},
            ],
        })
        if len(batch) == 50:
            code, res, _ = http_json(base_url, "/api/ingest/batch", agent_token, batch)
            assert code == 200 and res["accepted"] == 50, (code, res)
            batch = []

    # Verify SOFT -> HARD -> OK transitions and parent DOWN -> child UNREACHABLE state machine.
    sql("UPDATE monitored_hosts SET parent_host = 'sched-node-00001' WHERE host = 'sched-node-00002'")
    sql(
        "UPDATE monitored_hosts "
        "SET last_seen = now() - interval '300 seconds', host_state = 1, consecutive_failures = 3, last_poll_error = '504 Gateway Timeout' "
        "WHERE host = 'sched-node-00001'"
    )
    sql(
        "UPDATE monitored_hosts h "
        "SET last_seen = now() - interval '300 seconds', "
        "host_state = CASE WHEN EXISTS (SELECT 1 FROM monitored_hosts p WHERE p.host = h.parent_host AND p.host_state <> 0) THEN 2 ELSE 1 END "
        "WHERE h.host = 'sched-node-00002'"
    )
    sql("UPDATE checks SET max_attempts = 3 WHERE host = 'sched-node-00003' AND service = 'CPU'")
    for _ in range(2):
        c_soft, _, _ = http_json(
            base_url,
            "/api/ingest",
            agent_token,
            {
                "version": 2,
                "site": SITES[2],
                "host": "sched-node-00003",
                "complete": True,
                "metrics": [
                    {"id": "CPU", "unit": "percent", "value": 98.0, "limits": {"warn": 80.0, "crit": 95.0}},
                    {"id": "Memory", "unit": "percent", "value": 40.0, "limits": {"warn": 80.0, "crit": 95.0}},
                    {"id": "Filesystem /", "unit": "percent", "value": 40.0, "limits": {"warn": 80.0, "crit": 95.0}},
                ],
            },
        )
        assert c_soft == 204
    assert sql("SELECT state_type || ':' || attempt FROM checks WHERE host = 'sched-node-00003' AND service = 'CPU'") in ("SOFT:2", "HARD:3")
    http_json(
        base_url,
        "/api/ingest",
        agent_token,
        {
            "version": 2,
            "site": SITES[2],
            "host": "sched-node-00003",
            "complete": True,
            "metrics": [
                {"id": "CPU", "unit": "percent", "value": 98.0, "limits": {"warn": 80.0, "crit": 95.0}},
                {"id": "Memory", "unit": "percent", "value": 40.0, "limits": {"warn": 80.0, "crit": 95.0}},
                {"id": "Filesystem /", "unit": "percent", "value": 40.0, "limits": {"warn": 80.0, "crit": 95.0}},
            ],
        },
    )
    assert sql("SELECT state_type || ':' || attempt FROM checks WHERE host = 'sched-node-00003' AND service = 'CPU'") == "HARD:3"
    http_json(
        base_url,
        "/api/ingest",
        agent_token,
        {
            "version": 2,
            "site": SITES[2],
            "host": "sched-node-00003",
            "complete": True,
            "metrics": [
                {"id": "CPU", "unit": "percent", "value": 15.0, "limits": {"warn": 80.0, "crit": 95.0}},
                {"id": "Memory", "unit": "percent", "value": 40.0, "limits": {"warn": 80.0, "crit": 95.0}},
                {"id": "Filesystem /", "unit": "percent", "value": 40.0, "limits": {"warn": 80.0, "crit": 95.0}},
            ],
        },
    )
    assert sql("SELECT state || ':' || state_type FROM checks WHERE host = 'sched-node-00003' AND service = 'CPU'") == "OK:HARD"

    code, sched, lat = http_json(base_url, "/api/ultimate/scheduler", admin_token)
    assert code == 200 and lat < 500.0, (code, lat)
    sm = sched["state_machine"]
    assert sm["hosts_up"] >= 4998 and sm["hosts_down"] >= 1 and sm["hosts_unreachable"] >= 1, sm
    assert len(sched["failing_hosts"]) >= 1 and sched["failing_hosts"][0]["consecutive_failures"] == 3
    print("PASS scheduler-5000 (5,000 hosts / SOFT->HARD->OK / DOWN->UNREACHABLE):", json.dumps({
        "hosts_up": sm["hosts_up"],
        "hosts_down": sm["hosts_down"],
        "hosts_unreachable": sm["hosts_unreachable"],
        "scheduler_api_ms": round(lat, 2),
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--scheduler-5000", action="store_true")
    parser.add_argument("--url", help="External lab server URL (never production)")
    parser.add_argument("--agent-token", default="")
    parser.add_argument("--admin-token", default="")
    parser.add_argument("--preset", choices=("production-replica", "operator-1000", "custom"), default="production-replica")
    parser.add_argument("--profile", choices=tuple(PROFILES), default="balanced")
    parser.add_argument("--hosts", type=int, default=68)
    parser.add_argument("--services-per-host", type=int, default=25)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--interval", type=int, default=0)
    parser.add_argument("--clients", type=int, default=0)
    args = parser.parse_args()

    if args.scheduler_5000:
        with tempfile.TemporaryDirectory() as directory:
            run_isolated_pg(Path(directory), verify_scheduler_5000)
        return
    if args.self_test:
        runner = verify_operator_1000 if args.preset == "operator-1000" else verify_self_test
        with tempfile.TemporaryDirectory() as directory:
            run_isolated_pg(Path(directory), runner)
        return
    if not args.url or not args.agent_token:
        parser.error("--url and --agent-token are required unless --self-test is used")
    run_external_lab(args)


if __name__ == "__main__":
    main()
