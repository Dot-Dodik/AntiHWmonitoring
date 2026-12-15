"""Measure module cost with rollups + NOC worker enabled vs disabled on disposable PostgreSQL."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import tempfile
import time

from benchmark import LOCAL, SERVER, free_port

HOSTS = 2000
CLIENTS = 16


def measure_profile(folder: Path, rollups: str, noc_worker: str):
    env = dict(
        PATH=os.environ["PATH"],
        LC_ALL="C",
        PGUSER="postgres",
        PGHOST=LOCAL,
        PGDATABASE="postgres",
        PGPORT=str(free_port()),
        PGPASSWORD=secrets.token_hex(24),
    )
    pw = folder / "pw"
    pw.write_text(env["PGPASSWORD"] + "\n")
    db_dir = folder / "db"
    sp.run(
        ["initdb", "-D", db_dir, "-U", "postgres", "-A", "scram-sha-256", "--pwfile", pw, "-E", "UTF8"],
        env=env,
        check=True,
        stdout=sp.DEVNULL,
    )
    pw.unlink()
    ctl = ["pg_ctl", "-D", db_dir, "-w", "-s"]
    sp.run(ctl + ["-l", folder / "log", "-o", f"-k '' -h {LOCAL} -p {env['PGPORT']}", "start"], env=env, check=True)
    try:
        port = free_port()
        admin, agent = secrets.token_hex(24), secrets.token_hex(24)
        url = f"postgresql://postgres:{env['PGPASSWORD']}@{LOCAL}:{env['PGPORT']}/postgres"
        with sp.Popen(
            [SERVER],
            env=dict(
                DATABASE_URL=url,
                ADMIN_TOKEN=admin,
                AGENT_TOKEN=agent,
                BIND_ADDR=f"{LOCAL}:{port}",
                POLL_ROLE="central",
                ENABLE_ROLLUPS=rollups,
                ENABLE_NOC_WORKER=noc_worker,
            ),
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        ) as srv:
            try:
                for _ in range(150):
                    try:
                        with closing(HTTPConnection(LOCAL, port, timeout=2)) as conn:
                            conn.request("GET", "/healthz")
                            if conn.getresponse().status == 200:
                                break
                    except OSError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("server startup timeout")

                headers = {"Authorization": f"Bearer {agent}", "Content-Type": "application/json"}

                def send(offset):
                    elapsed = []
                    with closing(HTTPConnection(LOCAL, port, timeout=30)) as client:
                        for i in range(offset, HOSTS, CLIENTS):
                            payload = json.dumps(dict(site=f"s{i % 10}", host=f"modnode{i}", cpu=31, memory=42, disk=51))
                            t0 = time.perf_counter()
                            client.request("POST", "/api/ingest", payload, headers)
                            res = client.getresponse()
                            res.read()
                            if res.status != 204:
                                raise RuntimeError(f"HTTP {res.status}")
                            elapsed.append((time.perf_counter() - t0) * 1000.0)
                    return elapsed

                t_start = time.perf_counter()
                with ThreadPoolExecutor(CLIENTS) as pool:
                    times = sorted(x for chunk in pool.map(send, range(CLIENTS)) for x in chunk)
                secs = time.perf_counter() - t_start
                return {
                    "rollups": rollups,
                    "noc_worker": noc_worker,
                    "hosts": HOSTS,
                    "reports_per_sec": round(len(times) / secs, 2),
                    "p95_ms": round(times[int(len(times) * 0.95) - 1], 2),
                }
            finally:
                srv.terminate()
                srv.wait(timeout=5)
    finally:
        sp.run(ctl + ["-m", "fast", "stop"], env=env, check=True)


if __name__ == "__main__":
    results = []
    for rollups, noc in (("1", "1"), ("0", "0")):
        with tempfile.TemporaryDirectory() as tmp:
            results.append(measure_profile(Path(tmp), rollups, noc))
    print(json.dumps(results, indent=2))
