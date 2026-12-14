"""Isolated HTTP push test. Never accepts external server or database addresses."""
import json
import os
import secrets
import socket
import subprocess as sp
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

LOCAL = "127.0.0.1"
HOSTS = 10_000
CLIENTS = 16
SERVER = Path(__file__).resolve().parents[1] / "target/release/server"


def free_port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


def cycle(port, token, number):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    extras = {f"queue{i}": i + number for i in range(17)}

    def send(offset):
        elapsed = []
        with closing(HTTPConnection(LOCAL, port, timeout=30)) as client:
            for i in range(offset, HOSTS, CLIENTS):
                payload = json.dumps(dict(site=f"site{i % 10}", host=f"node{i}",
                                          cpu=20 + number, memory=41, disk=53, services=extras))
                start = time.perf_counter()
                client.request("POST", "/api/ingest", payload, headers)
                res = client.getresponse()
                res.read()
                if res.status != 204:
                    raise RuntimeError(f"node{i}: HTTP {res.status}")
                elapsed.append(1000 * (time.perf_counter() - start))
        return elapsed

    start = time.perf_counter()
    with ThreadPoolExecutor(CLIENTS) as pool:
        times = sorted(t for series in pool.map(send, range(CLIENTS)) for t in series)
    seconds = time.perf_counter() - start
    print(json.dumps(dict(cycle=number, accepted=len(times), seconds=round(seconds, 3),
                          reports_per_second=round(len(times) / seconds, 2),
                          latency_ms={f"p{p}": round(times[len(times)*p//100-1], 2)
                                      for p in (50, 95, 99)})), flush=True)


def run(folder, exercise=None, prepare=None, starts=1):
    env = dict(PATH=os.environ["PATH"], LC_ALL="C", PGUSER="postgres", PGHOST=LOCAL,
               PGDATABASE="postgres", PGPORT=str(free_port()), PGPASSWORD=secrets.token_hex(24))
    password = folder / "pw"
    password.write_text(env["PGPASSWORD"] + "\n")
    data = folder / "db"
    sp.run(["initdb", "-D", data, "-U", "postgres", "-A", "scram-sha-256",
            "--pwfile", password, "-E", "UTF8"], env=env, check=True, stdout=sp.DEVNULL)
    password.unlink()
    ctl = ["pg_ctl", "-D", data, "-w", "-s"]
    sp.run(ctl + ["-l", folder / "log", "-o", f"-k '' -h {LOCAL} -p {env['PGPORT']}", "start"],
           check=True, env=env)
    try:
        def sql(statement):
            return sp.check_output(["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", statement],
                                   env=env, text=True).strip()

        if prepare:
            prepare(sql)
        result = None
        for _ in range(starts):
            result = launch(env, sql, exercise)
        return result
    finally:
        sp.run(ctl + ["-m", "fast", "stop"], env=env, check=True)


def launch(env, sql, exercise):
    port = free_port()
    admin, agent = secrets.token_hex(24), secrets.token_hex(24)
    url = f"postgresql://postgres:{env['PGPASSWORD']}@{LOCAL}:{env['PGPORT']}/postgres"
    with sp.Popen([SERVER], env=dict(DATABASE_URL=url, ADMIN_TOKEN=admin, AGENT_TOKEN=agent,
                                     BIND_ADDR=f"{LOCAL}:{port}", POLL_ROLE="central"),
                  stdout=sp.DEVNULL, stderr=sp.DEVNULL) as server:
        try:
            for _ in range(150):
                if server.poll() is not None:
                    raise RuntimeError("server exited")
                try:
                    with closing(HTTPConnection(LOCAL, port, timeout=2)) as conn:
                        conn.request("GET", "/healthz")
                        if conn.getresponse().status == 200:
                            break
                except OSError:
                    pass
                time.sleep(.1)
            else:
                raise RuntimeError("server startup timeout")
            if exercise is not None:
                return exercise(port, agent, admin, sql, server)
            cycle(port, agent, 0)
            # Fixture setup only. Discovery leaves non-core services pending.
            sql("UPDATE checks SET decision='active' WHERE decision='new'")
            sql("ANALYZE")
            for n in (1, 2):
                cycle(port, agent, n)
                counts = sql("""SELECT count(*), min(total), max(total), sum(points)
                    FROM (SELECT site, host, count(distinct id) total, count(check_id) points
                    FROM checks LEFT JOIN samples ON id=check_id
                    WHERE decision='active' GROUP BY site,host) inventory""")
                if counts != f"{HOSTS}|20|20|{HOSTS*(3+20*n)}":
                    raise RuntimeError(counts)
                invalid = sql(f"""SELECT count(*) FROM (
                    SELECT id FROM checks LEFT JOIN samples ON id=check_id
                    GROUP BY id HAVING count(check_id) <> {n} +
                    CASE WHEN service IN ('CPU','Memory','Filesystem /') THEN 1 ELSE 0 END
                    ) mismatches""")
                if invalid != "0":
                    raise RuntimeError(f"{invalid} inconsistent series")
                print("hosts|min|max|samples", counts, flush=True)
            for path, key, expected in (("dashboard", "matches", HOSTS*20),
                                        ("reports", "total", HOSTS)):
                with closing(HTTPConnection(LOCAL, port, timeout=60)) as conn:
                    start = time.perf_counter()
                    conn.request("GET", "/api/" + path, headers={"Authorization": "Bearer " + admin})
                    res = conn.getresponse()
                    if res.status != 200 or json.load(res)[key] != expected:
                        raise RuntimeError(path)
                    print(path, expected, round(time.perf_counter()-start, 3), "seconds")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except sp.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
