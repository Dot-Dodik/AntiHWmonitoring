"""Continuous lab test using a disposable database and local release server."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPConnection
import json
from pathlib import Path
import shutil
import tempfile
import time

from benchmark import LOCAL, run


def emit(event, **fields):
    print(json.dumps(dict(event=event, utc=datetime.now(timezone.utc).isoformat(), **fields)),
          flush=True)


def test(port, token, admin, sql, server, short, use_batch=False):
    hosts, interval, rounds = (100, 4, 3) if short else (10_000, 120, 720)
    batch = 100
    batches = hosts // batch
    mode = "smoke" if short else "24h"
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    accepted = 0
    start = time.monotonic()

    def send(offset, cycle):
        payload = json.dumps(dict(site="synthetic", host=f"node-{offset}", cpu=20 + cycle % 50,
                                  memory=55, disk=37))
        then = time.monotonic()
        with closing(HTTPConnection(LOCAL, port, timeout=10)) as conn:
            conn.request("POST", "/api/ingest", payload, headers)
            res = conn.getresponse()
            res.read()
            if res.status != 204:
                raise RuntimeError(f"ingest HTTP {res.status}")
        return (time.monotonic() - then) * 1000

    def send_batch(first, count, cycle):
        payload = json.dumps([
            dict(site="synthetic", host=f"node-{offset}", cpu=20 + cycle % 50, memory=55, disk=37)
            for offset in range(first, first + count)
        ])
        then = time.monotonic()
        with closing(HTTPConnection(LOCAL, port, timeout=15)) as conn:
            conn.request("POST", "/api/ingest/batch", payload, headers)
            res = conn.getresponse()
            body = json.load(res)
            if res.status != 200 or body.get("accepted") != count:
                raise RuntimeError(f"batch ingest HTTP {res.status}: {body}")
        return [(time.monotonic() - then) * 1000] * count

    def wait(deadline):
        gap = deadline - time.monotonic()
        if gap < -min(15, interval):
            raise RuntimeError("missed scheduled batch")
        if gap > 0:
            time.sleep(gap)
        if time.monotonic() - deadline > min(15, interval):
            raise RuntimeError("clock gap during test")
        if server.poll() is not None:
            raise RuntimeError("server stopped")

    emit("start", mode=mode, hosts=hosts, interval=interval, rounds=rounds)
    with ThreadPoolExecutor(12) as workers:
        for cycle in range(rounds):
            times = []
            for part in range(batches):
                wait(start + interval * (cycle + part / batches))
                first = part * batch
                if use_batch:
                    times.extend(send_batch(first, batch, cycle))
                else:
                    times.extend(workers.map(lambda i: send(i, cycle), range(first, first + batch)))
            accepted += len(times)
            times.sort()
            check = sql("""SELECT count(*), count(distinct host),
                count(*) filter (where state <> 'OK' or seen < now()-interval '180 seconds')
                FROM checks WHERE site='synthetic' AND decision='active'""")
            if check != f"{hosts*3}|{hosts}|0":
                raise RuntimeError(f"inconsistent inventory {check}")
            with closing(HTTPConnection(LOCAL, port, timeout=10)) as conn:
                conn.request("GET", "/api/dashboard?site=synthetic",
                             headers={"Authorization": "Bearer " + admin})
                res = conn.getresponse()
                if res.status != 200 or json.load(res)["matches"] != hosts * 3:
                    raise RuntimeError("dashboard mismatch")
            free = shutil.disk_usage(tempfile.gettempdir()).free
            if free < 1024 ** 3:
                raise RuntimeError("low space on disposable volume")
            emit("round", mode=mode, number=cycle+1, accepted=accepted,
                 elapsed=round(time.monotonic()-start, 3), p95_ms=round(times[hosts*95//100-1], 2),
                 max_ms=round(times[-1], 2), database_bytes=int(sql("SELECT pg_database_size(current_database())")))
    wait(start + interval * rounds)
    elapsed = time.monotonic() - start
    if elapsed < interval * rounds or accepted != hosts * rounds or sql("SELECT 1") != "1":
        raise RuntimeError("incomplete run")
    return dict(mode=mode, seconds=elapsed, accepted=accepted, hosts=hosts, rounds=rounds)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["smoke", "24h"])
    parser.add_argument("--batch", action="store_true", help="Send 100-host batch payloads via /api/ingest/batch")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        result = run(Path(directory), lambda *params: test(*params, args.mode == "smoke", use_batch=args.batch))
    emit("passed", **result)
