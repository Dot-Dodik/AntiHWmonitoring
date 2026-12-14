"""Reject partial, restarted, smoke or discontinuous endurance logs."""
from datetime import datetime
import json
import math
from pathlib import Path
import sys


def require(condition, field):
    if not condition:
        raise ValueError(f"invalid endurance evidence: {field}")


def verify(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == 722, "expected start, 720 rounds and final result")
    first, last = rows[0], rows[-1]
    require(all(row["mode"] == "24h" for row in rows), "mode")
    require(first["event"] == "start" and first["hosts"] == 10000
            and first["interval"] == 120 and first["rounds"] == 720, "start")
    origin = datetime.fromisoformat(first["utc"])
    require(origin.utcoffset() is not None, "timestamp")
    p95 = []
    for i, row in enumerate(rows[1:-1], 1):
        require(row["event"] == "round" and row["number"] == i, f"round {i}")
        require(row["accepted"] == 10000 * i, f"accepted {i}")
        elapsed = row["elapsed"]
        wall = (datetime.fromisoformat(row["utc"]) - origin).total_seconds()
        require(120*i - 1.3 <= elapsed <= 120*i + 15 and abs(wall - elapsed) < 5,
                f"timing {i}")
        require(0 <= row["p95_ms"] <= row["max_ms"] and math.isfinite(row["max_ms"])
                and row["database_bytes"] > 0, f"metrics {i}")
        p95.append(row["p95_ms"])
    duration = (datetime.fromisoformat(last["utc"]) - origin).total_seconds()
    require(last["event"] == "passed" and last["hosts"] == 10000
            and last["rounds"] == 720 and last["accepted"] == 7200000
            and 86400 <= last["seconds"] <= 86415 and abs(duration-last["seconds"]) < 10,
            "completion")
    return dict(start=first["utc"], end=last["utc"], seconds=last["seconds"],
                reports=last["accepted"], worst_round_p95_ms=max(p95))


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]))))
