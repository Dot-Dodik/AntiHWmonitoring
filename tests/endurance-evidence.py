"""Unit tests for the log parser using artificial records only."""
import datetime as dt
import json
from pathlib import Path
import runpy
import tempfile
import unittest

verify = runpy.run_path("scripts/verify-endurance.py")["verify"]


def stamp(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat()


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "parser-fixture"
        self.rows = [dict(event="start", mode="24h", utc=stamp(0), hosts=10000,
                          interval=120, rounds=720)]
        self.rows.extend(dict(event="round", mode="24h", number=i, utc=stamp(i*120-1),
                              accepted=10000*i, elapsed=i*120-1, p95_ms=1, max_ms=2,
                              database_bytes=10) for i in range(1, 721))
        self.rows.append(dict(event="passed", mode="24h", hosts=10000, rounds=720,
                              utc=stamp(86401), seconds=86400, accepted=7200000))

    def check(self):
        self.path.write_text("".join(json.dumps(row)+"\n" for row in self.rows))
        return verify(self.path)

    def test_parser(self):
        self.assertEqual(self.check()["reports"], 7200000)

    def test_rejections(self):
        for index, changes in [(0, dict(mode="smoke")), (5, dict(number=4)),
                               (10, dict(elapsed=0)), (50, dict(accepted=1)),
                               (-1, dict(seconds=86399)), (-1, dict(event="start"))]:
            original = self.rows[index]
            self.rows[index] = dict(original, **changes)
            with self.assertRaises(ValueError):
                self.check()
            self.rows[index] = original
        self.rows.pop()
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
