"""Run the actual desktop agent against an isolated loopback receiver."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

agent = Path("target/debug") / ("agent.exe" if os.name == "nt" else "agent")
requests = []
token = secrets.token_hex(24)


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        requests.append((self.path, self.headers["X-HW-Sample-Ms"], data))
        self.send_response(503 if len(requests) in (1, 3) else 204)
        self.end_headers()


def exercise(protocol):
    requests.clear()
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Receiver) as http:
        env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "SystemDrive", "TMP", "TEMP")
               if k in os.environ}
        env.update(AGENT_PROTOCOL=protocol, SITE="lab", MONITOR_HOST="recovery",
                   AGENT_TOKEN=token, BUFFER_DIR=tmp, SERVER_ADDR=f"127.0.0.1:{http.server_port}")
        worker = threading.Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            for failed in (True, True, False):
                result = subprocess.run([agent, "--once"], env=env, timeout=30)
                assert (result.returncode != 0) == failed
                files = list(Path(tmp).rglob("*.json"))
                assert len(files) == int(failed)
                if failed:
                    assert files[0].read_bytes() == requests[0][2]
                    assert token.encode() not in files[0].read_bytes()
        finally:
            http.shutdown()
            worker.join()
        assert [r[0] for r in requests] == ["/api/ingest", "/api/ingest", "/api/replay",
                                            "/api/ingest", "/api/replay"]
        assert requests[0][1:] == requests[2][1:] == requests[4][1:]
        for _, stamp, body in requests:
            report = json.loads(body)
            assert int(stamp) > 0 and len(body) <= 16384
            assert report["site"] == "lab" and report["host"] == "recovery"
            if protocol == "2":
                ids = [m["id"] for m in report["metrics"]]
                assert report["version"] == 2 and len(set(ids)) == len(ids)
                assert {"Memory", "CPU", "Uptime", "Filesystem /"} <= set(ids)
            else:
                assert {"cpu", "memory", "disk"} <= report.keys()
        print("PASS recovery across restarts and replay retry, JSON v" + protocol)


if __name__ == "__main__":
    exercise("1")
    exercise("2")
