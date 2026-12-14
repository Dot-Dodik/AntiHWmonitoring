"""Start the release server twice against supported disposable databases."""
import json
import tempfile
from pathlib import Path
from contextlib import closing
from http.client import HTTPConnection
import subprocess as sp

from benchmark import run, LOCAL

BASELINES = (
    ("v1.0.0", "9a8b276c60d2448a520697a2e4bcf55540e15d9af4468f3d7aa89c029af68598", 9),
    ("v1.8.0", "a80d0e0e020cef0aae1be8d44215cf51072ddfd5504f87fae3055444020a4228", 13),
)


def seed(sql, commit, revision):
    schema = sp.check_output(["git", "show", commit + ":src/schema.sql"], text=True)
    sql("BEGIN; CREATE TABLE rustmon_migrations(revision integer PRIMARY KEY);"
        f"INSERT INTO rustmon_migrations VALUES ({revision});" + schema + """
        INSERT INTO monitored_hosts(site,host,alias) VALUES ('lab','legacy','Before upgrade');
        INSERT INTO checks(site,host,service,value,state,ack,rule_warn,rule_crit,rule_unit)
        VALUES ('lab','legacy','CPU',95,'CRIT','investigating',70,90,'%');
        INSERT INTO samples(check_id,value,state) SELECT id,value,state FROM checks;
        COMMIT;""")


def verify(port, token, admin, sql, server, revision):
    def request(path, key, payload=None):
        with closing(HTTPConnection(LOCAL, port, timeout=8)) as c:
            c.request("POST" if payload else "GET", "/api/" + path,
                      json.dumps(payload) if payload else None,
                      {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
            res = c.getresponse()
            if res.status != (204 if payload else 200):
                raise RuntimeError(f"{path} returned {res.status}")
            if not payload:
                return json.load(res)

    item = request("checks/1", admin)
    check = item["check"]
    if (check["host"], check["ack"], check["rule_warn"], check["rule_crit"]) != (
            "legacy", "investigating", 70, 90) or item["history"][0]["value"] != 95:
        raise RuntimeError("legacy data changed")
    if sql("SELECT alias FROM monitored_hosts WHERE host='legacy'") != "Before upgrade":
        raise RuntimeError("host alias changed")
    expected = "2" if revision == 9 else "1"
    if sql("SELECT count(*) FROM rustmon_migrations WHERE revision IN (9,13)") != expected:
        raise RuntimeError("missing migrations")
    if sql("SELECT count(*) FROM webhook_queue") != "0":
        raise RuntimeError("unexpected notification")
    if len(item["history"]) == 1:
        request("ingest", token, dict(site="lab", host="legacy", cpu=98, memory=40, disk=40))
        request("ingest", token, dict(site="lab", host="mobile", version=2, complete=True,
                metrics=[dict(id="Memory", unit="percent", value=40, limits=None)]))
    if len(request("checks/1", admin)["history"]) != 2:
        raise RuntimeError("legacy ingestion")
    if sql("SELECT count(*) FROM monitored_hosts WHERE site='lab'") != "2":
        raise RuntimeError("mobile ingestion")
    print("PASS legacy data, ACK, rule, alias and v1/v2 ingestion")


if __name__ == "__main__":
    for name, commit, revision in BASELINES:
        with tempfile.TemporaryDirectory() as directory:
            run(Path(directory),
                lambda port, token, admin, sql, server, rev=revision:
                    verify(port, token, admin, sql, server, rev),
                prepare=lambda sql, base=commit, rev=revision: seed(sql, base, rev),
                starts=2)
        print(f"PASS upgrade baseline {name}")
