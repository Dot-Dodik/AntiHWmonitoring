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
    ("v2.1.0", "d18d001c774c9e48340b0a5f287555d16241d8b6e6f88ce8a6df566d38b63ca4", 15),
    ("v3.0.0", "f1b2e20ce9236e1ae215aff53ca3e7bd4b5708c639d53b2356443647ced1ea6e", 16),
    ("v4.0.0", "973c7a15438a690392a8f5a798c80dc92f2161f76056d7947a6db996dda6be31", 17),
    ("v5.0.0", "69ad1fe27988b3db78cfd33fc236529569a6f13ace677996f39f7959aad038be", 18),
    ("v6.0.0", "7df4fc4f82c125bb2e370c9626eccf5d9c5110c036d4e33aa7d6e45779d48605", 19),
    ("v7.0.0", "f1c218312c9c93ddf0cd8ca09b8164ccd2d76b1c081d11898c3135a69edc11b6", 20),
    ("v8.0.0", "b452056383bb4d443bc6b883e3bd209bca179141fc645c3849aa01b964d4aeae", 20),
    ("v9.0.0", "ed61704b9bdd48eef13be6613ee04fb0ebdef06db566b68b2110288004d1b6c5", 20),
    ("v10.0.0", "b635d6d30f96f1e122ecf82556a599ccb4c8d4747b516f1d303bb0e1a2ce105c", 21),
    ("v10.1.0", "42480de84cbabe4da3207cb299dfcd406b4dcb10153ce1c6ca1718f266d6e84c", 22),
)


def seed(sql, commit, revision):
    schema = sp.check_output(["git", "show", commit + ":src/schema.sql"], text=True)
    extra = ""
    if revision >= 15:
        extra = """
        INSERT INTO rustmon_migrations VALUES (13),(14),(15) ON CONFLICT DO NOTHING;
        CREATE INDEX IF NOT EXISTS checks_active_scope ON checks(site, state, host, service) WHERE decision='active';
        CREATE TABLE IF NOT EXISTS noc_settings (
            singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
            config jsonb NOT NULL DEFAULT '{}'::jsonb,
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        INSERT INTO noc_settings(singleton, config) VALUES (true, '{}'::jsonb) ON CONFLICT DO NOTHING;
        CREATE TABLE IF NOT EXISTS noc_contacts (
            host_name text PRIMARY KEY,
            device_type text NOT NULL DEFAULT '',
            profile jsonb NOT NULL DEFAULT '{}'::jsonb,
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        INSERT INTO noc_contacts(host_name, device_type, profile)
        VALUES ('legacy', 'INFRA', '{"pic":{"name":"Legacy PIC"}}'::jsonb);
        CREATE TABLE IF NOT EXISTS noc_alert_state (
            incident_key text PRIMARY KEY,
            main_sent_at timestamptz,
            supervisor_sent_at timestamptz
        );
        CREATE TABLE IF NOT EXISTS noc_schedule_fired (
            slot_key text PRIMARY KEY,
            fired_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS noc_logs (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            ts timestamptz NOT NULL DEFAULT now(),
            channel text NOT NULL,
            role text NOT NULL,
            host_name text NOT NULL,
            recipient text NOT NULL,
            status text NOT NULL,
            error text
        );
        """
    if revision >= 16:
        extra += sp.check_output(["git", "show", commit + ":src/migration_16.sql"], text=True) + "\nINSERT INTO rustmon_migrations VALUES (16) ON CONFLICT DO NOTHING;\n"
    if revision >= 17:
        extra += sp.check_output(["git", "show", commit + ":src/migration_17.sql"], text=True) + "\nINSERT INTO rustmon_migrations VALUES (17) ON CONFLICT DO NOTHING;\n"
    if revision >= 18:
        extra += sp.check_output(["git", "show", commit + ":src/migration_18.sql"], text=True) + "\nINSERT INTO rustmon_migrations VALUES (18) ON CONFLICT DO NOTHING;\n"
    if revision >= 19:
        extra += sp.check_output(["git", "show", commit + ":src/migration_19.sql"], text=True) + "\nINSERT INTO rustmon_migrations VALUES (19) ON CONFLICT DO NOTHING;\n"
    if revision >= 20:
        extra += sp.check_output(["git", "show", commit + ":src/migration_20.sql"], text=True) + "\nINSERT INTO rustmon_migrations VALUES (20) ON CONFLICT DO NOTHING;\n"
    if revision >= 21:
        extra += sp.check_output(["git", "show", commit + ":src/migration_21.sql"], text=True) + "\nINSERT INTO rustmon_migrations VALUES (21) ON CONFLICT DO NOTHING;\n"
    if revision >= 22:
        extra += sp.check_output(["git", "show", commit + ":src/migration_22.sql"], text=True) + "\nINSERT INTO rustmon_migrations VALUES (22) ON CONFLICT DO NOTHING;\n"
    sql("BEGIN; CREATE TABLE rustmon_migrations(revision integer PRIMARY KEY);"
        f"INSERT INTO rustmon_migrations VALUES ({revision}) ON CONFLICT DO NOTHING;" + schema + extra + """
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
    if sql("SELECT count(*) FROM rustmon_migrations WHERE revision IN (17, 18, 19, 20, 21, 22, 23, 24, 25, 26)") != "10":
        raise RuntimeError("missing migration 17, 18, 19, 20, 21, 22, 23, 24, 25, or 26")
    if revision >= 15 and sql("SELECT device_type FROM noc_contacts WHERE host_name='legacy'") != "INFRA":
        raise RuntimeError("NOC contact changed")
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
    print("PASS legacy data, ACK, rule, alias, rev 16 migration, and v1/v2 ingestion")


if __name__ == "__main__":
    for name, commit, revision in BASELINES:
        with tempfile.TemporaryDirectory() as directory:
            run(Path(directory),
                lambda port, token, admin, sql, server, rev=revision:
                    verify(port, token, admin, sql, server, rev),
                prepare=lambda sql, base=commit, rev=revision: seed(sql, base, rev),
                starts=2)
        print(f"PASS upgrade baseline {name}")
