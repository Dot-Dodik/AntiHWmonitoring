-- v10.2.0: Threshold activation history & restore, daily scheduled .xlsx reports
-- with HA generation leases, and explicit host availability observations.

CREATE SEQUENCE IF NOT EXISTS rule_activation_seq;

CREATE TABLE IF NOT EXISTS rule_history (
    activation bigint NOT NULL,
    check_id bigint NOT NULL REFERENCES checks(id) ON DELETE CASCADE,
    actor text NOT NULL,
    created timestamptz NOT NULL DEFAULT now(),
    site text NOT NULL,
    host text NOT NULL,
    service text NOT NULL,
    unit text NOT NULL,
    prev_revision bigint NOT NULL,
    new_revision bigint NOT NULL,
    old_warn double precision,
    old_crit double precision,
    new_warn double precision,
    new_crit double precision,
    restored_from bigint,
    PRIMARY KEY (activation, check_id)
);
CREATE INDEX IF NOT EXISTS rule_history_check_recent ON rule_history(check_id, activation DESC);

CREATE TABLE IF NOT EXISTS report_schedules (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE,
    scope text NOT NULL DEFAULT 'full' CHECK (scope IN ('full', 'host_sla', 'service_sla', 'alerts', 'rrd_stats', 'live')),
    host_filter text NOT NULL DEFAULT '',
    window_days integer NOT NULL DEFAULT 1 CHECK (window_days IN (1, 7, 30, 365)),
    tz_offset_hours smallint NOT NULL DEFAULT 7 CHECK (tz_offset_hours IN (7, 8, 9)),
    daily_hour smallint NOT NULL DEFAULT 7 CHECK (daily_hour BETWEEN 0 AND 23),
    daily_minute smallint NOT NULL DEFAULT 0 CHECK (daily_minute BETWEEN 0 AND 59),
    weekdays_only boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    generation bigint NOT NULL DEFAULT 0,
    due_at timestamptz NOT NULL DEFAULT now(),
    last_generated_at timestamptz,
    last_size_bytes integer NOT NULL DEFAULT 0,
    failures integer NOT NULL DEFAULT 0,
    workbook bytea,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS report_schedules_due ON report_schedules(due_at, id) WHERE enabled = true;

CREATE TABLE IF NOT EXISTS host_observations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint NOT NULL REFERENCES monitored_hosts(id) ON DELETE CASCADE,
    revision bigint NOT NULL DEFAULT 1,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL CHECK (state IN ('UP', 'DOWN', 'UNREACHABLE', 'UNKNOWN')),
    actor text NOT NULL
);
CREATE INDEX IF NOT EXISTS host_observations_recent ON host_observations(host_id, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS host_observations_brin ON host_observations USING brin(observed_at);

CREATE OR REPLACE FUNCTION record_host_state_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'enabled' THEN
        INSERT INTO host_observations(host_id, revision, state, actor)
        VALUES (NEW.id, NEW.revision, 'UNKNOWN', 'system/status');
    ELSE
        INSERT INTO host_observations(host_id, revision, state, actor)
        VALUES (
            NEW.id,
            NEW.revision,
            CASE NEW.host_state WHEN 0 THEN 'UP' WHEN 1 THEN 'DOWN' ELSE 'UNREACHABLE' END,
            'system/scheduler'
        );
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_host_observation_insert ON monitored_hosts;
CREATE TRIGGER trg_host_observation_insert
    AFTER INSERT ON monitored_hosts
    FOR EACH ROW
    WHEN (NEW.status = 'enabled' AND NEW.last_seen IS NOT NULL)
    EXECUTE FUNCTION record_host_state_transition();

DROP TRIGGER IF EXISTS trg_host_observation_update ON monitored_hosts;
CREATE TRIGGER trg_host_observation_update
    AFTER UPDATE OF status, host_state ON monitored_hosts
    FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.host_state IS DISTINCT FROM NEW.host_state)
    EXECUTE FUNCTION record_host_state_transition();
