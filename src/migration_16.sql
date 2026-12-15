-- v3.0.0: Separate host states (0 UP, 1 DOWN, 2 UNREACHABLE) from service states
-- (0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN), add SOFT/HARD state transitions, HW/SW inventory,
-- scheduled downtimes, saved views, idempotent bulk actions, and hourly sample rollups.

ALTER TABLE monitored_hosts ADD COLUMN IF NOT EXISTS host_state smallint NOT NULL DEFAULT 0 CHECK(host_state IN (0, 1, 2));
ALTER TABLE monitored_hosts ADD COLUMN IF NOT EXISTS parent_host text NOT NULL DEFAULT '';
ALTER TABLE monitored_hosts ADD COLUMN IF NOT EXISTS hw_sw_inventory jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE monitored_hosts ADD COLUMN IF NOT EXISTS inventory_updated_at timestamptz;

UPDATE monitored_hosts
SET host_state = CASE
  WHEN last_seen IS NOT NULL AND last_seen >= now() - interval '180 seconds' THEN 0
  ELSE 1
END;

CREATE INDEX IF NOT EXISTS monitored_hosts_state_site ON monitored_hosts(status, site, host_state, host);

ALTER TABLE checks ADD COLUMN IF NOT EXISTS state_code smallint NOT NULL DEFAULT 0 CHECK(state_code IN (0, 1, 2, 3));
ALTER TABLE checks ADD COLUMN IF NOT EXISTS state_type text NOT NULL DEFAULT 'HARD' CHECK(state_type IN ('SOFT', 'HARD'));
ALTER TABLE checks ADD COLUMN IF NOT EXISTS attempt integer NOT NULL DEFAULT 1 CHECK(attempt >= 1);
ALTER TABLE checks ADD COLUMN IF NOT EXISTS max_attempts integer NOT NULL DEFAULT 1 CHECK(max_attempts BETWEEN 1 AND 10);
ALTER TABLE checks ADD COLUMN IF NOT EXISTS ack_expires_at timestamptz;
ALTER TABLE checks ADD COLUMN IF NOT EXISTS ack_actor text NOT NULL DEFAULT '';

UPDATE checks
SET state_code = CASE state WHEN 'OK' THEN 0 WHEN 'WARN' THEN 1 WHEN 'CRIT' THEN 2 ELSE 3 END;

CREATE INDEX IF NOT EXISTS checks_host_state_code ON checks(site, host, decision, state_code);

CREATE TABLE IF NOT EXISTS downtimes(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  site text NOT NULL,
  host text NOT NULL,
  service text NOT NULL DEFAULT '',
  starts_at timestamptz NOT NULL DEFAULT now(),
  ends_at timestamptz NOT NULL,
  comment text NOT NULL,
  actor text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS downtimes_active ON downtimes(ends_at, site, host);

CREATE TABLE IF NOT EXISTS saved_views(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  owner text NOT NULL,
  name text NOT NULL,
  scope jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(owner, name)
);

CREATE TABLE IF NOT EXISTS bulk_operations(
  idempotency_key text PRIMARY KEY,
  actor text NOT NULL,
  action text NOT NULL,
  affected integer NOT NULL,
  result jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS samples_hourly(
  check_id bigint NOT NULL REFERENCES checks ON DELETE CASCADE,
  bucket timestamptz NOT NULL,
  min_val double precision NOT NULL,
  avg_val double precision NOT NULL,
  max_val double precision NOT NULL,
  count_n integer NOT NULL,
  ok_n integer NOT NULL DEFAULT 0,
  warn_n integer NOT NULL DEFAULT 0,
  crit_n integer NOT NULL DEFAULT 0,
  PRIMARY KEY(check_id, bucket)
);
CREATE INDEX IF NOT EXISTS samples_hourly_bucket ON samples_hourly(bucket);

CREATE OR REPLACE FUNCTION notify_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.decision = 'active'
     AND NEW.state_type = 'HARD'
     AND NOT EXISTS (
       SELECT 1 FROM downtimes d
       WHERE d.site = NEW.site
         AND d.host = NEW.host
         AND (d.service = '' OR d.service = NEW.service)
         AND now() BETWEEN d.starts_at AND d.ends_at
     )
     AND (
       (TG_OP = 'INSERT' AND NEW.state <> 'OK')
       OR (
         TG_OP = 'UPDATE'
         AND (
           (OLD.state_type = 'SOFT' AND NEW.state <> 'OK')
           OR (OLD.state IS DISTINCT FROM NEW.state AND NOT (OLD.state_type = 'SOFT' AND NEW.state = 'OK'))
           OR (OLD.decision <> 'active' AND NEW.state <> 'OK')
         )
       )
     ) THEN
    INSERT INTO notifications(check_id, state, previous)
    VALUES(NEW.id, NEW.state, CASE WHEN TG_OP = 'UPDATE' THEN OLD.state END);
  END IF;
  RETURN NEW;
END $$;
