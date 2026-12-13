CREATE TABLE IF NOT EXISTS checks(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 site text NOT NULL, host text NOT NULL, service text NOT NULL,
 value double precision NOT NULL, state text NOT NULL,
 seen timestamptz NOT NULL DEFAULT now(), changed timestamptz NOT NULL DEFAULT now(),
 ack text NOT NULL DEFAULT '', UNIQUE(site,host,service));
CREATE INDEX IF NOT EXISTS checks_seen ON checks(seen);
CREATE TABLE IF NOT EXISTS samples(
 check_id bigint REFERENCES checks, ts timestamptz NOT NULL DEFAULT now(), value double precision NOT NULL);
CREATE INDEX IF NOT EXISTS samples_recent ON samples(check_id,ts DESC);
CREATE INDEX IF NOT EXISTS samples_ts ON samples USING brin(ts);
CREATE TABLE IF NOT EXISTS events(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,check_id bigint REFERENCES checks,
 ts timestamptz NOT NULL DEFAULT now(),state text NOT NULL,note text NOT NULL);
CREATE INDEX IF NOT EXISTS events_recent ON events(check_id,id DESC);
CREATE OR REPLACE FUNCTION log_check() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' OR NEW.state IS DISTINCT FROM OLD.state OR NEW.ack IS DISTINCT FROM OLD.ack THEN
 INSERT INTO events(check_id,state,note) VALUES(NEW.id,NEW.state,CASE WHEN TG_OP='INSERT' THEN 'Discovered' WHEN NEW.state IS DISTINCT FROM OLD.state THEN 'State changed' WHEN NEW.ack='' THEN 'ACK removed' ELSE NEW.ack END);
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS check_event ON checks;
CREATE TRIGGER check_event AFTER INSERT OR UPDATE ON checks FOR EACH ROW EXECUTE FUNCTION log_check();

-- v0.2.0: backfill existing installations without losing check IDs or ACKs.
CREATE TABLE IF NOT EXISTS monitored_hosts(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 site text NOT NULL, host text NOT NULL, alias text NOT NULL DEFAULT '',
 mode text NOT NULL DEFAULT 'push' CHECK(mode IN ('push','pull')),
 status text NOT NULL DEFAULT 'enabled' CHECK(status IN ('enabled','paused','archived')),
 revision bigint NOT NULL DEFAULT 1, last_seen timestamptz,
 UNIQUE(site,host));
INSERT INTO monitored_hosts(site,host,last_seen)
 SELECT site,host,max(seen) FROM checks GROUP BY site,host
 ON CONFLICT (site,host) DO NOTHING;

ALTER TABLE checks ADD COLUMN IF NOT EXISTS decision text NOT NULL DEFAULT 'active'
 CHECK(decision IN ('new','active','ignored'));
ALTER TABLE checks ADD COLUMN IF NOT EXISTS misses integer NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS host_mode ON monitored_hosts(mode,status);

-- v0.3.0. Preserve legacy percentage samples and represent unavailable sensors.
ALTER TABLE checks ADD COLUMN IF NOT EXISTS unit text NOT NULL DEFAULT '%';
ALTER TABLE checks ALTER COLUMN value DROP NOT NULL;
ALTER TABLE samples ADD COLUMN IF NOT EXISTS unit text NOT NULL DEFAULT '%';

-- v0.4.0. Preserve existing push and pull hosts during upgrade.
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='monitored_hosts'::regclass AND conname='host_transport_mode') THEN
   ALTER TABLE monitored_hosts DROP CONSTRAINT IF EXISTS monitored_hosts_mode_check;
   ALTER TABLE monitored_hosts ADD CONSTRAINT host_transport_mode CHECK(mode IN ('push','pull','hybrid'));
 END IF;
END $$;
ALTER TABLE samples ADD COLUMN IF NOT EXISTS sample_ms bigint;
CREATE UNIQUE INDEX IF NOT EXISTS samples_once ON samples(check_id,sample_ms) WHERE sample_ms IS NOT NULL;

-- v0.5.0. Overrides apply to a single check and its original unit.
ALTER TABLE checks ADD COLUMN IF NOT EXISTS rule_warn double precision;
ALTER TABLE checks ADD COLUMN IF NOT EXISTS rule_crit double precision;
ALTER TABLE checks ADD COLUMN IF NOT EXISTS rule_unit text;
ALTER TABLE checks ADD COLUMN IF NOT EXISTS rule_revision bigint NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION evaluate_rule(v float8, fallback text, w float8, k float8)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN v IS NULL THEN 'UNKNOWN'
   WHEN w IS NULL OR k IS NULL THEN fallback
   WHEN (w<k AND v>=k) OR (w>k AND v<=k) THEN 'CRIT'
   WHEN (w<k AND v>=w) OR (w>k AND v<=w) THEN 'WARN'
   ELSE 'OK' END
$$;

CREATE TABLE IF NOT EXISTS notifications(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 check_id bigint NOT NULL REFERENCES checks,
 ts timestamptz NOT NULL DEFAULT now(),
 state text NOT NULL, previous text,
 read_at timestamptz);
CREATE INDEX IF NOT EXISTS notifications_unread ON notifications(id DESC) WHERE read_at IS NULL;
CREATE INDEX IF NOT EXISTS notifications_ts ON notifications(ts);
CREATE OR REPLACE FUNCTION notify_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.decision='active' AND
    ((TG_OP='INSERT' AND NEW.state<>'OK') OR
     (TG_OP='UPDATE' AND (OLD.state IS DISTINCT FROM NEW.state OR (OLD.decision<>'active' AND NEW.state<>'OK')))) THEN
   INSERT INTO notifications(check_id,state,previous)
   VALUES(NEW.id,NEW.state,CASE WHEN TG_OP='UPDATE' THEN OLD.state END);
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS check_notification ON checks;
CREATE TRIGGER check_notification AFTER INSERT OR UPDATE ON checks FOR EACH ROW EXECUTE FUNCTION notify_transition();

-- v0.7.0. Claims are shared by schedulers using the same database.
ALTER TABLE monitored_hosts ADD COLUMN IF NOT EXISTS next_poll timestamptz NOT NULL DEFAULT now()+interval '60 seconds';
CREATE INDEX IF NOT EXISTS due_pull ON monitored_hosts(next_poll,id) WHERE status='enabled' AND mode IN ('pull','hybrid');
CREATE TABLE IF NOT EXISTS poll_workers(
 name text PRIMARY KEY, sites text[] NOT NULL, heartbeat timestamptz NOT NULL,
 succeeded bigint NOT NULL DEFAULT 0, failed bigint NOT NULL DEFAULT 0);

-- v0.8.0. Historical measurements before this migration lack an evaluated state.
ALTER TABLE samples ADD COLUMN IF NOT EXISTS state text;

CREATE INDEX IF NOT EXISTS active_stale ON checks(seen)
 WHERE decision='active' AND state<>'UNKNOWN';
CREATE INDEX IF NOT EXISTS notification_page ON notifications((read_at IS NULL) DESC,id DESC);

CREATE TABLE IF NOT EXISTS directory_sessions(
 digest bytea PRIMARY KEY, username text NOT NULL,
 expires timestamptz NOT NULL DEFAULT now()+interval '30 minutes');
CREATE INDEX IF NOT EXISTS directory_expiry ON directory_sessions(expires);
CREATE TABLE IF NOT EXISTS access_audit(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 ts timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, role text NOT NULL,
 action text NOT NULL, status integer);
CREATE INDEX IF NOT EXISTS audit_expiry ON access_audit(ts);

-- v1.3. A channel is enabled explicitly by the API replicas on startup.
CREATE TABLE IF NOT EXISTS webhook_config(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), channel text);
CREATE TABLE IF NOT EXISTS webhook_queue(
 notification bigint PRIMARY KEY REFERENCES notifications ON DELETE CASCADE,
 channel text NOT NULL, attempts integer NOT NULL DEFAULT 0,
 due timestamptz DEFAULT now(), delivered timestamptz, response integer);
CREATE INDEX IF NOT EXISTS webhook_pending ON webhook_queue(channel,due,notification)
 WHERE due IS NOT NULL;
CREATE OR REPLACE FUNCTION queue_webhook() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO webhook_queue(notification,channel)
 SELECT NEW.id,channel FROM webhook_config WHERE channel IS NOT NULL;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS queue_delivery ON notifications;
CREATE TRIGGER queue_delivery AFTER INSERT ON notifications FOR EACH ROW EXECUTE FUNCTION queue_webhook();
