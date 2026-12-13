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
