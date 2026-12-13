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
