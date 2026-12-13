-- Replay never changes freshness, service discovery, ACKs or current state.
WITH allowed AS (
 SELECT site,host FROM monitored_hosts
 WHERE site=$1 AND host=$2 AND status='enabled' AND mode IN ('push','hybrid')
 FOR SHARE
), replayed AS (
 INSERT INTO samples(check_id,ts,value,unit,sample_ms)
 SELECT c.id,to_timestamp($6::bigint/1000.0),v,u,$6
 FROM allowed JOIN checks c USING(site,host)
 JOIN unnest($3::text[],$4::float8[],$5::text[]) AS data(s,v,u) ON c.service=s
 WHERE c.decision='active' AND v IS NOT NULL AND c.unit=u
 ON CONFLICT DO NOTHING
)
SELECT EXISTS(SELECT 1 FROM allowed)
