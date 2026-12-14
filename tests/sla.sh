#!/bin/sh
# Feed only synthetic, transaction-local tables to the actual API query.
set -eu
cat <<'SQL'
BEGIN;
CREATE TEMP TABLE checks(id bigint, unit text);
CREATE TEMP TABLE samples(check_id bigint, ts timestamptz, state text, value float, unit text);
CREATE TEMP TABLE events(id bigint, check_id bigint);
INSERT INTO checks VALUES (1,'%'),(2,'%');
INSERT INTO samples(check_id,ts,state) VALUES
 (1,now()-interval '24 hours 120 seconds','OK'),
 (1,now()-interval '700 seconds','WARN'),
 (1,now()-interval '640 seconds',NULL),
 (1,now()-interval '580 seconds','CRIT'),
 (1,now()-interval '400 seconds','UNKNOWN'),
 (1,now()-interval '20 seconds','OK'),
 (2,now()+interval '30 seconds','OK');
CREATE FUNCTION pg_temp.detail(bigint) RETURNS jsonb LANGUAGE SQL AS $body$
SQL
cat src/detail.sql
cat <<'SQL'
$body$;
DO $$
DECLARE s jsonb := pg_temp.detail(1)->'sla';
BEGIN
 IF NOT (s @> '{"up_seconds":200,"down_seconds":180,"unknown_seconds":86020}')
    OR abs((s->>'availability_pct')::numeric - 52.631579)>0.00001
    OR (pg_temp.detail(2)->'sla') IS DISTINCT FROM
       ((pg_temp.detail(2)->'sla') || '{"coverage_pct":0,"availability_pct":null}'::jsonb)
 THEN RAISE EXCEPTION 'incorrect SLA %',s; END IF;
END $$;
ROLLBACK;
SQL
