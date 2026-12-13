-- One atomic snapshot. The host row lock serializes changes of mode and status.
WITH accepted AS (
 INSERT INTO monitored_hosts AS h(site,host,mode,last_seen)
 SELECT $1,$2,$6,statement_timestamp()
 WHERE $6='push' OR EXISTS(SELECT 1 FROM monitored_hosts WHERE site=$1 AND host=$2)
 ON CONFLICT(site,host) DO UPDATE SET last_seen=statement_timestamp()
 WHERE h.mode=$6 AND h.status='enabled' AND ($7::bigint IS NULL OR h.revision=$7)
 RETURNING site,host
), updated AS (
 INSERT INTO checks(site,host,service,value,state,decision)
 SELECT site,host,s,v,st,CASE WHEN s IN ('CPU','Memory','Filesystem /') THEN 'active' ELSE 'new' END
 FROM accepted CROSS JOIN unnest($3::text[],$4::float8[],$5::text[]) AS src(s,v,st)
 ON CONFLICT(site,host,service) DO UPDATE SET
 value=excluded.value,seen=now(),state=excluded.state,misses=0,
 changed=CASE WHEN checks.state<>excluded.state THEN now() ELSE checks.changed END,
 ack=CASE WHEN checks.state<>excluded.state THEN '' ELSE checks.ack END
 RETURNING id,value,decision
), missing AS (
 UPDATE checks c SET misses=misses+1,
 state=CASE WHEN misses>=1 THEN 'UNKNOWN' ELSE state END,
 changed=CASE WHEN misses>=1 AND state<>'UNKNOWN' THEN now() ELSE changed END,
 ack=CASE WHEN misses>=1 THEN '' ELSE ack END
 FROM accepted a WHERE c.site=a.site AND c.host=a.host
 AND $8::boolean AND misses<2 AND NOT (service=ANY($3::text[]))
), recorded AS (
 INSERT INTO samples(check_id,value) SELECT id,value FROM updated WHERE decision='active'
)
SELECT EXISTS(SELECT 1 FROM accepted)
