-- One atomic snapshot. The host row lock serializes changes of mode and status.
WITH accepted AS (
 INSERT INTO monitored_hosts AS h(site,host,mode,last_seen)
 SELECT $1,$2,$6,statement_timestamp()
 WHERE $6='push' OR EXISTS(SELECT 1 FROM monitored_hosts WHERE site=$1 AND host=$2)
 ON CONFLICT(site,host) DO UPDATE SET last_seen=statement_timestamp()
 WHERE (h.mode=$6 OR h.mode='hybrid') AND h.status='enabled' AND ($7::bigint IS NULL OR h.revision=$7)
 RETURNING site,host
), updated AS (
 INSERT INTO checks(site,host,service,value,unit,state,decision)
 SELECT site,host,s,v,u,st,CASE WHEN s IN ('CPU','Memory','Filesystem /') THEN 'active' ELSE 'new' END
 FROM accepted CROSS JOIN unnest($3::text[],$4::float8[],$5::text[],$9::text[]) AS src(s,v,st,u)
 ON CONFLICT(site,host,service) DO UPDATE SET
 value=excluded.value,unit=excluded.unit,seen=now(),misses=0,
 (state,changed,ack)=(
   SELECT next_state,
     CASE WHEN checks.state<>next_state THEN now() ELSE checks.changed END,
     CASE WHEN checks.state<>next_state THEN '' ELSE checks.ack END
   FROM (SELECT evaluate_rule(excluded.value,excluded.state,
        CASE WHEN checks.rule_unit=excluded.unit THEN checks.rule_warn END,
        checks.rule_crit) AS next_state) AS computed
 )
 RETURNING id,value,unit,decision,state
), missing AS (
 UPDATE checks c SET misses=misses+1,
 state=CASE WHEN misses>=1 THEN 'UNKNOWN' ELSE state END,
 changed=CASE WHEN misses>=1 AND state<>'UNKNOWN' THEN now() ELSE changed END,
 ack=CASE WHEN misses>=1 THEN '' ELSE ack END
 FROM accepted a WHERE c.site=a.site AND c.host=a.host
 AND $8::boolean AND misses<2 AND NOT (service=ANY($3::text[]))
), recorded AS (
 INSERT INTO samples(check_id,value,unit,state,sample_ms,ts) SELECT id,value,unit,state,$10::bigint,coalesce(to_timestamp($10::bigint/1000.0),now()) FROM updated WHERE value IS NOT NULL AND decision='active' ON CONFLICT DO NOTHING
)
SELECT EXISTS(SELECT 1 FROM accepted)
