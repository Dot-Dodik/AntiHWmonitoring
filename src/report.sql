-- One atomic snapshot. The host row lock serializes changes of mode and status.
WITH accepted AS (
 INSERT INTO monitored_hosts AS h(site,host,mode,last_seen,host_state,hw_sw_inventory,inventory_updated_at)
 SELECT $1,$2,$6,statement_timestamp(),0,coalesce($11::jsonb,'{}'::jsonb),CASE WHEN $11::jsonb IS NOT NULL THEN statement_timestamp() END
 WHERE $6='push' OR EXISTS(SELECT 1 FROM monitored_hosts WHERE site=$1 AND host=$2)
 ON CONFLICT(site,host) DO UPDATE SET
 last_seen=statement_timestamp(),
 host_state=0,
 hw_sw_inventory=coalesce($11::jsonb,h.hw_sw_inventory),
 inventory_updated_at=CASE WHEN $11::jsonb IS NOT NULL THEN statement_timestamp() ELSE h.inventory_updated_at END
 WHERE (h.mode=$6 OR h.mode='hybrid') AND h.status='enabled' AND ($7::bigint IS NULL OR h.revision=$7)
 RETURNING site,host
), updated AS (
 INSERT INTO checks(site,host,service,value,unit,state,state_code,state_type,attempt,decision,summary,perfdata)
 SELECT site,host,s,v,u,st,
   CASE st WHEN 'OK' THEN 0 WHEN 'WARN' THEN 1 WHEN 'CRIT' THEN 2 ELSE 3 END,
   'HARD',1,
   CASE WHEN s IN ('CPU','Memory','Filesystem /') THEN 'active' ELSE 'new' END,
   coalesce(sm,''),
   coalesce(pf,'')
 FROM accepted CROSS JOIN unnest($3::text[],$4::float8[],$5::text[],$9::text[],$12::text[],$13::text[]) AS src(s,v,st,u,sm,pf)
 ON CONFLICT(site,host,service) DO UPDATE SET
 value=excluded.value,unit=excluded.unit,
 summary=CASE WHEN excluded.summary<>'' THEN excluded.summary ELSE checks.summary END,
 perfdata=CASE WHEN excluded.perfdata<>'' THEN excluded.perfdata ELSE checks.perfdata END,
 seen=now(),misses=0,
 (state,state_code,state_type,attempt,changed,ack,ack_expires_at,ack_actor)=(
   SELECT next_state,
     CASE next_state WHEN 'OK' THEN 0 WHEN 'WARN' THEN 1 WHEN 'CRIT' THEN 2 ELSE 3 END,
     CASE WHEN next_state='OK' OR next_attempt>=checks.max_attempts THEN 'HARD' ELSE 'SOFT' END,
     next_attempt,
     CASE WHEN checks.state<>next_state THEN now() ELSE checks.changed END,
     CASE WHEN checks.state<>next_state THEN '' ELSE checks.ack END,
     CASE WHEN checks.state<>next_state THEN NULL ELSE checks.ack_expires_at END,
     CASE WHEN checks.state<>next_state THEN '' ELSE checks.ack_actor END
   FROM (
     SELECT next_state,
       CASE WHEN next_state='OK' THEN 1
            WHEN checks.state<>next_state THEN 1
            ELSE least(checks.attempt+1,checks.max_attempts) END AS next_attempt
     FROM (SELECT evaluate_rule(excluded.value,excluded.state,
          CASE WHEN checks.rule_unit=excluded.unit THEN checks.rule_warn END,
          checks.rule_crit) AS next_state) AS eval
   ) AS computed
 )
 RETURNING id,value,unit,decision,state
), missing AS (
 UPDATE checks c SET misses=misses+1,
 state=CASE WHEN misses>=1 THEN 'UNKNOWN' ELSE state END,
 state_code=CASE WHEN misses>=1 THEN 3 ELSE state_code END,
 state_type=CASE WHEN misses>=1 THEN 'HARD' ELSE state_type END,
 changed=CASE WHEN misses>=1 AND state<>'UNKNOWN' THEN now() ELSE changed END,
 ack=CASE WHEN misses>=1 THEN '' ELSE ack END,
 ack_expires_at=CASE WHEN misses>=1 THEN NULL ELSE ack_expires_at END,
 ack_actor=CASE WHEN misses>=1 THEN '' ELSE ack_actor END
 FROM accepted a WHERE c.site=a.site AND c.host=a.host
 AND $8::boolean AND misses<2 AND NOT (service=ANY($3::text[]))
), recorded AS (
 INSERT INTO samples(check_id,value,unit,state,sample_ms,ts) SELECT id,value,unit,state,$10::bigint,coalesce(to_timestamp($10::bigint/1000.0),now()) FROM updated WHERE value IS NOT NULL AND decision='active' ON CONFLICT DO NOTHING
)
SELECT EXISTS(SELECT 1 FROM accepted)
