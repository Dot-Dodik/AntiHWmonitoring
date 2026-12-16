WITH timeline AS (
 SELECT ts, state, lead(ts, 1, now()) OVER (ORDER BY ts) AS until_ts
 FROM samples
 WHERE check_id=$1 AND state IS NOT NULL
 AND ts BETWEEN now()-interval '24 hours 180 seconds' AND now()
), durations AS (
 SELECT state, extract(epoch FROM
   least(until_ts, ts+interval '180 seconds') -
   greatest(ts, now()-interval '24 hours')) AS seconds
 FROM timeline WHERE until_ts > now()-interval '24 hours'
), totals AS (
 SELECT coalesce(sum(seconds) FILTER (WHERE state IN ('OK','WARN')),0) AS up,
        coalesce(sum(seconds) FILTER (WHERE state='CRIT'),0) AS down,
        coalesce(sum(seconds) FILTER (WHERE state='UNKNOWN'),0) AS unk
 FROM durations
)
SELECT jsonb_build_object(
 'check', c,
 'sla', jsonb_build_object(
   'end', now(), 'window_seconds', 86400, 'up_seconds', up, 'down_seconds', down,
   'unknown_seconds', 86400-up-down,
   'unknown_state_seconds', unk,
   'gap_seconds', greatest(0, 86400-up-down-unk),
   'coverage_pct', (up+down)*100/86400,
   'availability_pct', up*100/nullif(up+down,0)),
 'history', (SELECT jsonb_agg(x ORDER BY ts) FROM (
   SELECT ts,value FROM samples WHERE check_id=c.id AND unit=c.unit ORDER BY ts DESC LIMIT 120
 ) x),
 'events', (SELECT jsonb_agg(y ORDER BY id DESC) FROM (
   SELECT * FROM events WHERE check_id=c.id ORDER BY id DESC LIMIT 20
 ) y)
) FROM checks c CROSS JOIN totals WHERE c.id=$1
