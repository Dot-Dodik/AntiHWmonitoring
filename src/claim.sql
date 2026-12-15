WITH due AS (
 SELECT id FROM monitored_hosts
 WHERE status='enabled' AND mode IN ('pull','hybrid') AND next_poll<=now()
 AND (mode='pull' OR last_seen IS NULL OR last_seen<now()-interval '125 seconds')
 AND site||'/'||host=ANY($1::text[])
 ORDER BY next_poll,id LIMIT $2::int FOR UPDATE SKIP LOCKED
)
UPDATE monitored_hosts h SET next_poll=now()+make_interval(secs => ($3::int + (h.id % 11))::double precision)
FROM due WHERE h.id=due.id RETURNING h.id,h.site,h.host,h.revision,h.consecutive_failures
