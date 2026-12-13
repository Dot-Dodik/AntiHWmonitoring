WITH page AS (
 SELECT * FROM monitored_hosts
 WHERE ($1='' OR site=$1) AND ($2='' OR status=$2)
 AND strpos(lower(host||' '||site||' '||alias),lower($3))>0
 ORDER BY site,host LIMIT 51 OFFSET $4
)
SELECT coalesce(jsonb_agg(to_jsonb(p) || jsonb_build_object(
 'freshness',CASE WHEN p.last_seen IS NULL THEN 'pending'
  WHEN now()-p.last_seen>interval '180 seconds' THEN 'stale' ELSE 'online' END,
 'active',counts.active,'pending',counts.pending,'vanished',counts.vanished)
 ORDER BY p.site,p.host),'[]')
FROM page p CROSS JOIN LATERAL (
 SELECT count(*) FILTER(WHERE decision='active') AS active,
 count(*) FILTER(WHERE decision='new' AND misses<2) AS pending,
 count(*) FILTER(WHERE misses=2 AND decision<>'ignored') AS vanished
 FROM checks WHERE host=p.host AND site=p.site
) counts
