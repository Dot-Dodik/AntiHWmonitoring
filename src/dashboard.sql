WITH scoped AS (SELECT c.* FROM checks c JOIN monitored_hosts h USING(site,host) WHERE h.status='enabled' AND c.decision='active' AND ($1='' OR c.site=$1)),
hosts AS (SELECT site,host,max(seen)<now()-interval '180 seconds' AS stale FROM scoped GROUP BY site,host),
filtered AS (SELECT * FROM scoped WHERE
 ($2='' OR state=$2 OR ($2='ACK' AND ack<>'') OR ($2='PROBLEM' AND state<>'OK'))
 AND strpos(lower(host||' '||service),lower($3))>0),
page AS (SELECT *,floor(extract(epoch from now()-seen))::bigint AS age FROM filtered
 ORDER BY CASE state WHEN 'CRIT' THEN 0 WHEN 'WARN' THEN 1 WHEN 'UNKNOWN' THEN 2 ELSE 3 END, site,host,service LIMIT 50 OFFSET $4)
SELECT jsonb_build_object(
 'sites',(SELECT coalesce(jsonb_agg(DISTINCT site),'[]') FROM monitored_hosts WHERE status='enabled'),
 'hosts',(SELECT count(*) FROM hosts),'stale',(SELECT count(*) FROM hosts WHERE stale),
 'services',(SELECT count(*) FROM scoped),
 'states',(SELECT coalesce(jsonb_object_agg(state,n),'{}') FROM (SELECT state,count(*) n FROM scoped GROUP BY state) a),
 'matches',(SELECT count(*) FROM filtered),
 'rows',(SELECT coalesce(jsonb_agg(page),'[]') FROM page))
