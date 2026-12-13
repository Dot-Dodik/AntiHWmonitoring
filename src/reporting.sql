-- A site represents an operational group. Paused and archived hosts are
-- in the inventory but excluded from the group's status.
WITH devices AS (
 SELECT h.id,h.site,h.host,h.alias,h.mode,h.status,h.last_seen,
  count(c.id) FILTER(WHERE c.decision='active') AS active,
  count(c.id) FILTER(WHERE c.decision='new') AS pending,
  count(c.id) FILTER(WHERE c.decision='ignored') AS ignored,
  CASE WHEN h.status<>'enabled' THEN NULL
       WHEN h.last_seen IS NULL OR h.last_seen<now()-interval '180 seconds' THEN 'UNKNOWN'
       WHEN bool_or(c.state='CRIT') FILTER(WHERE c.decision='active') THEN 'CRIT'
       WHEN bool_or(c.state='UNKNOWN') FILTER(WHERE c.decision='active') THEN 'UNKNOWN'
       WHEN bool_or(c.state='WARN') FILTER(WHERE c.decision='active') THEN 'WARN'
       WHEN count(c.id) FILTER(WHERE c.decision='active')=0 THEN 'UNKNOWN'
       ELSE 'OK' END AS health
 FROM monitored_hosts h LEFT JOIN checks c USING(site,host)
 WHERE $1='' OR h.site=$1 GROUP BY h.id
), sites AS (
 SELECT site,count(*) AS hosts,count(health) AS enabled,
 count(*) FILTER(WHERE health='OK') AS ok,
 count(*) FILTER(WHERE health='WARN') AS warn,
 count(*) FILTER(WHERE health='CRIT') AS crit,
 count(*) FILTER(WHERE health='UNKNOWN') AS unknown,
 CASE WHEN bool_or(health='CRIT') THEN 'CRIT'
      WHEN bool_or(health='UNKNOWN') THEN 'UNKNOWN'
      WHEN bool_or(health='WARN') THEN 'WARN'
      WHEN bool_or(health='OK') THEN 'OK' END AS health
 FROM devices GROUP BY site
), page AS (
 SELECT * FROM devices ORDER BY site,host LIMIT 100 OFFSET $2
), inventory AS (
 SELECT p.*,r.samples,r.ok_pct,r.last_problem
 FROM page p CROSS JOIN LATERAL (
   SELECT count(s.state) AS samples,
   round(100.0*count(*) FILTER(WHERE s.state='OK')/nullif(count(s.state),0),2) AS ok_pct,
   max(s.ts) FILTER(WHERE s.state<>'OK') AS last_problem
   FROM checks c JOIN samples s ON c.id=s.check_id
   WHERE c.site=p.site AND c.host=p.host AND s.ts>=now()-interval '24 hours' AND s.ts<=now()
 ) r
)
SELECT jsonb_build_object('generated',now(),'total',(SELECT count(*) FROM devices),
 'sites',(SELECT coalesce(jsonb_agg(s ORDER BY site),'[]') FROM sites s),
 'rows',(SELECT coalesce(jsonb_agg(i ORDER BY site,host),'[]') FROM inventory i))
