SELECT jsonb_build_object('host',h,'services',
 (SELECT coalesce(jsonb_agg(jsonb_build_object(
 'id',id,'name',service,'value',value,'unit',unit,'seen',seen,'decision',decision,
 'state',state,'misses',misses,'lifecycle',CASE WHEN decision='ignored' THEN 'ignored'
 WHEN misses=2 THEN 'vanished' ELSE decision END) ORDER BY service),'[]')
 FROM checks WHERE site=h.site AND host=h.host))
FROM monitored_hosts h WHERE id=$1
