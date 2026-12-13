WITH updated AS (
 INSERT INTO checks(site,host,service,value,state)
 SELECT $1,$2,s,v,st FROM unnest($3::text[],$4::float8[],$5::text[]) AS src(s,v,st)
 ON CONFLICT(site,host,service) DO UPDATE SET
 value=excluded.value, seen=now(), state=excluded.state,
 changed=CASE WHEN checks.state<>excluded.state THEN now() ELSE checks.changed END,
 ack=CASE WHEN checks.state<>excluded.state THEN '' ELSE checks.ack END
 RETURNING id,value
)
INSERT INTO samples(check_id,value) SELECT id,value FROM updated
