-- v0.3.2: Respect explicit agent state_override when numeric value is NULL,
-- and store per-host pull endpoint & agent_type directly on monitored_hosts.

CREATE OR REPLACE FUNCTION evaluate_rule(v float8, fallback text, w float8, k float8)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN v IS NULL THEN coalesce(nullif(fallback, ''), 'UNKNOWN')
   WHEN w IS NULL OR k IS NULL THEN fallback
   WHEN (w<k AND v>=k) OR (w>k AND v<=k) THEN 'CRIT'
   WHEN (w<k AND v>=w) OR (w>k AND v<=w) THEN 'WARN'
   ELSE 'OK' END
$$;

ALTER TABLE monitored_hosts
  ADD COLUMN IF NOT EXISTS pull_address text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS agent_type text NOT NULL DEFAULT 'rustmon';

DO $$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'monitored_hosts'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%agent_type%'
  LOOP
    EXECUTE format('ALTER TABLE monitored_hosts DROP CONSTRAINT %I', r.conname);
  END LOOP;
END $$;

ALTER TABLE monitored_hosts
  ADD CONSTRAINT monitored_hosts_agent_type_check
  CHECK (agent_type IN ('rustmon', 'cmk', 'cmk-mtls', 'snmpv3'));
