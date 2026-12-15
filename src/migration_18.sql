-- v5.0.0: Setup workflows, SNMP rule profiles, and staged Pending Changes
-- (Checkmk Setup activation/discard queue and service discovery tracking).

CREATE TABLE IF NOT EXISTS snmp_rules(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name text NOT NULL UNIQUE,
  site text NOT NULL DEFAULT '',
  host_pattern text NOT NULL DEFAULT '*',
  snmp_version text NOT NULL DEFAULT 'v2c' CHECK(snmp_version IN ('v2c', 'v3')),
  oid_profile text NOT NULL DEFAULT 'standard',
  interval_seconds integer NOT NULL DEFAULT 60 CHECK(interval_seconds BETWEEN 15 AND 3600),
  timeout_seconds integer NOT NULL DEFAULT 5 CHECK(timeout_seconds BETWEEN 1 AND 30),
  enabled boolean NOT NULL DEFAULT true,
  created_by text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS snmp_rules_site_enabled ON snmp_rules(site, enabled);

CREATE TABLE IF NOT EXISTS pending_changes(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind text NOT NULL CHECK(kind IN ('host_save', 'service_discover', 'snmp_rule', 'threshold_rule', 'checkmk_compat')),
  site text NOT NULL DEFAULT '',
  target text NOT NULL,
  summary text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  actor text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'activated', 'discarded')),
  created_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  resolved_by text
);
CREATE INDEX IF NOT EXISTS pending_changes_status_created ON pending_changes(status, created_at DESC);
