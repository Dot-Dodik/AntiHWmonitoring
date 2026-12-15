-- v4.0.0: Multi-tier time-series rollups (5m & daily) and staged rollout campaigns
-- with automatic failure-threshold halt and rollback tracking.

CREATE TABLE IF NOT EXISTS samples_5m(
  check_id bigint NOT NULL REFERENCES checks ON DELETE CASCADE,
  bucket timestamptz NOT NULL,
  min_val double precision NOT NULL,
  avg_val double precision NOT NULL,
  max_val double precision NOT NULL,
  count_n integer NOT NULL,
  ok_n integer NOT NULL DEFAULT 0,
  warn_n integer NOT NULL DEFAULT 0,
  crit_n integer NOT NULL DEFAULT 0,
  PRIMARY KEY(check_id, bucket)
);
CREATE INDEX IF NOT EXISTS samples_5m_bucket ON samples_5m(bucket);

CREATE TABLE IF NOT EXISTS samples_daily(
  check_id bigint NOT NULL REFERENCES checks ON DELETE CASCADE,
  bucket timestamptz NOT NULL,
  min_val double precision NOT NULL,
  avg_val double precision NOT NULL,
  max_val double precision NOT NULL,
  count_n integer NOT NULL,
  ok_n integer NOT NULL DEFAULT 0,
  warn_n integer NOT NULL DEFAULT 0,
  crit_n integer NOT NULL DEFAULT 0,
  PRIMARY KEY(check_id, bucket)
);
CREATE INDEX IF NOT EXISTS samples_daily_bucket ON samples_daily(bucket);

CREATE TABLE IF NOT EXISTS rollout_campaigns(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name text NOT NULL,
  target_version text NOT NULL,
  profile jsonb NOT NULL DEFAULT '{}'::jsonb,
  batch_size integer NOT NULL DEFAULT 10 CHECK(batch_size BETWEEN 1 AND 500),
  max_failure_pct integer NOT NULL DEFAULT 20 CHECK(max_failure_pct BETWEEN 1 AND 100),
  status text NOT NULL DEFAULT 'running' CHECK(status IN ('running', 'halted', 'completed', 'rolled_back')),
  total_hosts integer NOT NULL DEFAULT 0,
  applied_hosts integer NOT NULL DEFAULT 0,
  failed_hosts integer NOT NULL DEFAULT 0,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rollout_hosts(
  campaign_id bigint NOT NULL REFERENCES rollout_campaigns ON DELETE CASCADE,
  host_id bigint NOT NULL REFERENCES monitored_hosts ON DELETE CASCADE,
  wave integer NOT NULL DEFAULT 1,
  previous_revision bigint NOT NULL,
  previous_alias text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'applied', 'failed', 'rolled_back')),
  message text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(campaign_id, host_id)
);
CREATE INDEX IF NOT EXISTS rollout_hosts_wave ON rollout_hosts(campaign_id, wave, status);
