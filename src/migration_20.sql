-- v7.0.0: Long-term multi-tier retention policies and BRIN bucket indexes
-- for 5-minute, hourly, and daily rollup tables.

CREATE TABLE IF NOT EXISTS retention_policies(
  singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
  raw_days integer NOT NULL DEFAULT 7 CHECK(raw_days BETWEEN 1 AND 90),
  m5_days integer NOT NULL DEFAULT 30 CHECK(m5_days BETWEEN 7 AND 180),
  hourly_days integer NOT NULL DEFAULT 365 CHECK(hourly_days BETWEEN 30 AND 1465),
  daily_days integer NOT NULL DEFAULT 1465 CHECK(daily_days BETWEEN 90 AND 3650),
  audit_days integer NOT NULL DEFAULT 90 CHECK(audit_days BETWEEN 30 AND 1465),
  updated_by text NOT NULL DEFAULT 'system',
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO retention_policies(singleton) VALUES (true) ON CONFLICT DO NOTHING;

CREATE INDEX IF NOT EXISTS samples_5m_brin ON samples_5m USING brin(bucket);
CREATE INDEX IF NOT EXISTS samples_hourly_brin ON samples_hourly USING brin(bucket);
CREATE INDEX IF NOT EXISTS samples_daily_brin ON samples_daily USING brin(bucket);
