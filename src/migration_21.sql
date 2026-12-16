-- v10.0.0: Staged Checkmk-to-AntiHWmonitoring production cutover waves
-- enforcing single notification authority, backup presence, and drift thresholds.

CREATE TABLE IF NOT EXISTS cutover_batches(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  wave_name text NOT NULL UNIQUE,
  site text NOT NULL DEFAULT '',
  host_count integer NOT NULL DEFAULT 1 CHECK(host_count BETWEEN 1 AND 10000),
  notification_authority text NOT NULL DEFAULT 'checkmk' CHECK(notification_authority IN ('checkmk', 'rustmon')),
  status text NOT NULL DEFAULT 'planned' CHECK(status IN ('planned', 'pilot', 'observing', 'promoted', 'aborted')),
  drift_pct double precision NOT NULL DEFAULT 0.0,
  duplicate_alerts integer NOT NULL DEFAULT 0,
  backup_snapshot text NOT NULL DEFAULT '',
  approved_by text NOT NULL DEFAULT '',
  notes text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cutover_batches_status ON cutover_batches(status, id DESC);
