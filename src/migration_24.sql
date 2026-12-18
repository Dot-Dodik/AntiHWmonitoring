-- v10.2.1: Adopt HWMonitoring reference enhancements (host config history,
-- Checkmk perfdata storage, 1825-day scheduled reports, and fast session lookup).

CREATE TABLE IF NOT EXISTS host_config_history(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  host_id bigint NOT NULL REFERENCES monitored_hosts(id) ON DELETE CASCADE,
  site text NOT NULL,
  host text NOT NULL,
  revision bigint NOT NULL,
  alias text NOT NULL,
  mode text NOT NULL,
  status text NOT NULL,
  parent_host text NOT NULL DEFAULT '',
  actor text NOT NULL DEFAULT 'system',
  created timestamptz NOT NULL DEFAULT now(),
  UNIQUE(host_id, revision)
);
CREATE INDEX IF NOT EXISTS host_config_history_recent ON host_config_history(host_id, revision DESC);

ALTER TABLE checks ADD COLUMN IF NOT EXISTS perfdata text NOT NULL DEFAULT '';

ALTER TABLE report_schedules DROP CONSTRAINT IF EXISTS report_schedules_window_days_check;
ALTER TABLE report_schedules ADD CONSTRAINT report_schedules_window_days_check
  CHECK (window_days IN (1, 7, 30, 365, 1825));

CREATE INDEX IF NOT EXISTS user_sessions_user_id ON user_sessions(user_id);
