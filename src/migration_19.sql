-- v6.0.0: Rust monitoring scheduler failure tracking & backoff index for 5,000+ hosts.

ALTER TABLE monitored_hosts ADD COLUMN IF NOT EXISTS consecutive_failures integer NOT NULL DEFAULT 0;
ALTER TABLE monitored_hosts ADD COLUMN IF NOT EXISTS last_poll_error text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS monitored_hosts_failures
  ON monitored_hosts(consecutive_failures DESC, next_poll)
  WHERE status = 'enabled' AND consecutive_failures > 0;
