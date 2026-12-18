-- Stage B & C: Independent Agent CA state, one-time registration tokens, and agent mTLS identity registrations.

CREATE TABLE IF NOT EXISTS agent_ca_state (
  ca_id text PRIMARY KEY,
  generation integer NOT NULL,
  subject_cn text NOT NULL,
  cert_pem text NOT NULL,
  key_enc text NOT NULL,
  is_active boolean NOT NULL DEFAULT false,
  trusted_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS agent_ca_one_active ON agent_ca_state(is_active) WHERE is_active;

CREATE TABLE IF NOT EXISTS agent_registration_tokens (
  token_hash text PRIMARY KEY,
  site text NOT NULL,
  host text NOT NULL,
  created_by text NOT NULL,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  used_uuid text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS agent_reg_tokens_host ON agent_registration_tokens(site, host, expires_at DESC);

CREATE TABLE IF NOT EXISTS agent_mtls_registrations (
  uuid text PRIMARY KEY,
  site text NOT NULL,
  host text NOT NULL,
  endpoint text NOT NULL DEFAULT '',
  connection_mode text NOT NULL DEFAULT 'pull-agent',
  cert_serial text NOT NULL,
  cert_sha256 text NOT NULL,
  cert_pem text NOT NULL,
  ca_id text NOT NULL,
  registered_by text NOT NULL,
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(site, host)
);
CREATE INDEX IF NOT EXISTS agent_mtls_active_host ON agent_mtls_registrations(site, host) WHERE revoked_at IS NULL;
