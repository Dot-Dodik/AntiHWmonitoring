-- v10.2.2: Native 2FA TOTP, Google OAuth2 toggleable auth settings, expanded RBAC roles
-- (viewer, auditor, operator, admin, superadmin), user WhatsApp contact & self-service password reset.

DO $$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'local_users'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%role%'
  LOOP
    EXECUTE format('ALTER TABLE local_users DROP CONSTRAINT %I', r.conname);
  END LOOP;
END $$;

ALTER TABLE local_users
  ADD CONSTRAINT local_users_role_check
  CHECK (role IN ('viewer', 'auditor', 'operator', 'admin', 'superadmin'));

ALTER TABLE local_users
  ADD COLUMN IF NOT EXISTS whatsapp text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS two_factor_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS google_sub text;

CREATE UNIQUE INDEX IF NOT EXISTS local_users_google_sub_uniq
  ON local_users(google_sub)
  WHERE google_sub IS NOT NULL AND google_sub <> '';

CREATE TABLE IF NOT EXISTS auth_settings (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  totp_enabled boolean NOT NULL DEFAULT false,
  google_login_enabled boolean NOT NULL DEFAULT false,
  password_reset_enabled boolean NOT NULL DEFAULT true,
  google_client_id text NOT NULL DEFAULT '',
  google_client_secret_enc text NOT NULL DEFAULT '',
  google_hosted_domain text NOT NULL DEFAULT '',
  google_public_origin text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO auth_settings(singleton) VALUES (true) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS user_two_factor (
  user_id bigint PRIMARY KEY REFERENCES local_users(id) ON DELETE CASCADE,
  secret_enc text NOT NULL,
  verified boolean NOT NULL DEFAULT false,
  last_totp_step bigint NOT NULL DEFAULT -1,
  failed_attempts integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_two_factor_backup_codes (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
  code_hash text NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS user_2fa_backup_uid
  ON user_two_factor_backup_codes(user_id)
  WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS two_factor_challenges (
  id text PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
  auth_method text NOT NULL DEFAULT 'password',
  attempts integer NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS two_factor_challenges_exp ON two_factor_challenges(expires_at);

CREATE TABLE IF NOT EXISTS oauth_login_states (
  state_hash text PRIMARY KEY,
  code_verifier text NOT NULL,
  nonce text NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
  channel text NOT NULL CHECK (channel IN ('email', 'whatsapp')),
  target text NOT NULL,
  otp_hash text NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS password_reset_active
  ON password_reset_tokens(user_id, expires_at DESC)
  WHERE used_at IS NULL;
