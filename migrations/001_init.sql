CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS rate_limit_policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(80) NOT NULL UNIQUE,
  algorithm VARCHAR(32) NOT NULL CHECK (algorithm IN ('fixed-window', 'sliding-window', 'token-bucket')),
  limit_count INTEGER NOT NULL CHECK (limit_count >= 1),
  window_seconds INTEGER NOT NULL CHECK (window_seconds >= 1),
  burst_capacity NUMERIC(12, 2) CHECK (burst_capacity IS NULL OR burst_capacity >= 1),
  refill_rate_per_sec NUMERIC(12, 4) CHECK (refill_rate_per_sec IS NULL OR refill_rate_per_sec > 0),
  fail_mode VARCHAR(16) CHECK (fail_mode IS NULL OR fail_mode IN ('open', 'closed')),
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  key_prefix VARCHAR(32) NOT NULL,
  key_hash CHAR(64) NOT NULL UNIQUE,
  name VARCHAR(100) NOT NULL,
  owner_email VARCHAR(255),
  policy_id UUID NOT NULL REFERENCES rate_limit_policies(id) ON DELETE RESTRICT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys (key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_policy_id ON api_keys (policy_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_active ON api_keys (is_active) WHERE is_active = TRUE;

INSERT INTO rate_limit_policies (name, algorithm, limit_count, window_seconds, fail_mode)
VALUES
  ('default', 'sliding-window', 60, 60, 'closed'),
  ('free', 'fixed-window', 30, 60, 'closed'),
  ('pro', 'token-bucket', 300, 60, 'closed')
ON CONFLICT (name) DO NOTHING;
