CREATE TABLE IF NOT EXISTS rate_limit_route_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  method VARCHAR(10) NOT NULL DEFAULT '*',
  path_pattern VARCHAR(255) NOT NULL,
  policy_id UUID NOT NULL REFERENCES rate_limit_policies(id) ON DELETE CASCADE,
  priority INTEGER NOT NULL DEFAULT 100,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (method, path_pattern)
);

CREATE INDEX IF NOT EXISTS idx_route_rules_active_priority
  ON rate_limit_route_rules (priority ASC)
  WHERE is_active = TRUE;

CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor VARCHAR(120) NOT NULL DEFAULT 'admin',
  action VARCHAR(80) NOT NULL,
  target_type VARCHAR(40) NOT NULL,
  target_id VARCHAR(120),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  request_id VARCHAR(128),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
  ON audit_logs (created_at DESC);
