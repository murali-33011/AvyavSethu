BEGIN;
CREATE TABLE IF NOT EXISTS credential_issuance_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id),
  idempotency_key uuid NOT NULL UNIQUE,
  request_hash char(64) NOT NULL,
  state text NOT NULL CHECK (state IN ('started','verified','unknown','failed')),
  credential_id text,
  error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS issuance_attempts_case_idx ON credential_issuance_attempts(case_id,created_at DESC);
INSERT INTO app_migrations(id) VALUES ('0004_live_integrations') ON CONFLICT DO NOTHING;
COMMIT;
