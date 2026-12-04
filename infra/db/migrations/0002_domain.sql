BEGIN;
CREATE TABLE IF NOT EXISTS cases (
  id uuid PRIMARY KEY,
  scenario text NOT NULL CHECK (scenario IN ('S1','S2','S3','S4')),
  state text NOT NULL CHECK (state IN ('Draft','Registered','BSDCertified','ConsentRecorded','GateGranted','Blocked','Held','InTransit','Implanted','Discarded','Closed','Completed')),
  label text NOT NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS actors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid REFERENCES cases(id), actor_ref text NOT NULL,
  role text NOT NULL, did text, permissions jsonb NOT NULL DEFAULT '[]'::jsonb, active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(case_id, actor_ref)
);
CREATE TABLE IF NOT EXISTS registry_records (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id), pledge_ref text NOT NULL,
  pseudonym text NOT NULL, record_hash char(64) NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS roster_leaves (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), version integer NOT NULL, leaf_hash char(64) NOT NULL,
  actor_ref text NOT NULL, valid_from timestamptz NOT NULL, valid_to timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS trust_leaves (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), version integer NOT NULL, leaf_hash char(64) NOT NULL,
  did text NOT NULL, role text NOT NULL, status text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS signer_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), actor_ref text NOT NULL, public_key text NOT NULL,
  encrypted_private_key jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz
);
CREATE TABLE IF NOT EXISTS vault_objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id), object_type text NOT NULL,
  aad text NOT NULL, algorithm text NOT NULL CHECK (algorithm = 'AES-256-GCM'), nonce text NOT NULL,
  auth_tag text NOT NULL, ciphertext bytea NOT NULL, plaintext_sha256 char(64) NOT NULL,
  record_salt text NOT NULL, created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION reject_vault_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'vault_objects are write-once; create a new version instead'; END; $$;
DROP TRIGGER IF EXISTS vault_objects_immutable ON vault_objects;
CREATE TRIGGER vault_objects_immutable BEFORE UPDATE OR DELETE ON vault_objects FOR EACH ROW EXECUTE FUNCTION reject_vault_mutation();
CREATE TABLE IF NOT EXISTS forms (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id), form_type text NOT NULL,
  version integer NOT NULL, object_id uuid NOT NULL REFERENCES vault_objects(id), document_hash char(64) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(case_id, form_type, version)
);
CREATE TABLE IF NOT EXISTS form_signatures (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), form_id uuid NOT NULL REFERENCES forms(id), signer_ref text NOT NULL,
  signature text NOT NULL, signed_at timestamptz NOT NULL, signer_role text NOT NULL, UNIQUE(form_id, signer_ref)
);
CREATE TABLE IF NOT EXISTS credential_index (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), credential_id text UNIQUE NOT NULL, schema_id text NOT NULL,
  issuer_did text NOT NULL, holder_did text NOT NULL, case_id uuid NOT NULL REFERENCES cases(id), case_ref text NOT NULL,
  credential_text text NOT NULL, claim_hashes jsonb NOT NULL, status text NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT now(), created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS presentation_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id), credential_id text NOT NULL,
  nonce_id uuid NOT NULL, audience text NOT NULL, disclosed_claims jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS nonces (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), value text UNIQUE NOT NULL, audience text NOT NULL,
  expires_at timestamptz NOT NULL, used_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS custody_log (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id), organ_ref text NOT NULL,
  state text NOT NULL CHECK (state IN ('Harvested','InTransit','Implanted','Discarded')),
  actor_ref text NOT NULL, location_ref text, event_hash char(64) NOT NULL, previous_hash char(64),
  occurred_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ledger_entries (
  seq bigserial PRIMARY KEY, prev_hash char(64) NOT NULL, entry_hash char(64) NOT NULL UNIQUE,
  entry_type text NOT NULL, payload_hash char(64) NOT NULL, credential_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  actor text NOT NULL, at timestamptz NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION reject_ledger_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'ledger_entries are append-only'; END; $$;
DROP TRIGGER IF EXISTS ledger_entries_immutable ON ledger_entries;
CREATE TRIGGER ledger_entries_immutable BEFORE UPDATE OR DELETE ON ledger_entries FOR EACH ROW EXECUTE FUNCTION reject_ledger_mutation();
CREATE TABLE IF NOT EXISTS checkpoints (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), through_seq bigint NOT NULL, merkle_root char(64) NOT NULL,
  s10_credential_id text, witness_cosignature text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id), kind text NOT NULL,
  recipient text NOT NULL CHECK (recipient IN ('Coordinator','H1Head','GV','WIT')),
  summary text NOT NULL, source text NOT NULL CHECK (source IN ('AVYAV','AGENT','SIMULATED')),
  created_at timestamptz NOT NULL DEFAULT now(), delivered_at timestamptz
);
CREATE TABLE IF NOT EXISTS findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id), finding_code text NOT NULL,
  description_hash char(64) NOT NULL, raised_by text NOT NULL, human_reviewer_ref text, status text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS agent_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid REFERENCES cases(id), trigger text NOT NULL,
  mode text NOT NULL, input_hash char(64) NOT NULL, report_hash char(64), advisory boolean NOT NULL DEFAULT true,
  status text NOT NULL, latency_ms integer, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sethu_calls (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), method text NOT NULL, path text NOT NULL,
  status integer NOT NULL, latency_ms integer NOT NULL, rate_limit_remaining integer,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS budget (
  id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1), issued_count integer NOT NULL DEFAULT 0,
  hard_limit integer NOT NULL DEFAULT 400, updated_at timestamptz NOT NULL DEFAULT now(), CHECK (issued_count <= hard_limit)
);
INSERT INTO budget(id, issued_count, hard_limit) VALUES (1,0,400) ON CONFLICT(id) DO NOTHING;
INSERT INTO app_migrations(id) VALUES ('0002_domain') ON CONFLICT DO NOTHING;
CREATE INDEX IF NOT EXISTS cases_scenario_state_idx ON cases(scenario,state);
CREATE INDEX IF NOT EXISTS vault_objects_case_idx ON vault_objects(case_id,created_at);
CREATE INDEX IF NOT EXISTS credentials_case_idx ON credential_index(case_id,created_at);
CREATE INDEX IF NOT EXISTS ledger_type_idx ON ledger_entries(entry_type,seq);
CREATE INDEX IF NOT EXISTS alerts_case_recipient_idx ON alerts(case_id,recipient,created_at);
COMMIT;
