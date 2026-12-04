BEGIN;
ALTER TABLE cases DROP CONSTRAINT IF EXISTS cases_state_check;
ALTER TABLE cases ADD CONSTRAINT cases_state_check CHECK (state IN ('Draft','Registered','BSDCertified','ConsentRecorded','GateGranted','Blocked','Held','InTransit','Implanted','Discarded','Closed','Completed'));
ALTER TABLE custody_log ADD COLUMN IF NOT EXISTS seq integer;
WITH ranked AS (SELECT id,row_number() OVER (PARTITION BY case_id,organ_ref ORDER BY created_at,id)::integer AS n FROM custody_log) UPDATE custody_log c SET seq=ranked.n FROM ranked WHERE c.id=ranked.id AND c.seq IS NULL;
ALTER TABLE custody_log ALTER COLUMN seq SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS custody_case_organ_seq_uq ON custody_log(case_id,organ_ref,seq);
INSERT INTO app_migrations(id) VALUES ('0003_case_states') ON CONFLICT DO NOTHING;
COMMIT;
