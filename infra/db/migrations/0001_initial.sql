-- M0 foundation. Domain tables and immutable-ledger constraints are added in M2.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS app_migrations (id text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
INSERT INTO app_migrations(id) VALUES ('0001_initial') ON CONFLICT DO NOTHING;
