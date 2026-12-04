import pg from 'pg';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { config as loadDotenv } from 'dotenv';
loadDotenv({path:resolve(process.cwd(),'.env')});
loadDotenv({path:resolve(process.cwd(),'../../.env')});
const url = process.env.DATABASE_ADMIN_URL ?? process.env.DATABASE_URL;
if (!url) throw new Error('DATABASE_ADMIN_URL or DATABASE_URL is required');
const pool = new pg.Pool({connectionString:url, max:1});
const password = process.env.APP_DB_PASSWORD;
if (!password) throw new Error('APP_DB_PASSWORD is required for least-privilege database role setup');
try {
  const escapedPassword = password.replace(/'/g, "''");
  await pool.query(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'avyav_app') THEN EXECUTE 'CREATE ROLE avyav_app LOGIN PASSWORD ''${escapedPassword}'''; ELSE EXECUTE 'ALTER ROLE avyav_app WITH LOGIN PASSWORD ''${escapedPassword}'''; END IF; END $$`);
  for (const file of ['0001_initial.sql','0002_domain.sql','0003_case_states.sql','0004_live_integrations.sql']) {
    const sql = await readFile(fileURLToPath(new URL(`../../../infra/db/migrations/${file}`,import.meta.url)),'utf8');
    await pool.query(sql);
    console.log(`Applied ${file}`);
  }
  await pool.query('GRANT USAGE ON SCHEMA public TO avyav_app');
  await pool.query('GRANT SELECT ON app_migrations TO avyav_app');
  await pool.query('GRANT SELECT, INSERT, UPDATE ON cases, actors, registry_records, roster_leaves, trust_leaves, signer_keys, forms, form_signatures, credential_index, presentation_requests, nonces, custody_log, checkpoints, alerts, findings, agent_runs, sethu_calls, budget, credential_issuance_attempts TO avyav_app');
  await pool.query('GRANT SELECT, INSERT ON vault_objects, ledger_entries TO avyav_app');
  await pool.query('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO avyav_app');
} finally { await pool.end(); }
