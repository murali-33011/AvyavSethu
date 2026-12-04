import pg from 'pg';
const { Pool } = pg;
let pool: pg.Pool | undefined;
export function getPool(connectionString = process.env.DATABASE_URL) {
  if (!connectionString) throw new Error('DATABASE_URL is required');
  pool ??= new Pool({ connectionString, max: 10, idleTimeoutMillis: 30_000, connectionTimeoutMillis: 5_000, application_name: 'avyav-api' });
  return pool;
}
export async function closePool() { if (pool) { await pool.end(); pool = undefined; } }
