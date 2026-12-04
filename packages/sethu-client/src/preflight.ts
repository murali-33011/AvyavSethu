import { z } from 'zod';
import type { IdentityConfig, PreflightCheck, PreflightReport } from './types.js';
import { SethuClient } from './client.js';

const identitySchema = z.object({
  sethuApiBase: z.string().url(),
  dids: z.record(z.string(), z.object({ did: z.string().min(1), entity: z.string(), role: z.string(), subjectType: z.string() })),
  institutions: z.record(z.string(), z.object({ issuer: z.string(), holder: z.string() })).optional(),
  schemas: z.record(z.string(), z.object({ schemaId: z.string(), issuer: z.string(), status: z.string() })),
  issuerApprovals: z.array(z.object({ issuer: z.string(), schema: z.string(), status: z.string() }))
});

export function parseIdentityConfig(input: unknown): IdentityConfig {
  return identitySchema.parse(input) as IdentityConfig;
}

export async function runPreflight(client: SethuClient, config: IdentityConfig, now = new Date()): Promise<PreflightReport> {
  const startedAt = now.toISOString();
  const checks: PreflightCheck[] = [];
  const didEntries = Object.entries(config.dids);
  if (didEntries.length !== 15) checks.push({ id: 'did-count', label: '15 supplied DIDs resolve', status: 'fail', detail: `Expected the 15 currently supplied DIDs; found ${didEntries.length}.` });
  else checks.push({ id: 'did-count', label: '15 supplied DIDs resolve', status: 'pass', detail: 'Manifest contains the 15 DIDs supplied for the current production roster.' });

  for (const [id, item] of didEntries) {
    try {
      const { data } = await client.resolveDid(item.did);
      const body = data as { didDocument?: unknown; didResolutionMetadata?: { error?: string } };
      const ok = !!body.didDocument && !body.didResolutionMetadata?.error;
      checks.push({ id: `did-${id}`, label: `${id} resolves`, status: ok ? 'pass' : 'fail', detail: ok ? 'DID document resolved.' : 'DID resolution returned no active document.' });
    } catch (error) {
      checks.push({ id: `did-${id}`, label: `${id} resolves`, status: 'fail', detail: error instanceof Error ? error.message : 'Resolution failed.' });
      if ('status' in (error as object) && (error as { status?: number }).status === 401) throw error;
    }
  }

  const schemas = Object.entries(config.schemas);
  if (schemas.length !== 10) checks.push({ id: 'schema-count', label: '10 approved schemas', status: 'fail', detail: `Expected 10; found ${schemas.length}.` });
  for (const [id, schema] of schemas) {
    try {
      const { data } = await client.getSchema(schema.schemaId);
      const status = String(data.status ?? '').toLowerCase();
      const ok = status === 'active';
      checks.push({ id: `schema-${id}`, label: `${id} is active`, status: ok ? 'pass' : 'fail', detail: `SETHU schema status: ${String(data.status ?? 'missing')}.` });
    } catch (error) {
      if ('status' in (error as object) && (error as { status?: number }).status === 401) throw error;
      checks.push({ id: `schema-${id}`, label: `${id} is active`, status: 'fail', detail: error instanceof Error ? error.message : 'Schema lookup failed.' });
    }
  }

  if (config.issuerApprovals.length !== 10) checks.push({ id: 'issuer-count', label: '10 issuer approvals', status: 'fail', detail: `Expected 10; found ${config.issuerApprovals.length}.` });
  for (const approval of config.issuerApprovals) {
    const issuer = config.dids[approval.issuer]?.did;
    const schemaId = config.schemas[approval.schema]?.schemaId;
    if (!issuer || !schemaId) {
      checks.push({ id: `issuer-${approval.issuer}-${approval.schema}`, label: `${approval.issuer}/${approval.schema} approved`, status: 'fail', detail: 'Manifest references an unknown issuer or schema.' });
      continue;
    }
    try {
      const { data } = await client.getIssuer(issuer, schemaId);
      const status = String(data.status ?? '').toLowerCase();
      const ok = status === 'approved';
      checks.push({ id: `issuer-${approval.issuer}-${approval.schema}`, label: `${approval.issuer}/${approval.schema} approved`, status: ok ? 'pass' : 'fail', detail: `SETHU issuer status: ${String(data.status ?? 'missing')}.` });
    } catch (error) {
      if ('status' in (error as object) && (error as { status?: number }).status === 401) throw error;
      checks.push({ id: `issuer-${approval.issuer}-${approval.schema}`, label: `${approval.issuer}/${approval.schema} approved`, status: 'fail', detail: error instanceof Error ? error.message : 'Issuer lookup failed.' });
    }
  }
  const completedAt = new Date().toISOString();
  return { mode: client.mode, startedAt, completedAt, checks, ready: checks.length > 0 && checks.every((check) => check.status === 'pass') };
}
