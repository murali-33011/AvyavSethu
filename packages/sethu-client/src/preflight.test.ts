import { describe, expect, it, vi } from 'vitest';
import { SethuClient, SethuUnauthorizedError } from './client.js';
import { parseIdentityConfig, runPreflight } from './preflight.js';

const manifest = {
  sethuApiBase: 'https://sethu.example',
  dids: Object.fromEntries(Array.from({ length: 18 }, (_, i) => [`D${i + 1}`, { did: `did:sethu:${i + 1}`, entity: `Entity ${i + 1}`, role: 'holder', subjectType: 'Organization' }])),
  institutions: { H1: { issuer: 'D3', holder: 'D16' } },
  schemas: Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`S${i + 1}`, { schemaId: `avyav-s${i + 1}`, issuer: 'D1', status: 'active' }])),
  issuerApprovals: Array.from({ length: 10 }, (_, i) => ({ issuer: 'D1', schema: `S${i + 1}`, status: 'Approved' }))
};

const ok = (data: unknown) => new Response(JSON.stringify(data), { status: 200, headers: { 'content-type': 'application/json' } });

describe('SETHU preflight', () => {
  it('requires the provisioned manifest shape', () => {
    expect(() => parseIdentityConfig({})).toThrow();
  });

  it('checks all DIDs, schemas and issuer approvals without creating resources', async () => {
    const fetchImpl = vi.fn(async (input: URL | RequestInfo) => {
      const url = String(input);
      if (url.includes('/v1/resolve/')) return ok({ didDocument: { id: 'did:sethu:ok' }, didResolutionMetadata: {} });
      if (url.includes('/v1/schemas/')) return ok({ status: 'active' });
      if (url.includes('/v1/issuers/')) return ok({ status: 'Approved' });
      return ok({});
    }) as unknown as typeof fetch;
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: 'test', fetchImpl, now: () => 1000 });
    const report = await runPreflight(client, parseIdentityConfig(manifest), new Date('2026-12-04T00:00:00Z'));
    expect(report.ready).toBe(true);
    expect(report.checks).toHaveLength(39);
    expect(fetchImpl).toHaveBeenCalledTimes(38); // DID resolutions are public; 10 schema + 10 issuer reads plus 18 DIDs.
  });

  it('aborts immediately on HTTP 401', async () => {
    const fetchImpl = vi.fn(async () => new Response('{}', { status: 401 }));
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: 'test', fetchImpl: fetchImpl as unknown as typeof fetch, now: () => 1000 });
    await expect(runPreflight(client, parseIdentityConfig(manifest))).rejects.toBeInstanceOf(SethuUnauthorizedError);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});
