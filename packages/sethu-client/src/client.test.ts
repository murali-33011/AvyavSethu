import { describe, expect, it, vi } from 'vitest';
import { SethuClient, SethuKeyPausedError, SethuRateLimitError, SethuUnauthorizedError } from './client.js';

function response(status: number, body: unknown = {}, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

describe('SETHU live client safety', () => {
  it('sends the API key only as a bearer authorization header', async () => {
    const onCall = vi.fn();
    const fetchImpl = vi.fn(async (_url: URL | RequestInfo, init?: RequestInit) => {
      expect(new Headers(init?.headers).get('authorization')).toBe('Bearer test-secret');
      return response(200, { status: 'active' });
    }) as unknown as typeof fetch;
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: 'test-secret', fetchImpl, onCall, now: () => 1000 });
    const result = await client.getSchema('schema-one');
    expect(result.data.status).toBe('active');
    expect(onCall.mock.calls[0]?.[0]).not.toHaveProperty('authorization');
    expect(JSON.stringify(onCall.mock.calls[0]?.[0])).not.toContain('test-secret');
  });

  it('stops on 401 without exposing response content', async () => {
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: 'test-secret', fetchImpl: async () => response(401, { secret: 'do-not-surface' }), now: () => 1000 });
    await expect(client.getSchema('x')).rejects.toBeInstanceOf(SethuUnauthorizedError);
  });

  it('opens the circuit on KEY_PAUSED', async () => {
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: 'test-secret', fetchImpl: async () => response(403, { error: { code: 'KEY_PAUSED' } }), now: () => 1000 });
    await expect(client.getSchema('x')).rejects.toBeInstanceOf(SethuKeyPausedError);
    expect(client.isPaused).toBe(true);
    await expect(client.getSchema('x')).rejects.toBeInstanceOf(SethuKeyPausedError);
  });

  it('honours Retry-After by returning a typed rate-limit error without retrying', async () => {
    const fetchImpl = vi.fn(async () => response(429, {}, { 'Retry-After': '7' }));
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: 'test-secret', fetchImpl: fetchImpl as unknown as typeof fetch, now: () => 1000 });
    await expect(client.getSchema('x')).rejects.toMatchObject({ retryAfterSeconds: 7 });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it('uses the documented credential read-back and authoritative status endpoints', async () => {
    const calls: string[] = [];
    const fetchImpl = vi.fn(async (url: URL | RequestInfo) => {
      calls.push(String(url));
      if (String(url).endsWith('/v1/credentials/urn%3Auuid%3Atest')) return response(200, { credential_id:'urn:uuid:test', format:'vc+sd-jwt', issuer_did:'did:sethu:issuer', holder_did:'did:sethu:holder', schema_id:'pledge.v1', credential:'compact', status:{revocation:null,suspension:null}, created_at:1 });
      return response(200, { revoked:false, suspended:false });
    }) as unknown as typeof fetch;
    const client = new SethuClient({baseUrl:'https://sethu.example',apiKey:'test-secret',fetchImpl,now:()=>1000});
    const stored = await client.getCredential('urn:uuid:test');
    const status = await client.getCredentialStatus('urn:uuid:test');
    expect(stored.data.credential_id).toBe('urn:uuid:test');
    expect(status.data).toEqual({revoked:false,suspended:false});
    expect(calls).toHaveLength(2);
    expect(calls[1]).toContain('/status');
  });

  it('does not allow a silent mock/replay fallback through the live adapter', async () => {
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: '', mode: 'mock' });
    await expect(client.getSchema('x')).rejects.toThrow('dedicated adapter');
  });
});
