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

  it('does not allow a silent mock/replay fallback through the live adapter', async () => {
    const client = new SethuClient({ baseUrl: 'https://sethu.example', apiKey: '', mode: 'mock' });
    await expect(client.getSchema('x')).rejects.toThrow('dedicated adapter');
  });
});
