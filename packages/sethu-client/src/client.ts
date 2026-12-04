import type { SethuCallMeta, SethuClientOptions, SethuResponse } from './types.js';

export class SethuApiError extends Error {
  constructor(public readonly status: number, public readonly code: string, message: string) {
    super(message);
    this.name = 'SethuApiError';
  }
}

export class SethuUnauthorizedError extends SethuApiError {
  constructor() { super(401, 'UNAUTHORIZED', 'SETHU returned HTTP 401. Live operations stopped.'); }
}

export class SethuKeyPausedError extends SethuApiError {
  constructor() { super(403, 'KEY_PAUSED', 'SETHU paused the team API key. Further live operations are disabled.'); }
}

export class SethuRateLimitError extends SethuApiError {
  constructor(public readonly retryAfterSeconds: number) {
    super(429, 'RATE_LIMITED', `SETHU rate limit reached. Retry after ${retryAfterSeconds} seconds.`);
  }
}

const safePath = (path: string) => path.replace(/[\r\n]/g, '').slice(0, 240);

export class SethuClient {
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;
  private paused = false;
  private tokens = 50;
  private lastRefillAt: number;
  private blockedUntil = 0;
  private readonly now: () => number;

  constructor(private readonly options: SethuClientOptions) {
    this.baseUrl = new URL(options.baseUrl);
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? Date.now;
    this.lastRefillAt = this.now();
    if (this.baseUrl.protocol !== 'https:' && this.baseUrl.hostname !== 'localhost' && this.baseUrl.hostname !== '127.0.0.1') {
      throw new Error('SETHU_API_BASE must use HTTPS outside localhost.');
    }
    if (!options.apiKey && (options.mode ?? 'live') === 'live') throw new Error('SETHU_API_KEY is required for live mode.');
  }

  get mode() { return this.options.mode ?? 'live'; }
  get isPaused() { return this.paused; }

  private async pace() {
    const initialNow = this.now();
    if (this.blockedUntil > initialNow) await new Promise((resolve) => setTimeout(resolve, this.blockedUntil - initialNow));
    const now = this.now();
    this.tokens = Math.min(50, this.tokens + Math.max(0, now - this.lastRefillAt) / 1200);
    this.lastRefillAt = now;
    if (this.tokens < 1) {
      const wait = Math.ceil((1 - this.tokens) * 1200);
      await new Promise((resolve) => setTimeout(resolve, wait));
      const afterWait = this.now();
      this.tokens = Math.min(50, this.tokens + Math.max(wait, afterWait - this.lastRefillAt) / 1200);
      this.lastRefillAt = afterWait;
    }
    this.tokens -= 1; // Token bucket: burst of 50, then refill at ~50 requests/minute.
  }

  async request<T>(method: string, path: string, body?: unknown, authenticated = true): Promise<SethuResponse<T>> {
    if (this.mode !== 'live') throw new Error(`SETHU mode ${this.mode} requires its dedicated adapter; no live fallback is permitted.`);
    if (this.paused) throw new SethuKeyPausedError();
    if (!path.startsWith('/')) throw new Error('SETHU path must be absolute.');
    await this.pace();
    const started = this.now();
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (authenticated) headers.Authorization = `Bearer ${this.options.apiKey}`;
    let response: Response;
    try {
      response = await this.fetchImpl(new URL(path, this.baseUrl), {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        redirect: 'error',
        signal: AbortSignal.timeout(10_000)
      });
    } catch (error) {
      throw new Error(`SETHU network request failed (${error instanceof Error ? error.name : 'unknown'}).`);
    }
    const latencyMs = Math.max(0, this.now() - started);
    const remainingHeader = response.headers.get('X-RateLimit-Remaining');
    const call: SethuCallMeta = {
      method: method.toUpperCase(), path: safePath(path), status: response.status, latencyMs,
      ...(remainingHeader && Number.isFinite(Number(remainingHeader)) ? { rateLimitRemaining: Number(remainingHeader) } : {})
    };
    this.options.onCall?.(call);

    if (response.status === 401) throw new SethuUnauthorizedError();
    if (response.status === 403) {
      const clone = response.clone();
      const payload = await clone.json().catch(() => null) as { error?: { code?: string } } | null;
      if (payload?.error?.code === 'KEY_PAUSED') { this.paused = true; throw new SethuKeyPausedError(); }
    }
    if (response.status === 429) {
      const seconds = Math.max(1, Number(response.headers.get('Retry-After') ?? '1') || 1);
      this.blockedUntil = Math.max(this.blockedUntil, this.now() + seconds * 1000);
      throw new SethuRateLimitError(seconds);
    }
    const text = await response.text();
    let data: unknown = null;
    if (text) {
      try { data = JSON.parse(text); }
      catch { throw new SethuApiError(response.status, 'INVALID_RESPONSE', 'SETHU returned a non-JSON response.'); }
    }
    if (!response.ok) {
      const payload = data as { error?: { code?: string } } | null;
      const candidate = payload?.error?.code ?? 'HTTP_ERROR';
      const code = /^[A-Z0-9_]{1,64}$/.test(candidate) ? candidate : 'HTTP_ERROR';
      // Do not surface remote error text: platforms can echo submitted claims or other sensitive input.
      throw new SethuApiError(response.status, code, `SETHU request failed with HTTP ${response.status} (${code}).`);
    }
    return { data: data as T, call };
  }

  resolveDid(did: string) { return this.request<unknown>('GET', `/v1/resolve/${encodeURIComponent(did)}`, undefined, false); }
  getSchema(schemaId: string) { return this.request<Record<string, unknown>>('GET', `/v1/schemas/${encodeURIComponent(schemaId)}`); }
  getIssuer(issuerDid: string, schemaId: string) {
    return this.request<Record<string, unknown>>('GET', `/v1/issuers/${encodeURIComponent(issuerDid)}/schemas/${encodeURIComponent(schemaId)}`);
  }
  verify(credential: string, nonce?: string, audience?: string) {
    return this.request<Record<string, unknown>>('POST', '/v1/verify', {
      credential,
      ...(nonce === undefined ? {} : { nonce }),
      ...(audience === undefined ? {} : { audience })
    }, false);
  }
  issueCredential(input: { issuer_did: string; schema_id: string; holder_did: string; claims: Record<string, unknown>; valid_until?: string }) {
    return this.request<{ credential_id: string; credential: string; format?: string }>('POST', '/v1/credentials', input);
  }
  getCredential(credentialId: string) {
    return this.request<{ credential_id: string; format: string; issuer_did: string; holder_did: string; schema_id: string; credential: string; status: { revocation: unknown; suspension: unknown }; created_at: number }>('GET', `/v1/credentials/${encodeURIComponent(credentialId)}`);
  }
  getCredentialStatus(credentialId: string) {
    return this.request<{ revoked: boolean; suspended: boolean }>('GET', `/v1/credentials/${encodeURIComponent(credentialId)}/status`);
  }
  createPresentation(input: { credential_id: string; holder_did: string; disclose: string[]; nonce: string; audience: string }) {
    return this.request<{ presentation: string; format: 'vc+sd-jwt' | 'vp+jwt' }>('POST', '/v1/presentations', input);
  }
  revoke(credentialId: string) { return this.request<unknown>('POST', `/v1/credentials/${encodeURIComponent(credentialId)}/revoke`); }
  suspend(credentialId: string) { return this.request<unknown>('POST', `/v1/credentials/${encodeURIComponent(credentialId)}/suspend`); }
  reinstate(credentialId: string) { return this.request<unknown>('POST', `/v1/credentials/${encodeURIComponent(credentialId)}/reinstate`); }
}
