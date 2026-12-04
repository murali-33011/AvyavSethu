import { describe, expect, it } from 'vitest';
import { loadEnv } from './env.js';
const valid = { SETHU_MODE: 'mock', SETHU_API_BASE: 'https://example.invalid', DATABASE_URL: 'postgres://app:placeholder@localhost/app', DATABASE_ADMIN_URL: 'db-admin', APP_DB_PASSWORD: 'placeholder-password', AGENTS_SHARED_SECRET: 'agent-test', SIGNER_KEK: 'signer-test', PLEDGE_PSEUDONYM_KEY: 'pseudo', SESSION_SECRET: 'session', PRESENTER_PIN: '123456' };
describe('loadEnv', () => {
  it('validates configuration and uses the documented demo attack default', () => {
    expect(loadEnv(valid).DEMO_ATTACKS_ENABLED).toBe(true);
  });
  it('reports missing variable names without echoing supplied values', () => {
    expect(() => loadEnv({ SETHU_API_BASE: 'https://example.invalid', APP_DB_PASSWORD: 'do-not-echo-this-secret' })).toThrow(/DATABASE_URL/);
  });
});
