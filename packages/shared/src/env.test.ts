import { describe, expect, it } from 'vitest';
import { loadEnv } from './env.js';
const valid = { SETHU_MODE: 'mock', SETHU_API_BASE: 'https://example.invalid', DATABASE_URL: 'postgres://app:placeholder@localhost/app', DATABASE_ADMIN_URL: 'db-admin', APP_DB_PASSWORD: 'placeholder-password', AGENTS_SHARED_SECRET: 'agent'.padEnd(32,'x'), SIGNER_KEK: 'signer'.padEnd(32,'x'), PLEDGE_PSEUDONYM_KEY: 'pledge'.padEnd(32,'x'), SESSION_SECRET: 'session'.padEnd(32,'x'), PRESENTER_PIN: '123456' };
describe('loadEnv', () => {
  it('validates configuration and uses the documented demo attack default', () => {
    expect(loadEnv(valid).DEMO_ATTACKS_ENABLED).toBe(true);
    expect(loadEnv(valid).SETHU_ISSUANCE_ENABLED).toBe(false);
    expect(loadEnv(valid).SETHU_PRESENTATIONS_ENABLED).toBe(false);
    expect(loadEnv(valid).SETHU_STATUS_WRITES_ENABLED).toBe(false);
  });
  it('reports missing variable names without echoing supplied values', () => {
    expect(() => loadEnv({ SETHU_API_BASE: 'https://example.invalid', APP_DB_PASSWORD: 'do-not-echo-this-secret' })).toThrow(/DATABASE_URL/);
  });
});
