import { describe, expect, it } from 'vitest';
import { createRedactor } from './redact.js';
describe('createRedactor', () => {
  it('masks configured secrets and SETHU-shaped tokens', () => {
    const redact = createRedactor(['super-secret']);
    expect(redact('key=super-secret token=' + 'sk_sethu_' + 'abc123')).toBe('key=[REDACTED] token=[REDACTED]');
  });
});
