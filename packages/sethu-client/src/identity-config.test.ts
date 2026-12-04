import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseIdentityConfig } from './preflight.js';

const config = parseIdentityConfig(JSON.parse(readFileSync(fileURLToPath(new URL('../../../config/sethu.ids.json', import.meta.url)), 'utf8')));

describe('production identity manifest', () => {
  it('contains exactly the supplied D1-D15 production actors', () => {
    expect(Object.keys(config.dids)).toHaveLength(15);
    expect(Object.values(config.dids).map((entry) => entry.did)).toHaveLength(15);
    expect(new Set(Object.values(config.dids).map((entry) => entry.did)).size).toBe(15);
  });
  it('maps the five issuer slots to the ten existing schema requests', () => {
    expect(config.issuerApprovals).toHaveLength(10);
    expect(config.issuerApprovals.map((entry) => entry.schema).sort()).toEqual(['S1','S2','S3','S4','S5','S6','S7','S8','S9','S10'].sort());
    expect(config.dids.D6?.did).toBe('did:sethu:bde01df17859cd82628ccba4d0104262');
    expect(config.issuerApprovals.every((entry) => entry.status === 'Approved')).toBe(true);
  });
});
