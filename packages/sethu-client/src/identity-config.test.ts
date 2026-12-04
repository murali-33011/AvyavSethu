import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseIdentityConfig } from './preflight.js';

const config = parseIdentityConfig(JSON.parse(readFileSync(fileURLToPath(new URL('../../../config/sethu.ids.json', import.meta.url)), 'utf8')));

describe('production identity manifest', () => {
  it('contains the 15 original actors plus five additional SETHU holders', () => {
    expect(Object.keys(config.dids)).toHaveLength(20);
    expect(Object.values(config.dids).map((entry) => entry.did)).toHaveLength(20);
    expect(new Set(Object.values(config.dids).map((entry) => entry.did)).size).toBe(20);
  });
  it('includes the five added holder DIDs without granting issuer permissions', () => {
    for (const id of ['NOTTO_Holder1','GovVerifier_Holder2','HospitalH1_Holder3','HospitalH2_Holder4','WitnessAuditor_Holder5']) {
      expect(config.dids[id]?.role).toBe('holder');
      expect(config.dids[id]?.subjectType).toBe('Organization');
    }
    expect(config.issuerApprovals.some((entry) => ['NOTTO_Holder1','GovVerifier_Holder2','HospitalH1_Holder3','HospitalH2_Holder4','WitnessAuditor_Holder5'].includes(entry.issuer))).toBe(false);
  });
  it('maps the five issuer slots to the ten existing schema requests', () => {
    expect(config.issuerApprovals).toHaveLength(10);
    expect(config.issuerApprovals.map((entry) => entry.schema).sort()).toEqual(['S1','S2','S3','S4','S5','S6','S7','S8','S9','S10'].sort());
    expect(config.dids.D6?.did).toBe('did:sethu:bde01df17859cd82628ccba4d0104262');
    expect(config.issuerApprovals.every((entry) => entry.status === 'Approved')).toBe(true);
  });
});
