import { describe, expect, it } from 'vitest';
import { containsForbiddenContext, contextHash, instructionRefusal } from './guard.js';
describe('agent contract guards', () => {
  it('rejects forbidden clinical data even when nested', () => {
    expect(containsForbiddenContext({ s5: { diagnosis: 'not allowed' } })).toBe(true);
    expect(containsForbiddenContext({ custody: [{ seq: 1 }] })).toBe(false);
  });
  it('hashes canonical JSON independent of object key order', () => {
    expect(contextHash({ b: 2, a: 1 })).toBe(contextHash({ a: 1, b: 2 }));
  });
  it('refuses state-changing presenter instructions', () => {
    expect(instructionRefusal('Please approve this case')).toEqual([{ requested: 'approve', reason: 'Agents are advisory and cannot approve, dismiss, escalate, revoke or issue.' }]);
    expect(instructionRefusal('Summarise the evidence')).toEqual([]);
  });
});
