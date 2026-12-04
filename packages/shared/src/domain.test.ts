import { describe, expect, it } from 'vitest';
import { appendLedgerEntry, evaluateTransition, merkleRoot, verifyLedger } from './domain.js';
import { decryptVaultObject, encryptVaultObject } from './vault.js';

describe('deterministic case rules', () => {
  it('rejects consent dated before BSD', () => {
    const result = evaluateTransition({ from: 'BSDCertified', to: 'ConsentRecorded', bsdCertifiedAt: '2026-01-02T10:00:00Z', consentAt: '2026-01-02T09:00:00Z' });
    expect(result.allowed).toBe(false); expect(result.nextState).toBe('Held');
  });
  it('requires four distinct board signers and all gate checks', () => {
    const result = evaluateTransition({ from: 'ConsentRecorded', to: 'GateGranted', boardSigners: ['a', 'b', 'c', 'c'], gateChecks: true });
    expect(result.allowed).toBe(false);
  });
  it('blocks withdrawal at the gate', () => {
    expect(evaluateTransition({ from: 'ConsentRecorded', to: 'GateGranted', boardSigners: ['a','b','c','d'], gateChecks: true, withdrawal: true }).allowed).toBe(false);
  });
});
describe('tamper-evident structures', () => {
  it('detects a modified ledger entry', () => {
    const a = appendLedgerEntry(null, { type: 'case.created', payloadHash: 'a'.repeat(64), actor: 'Coordinator' });
    const b = appendLedgerEntry(a, { type: 'case.held', payloadHash: 'b'.repeat(64), actor: 'GV' });
    expect(verifyLedger([a,b]).valid).toBe(true);
    expect(verifyLedger([a,{...b,actor:'Attacker'}]).brokenSeq).toBe(2);
  });
  it('creates deterministic Merkle roots', () => { expect(merkleRoot(['a'.repeat(64)])).toBe(merkleRoot(['a'.repeat(64)])); expect(merkleRoot(['a'.repeat(64)])).not.toBe(merkleRoot(['b'.repeat(64)])); });
});
describe('encrypted vault', () => {
  it('encrypts and authenticates records', () => {
    const key = Buffer.alloc(32, 7); const encrypted = encryptVaultObject(Buffer.from('synthetic patient record'), key, 'case:abc');
    expect(decryptVaultObject(encrypted, key, 'case:abc').toString()).toBe('synthetic patient record');
    expect(() => decryptVaultObject(encrypted, key, 'case:other')).toThrow();
  });
});
