import { describe, expect, it } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';
import { digestDocument, digestRecord, pledgePseudonym, verifyCanonicalJson, verifyRecordDigest, signCanonicalJson } from './crypto.js';

describe('cryptographic commitments', () => {
  it('canonicalises object key order and binds the record type and random salt', () => {
    const salt = Buffer.alloc(32, 7);
    const a = digestRecord('form8', { b: 2, a: 1 }, salt);
    const b = digestRecord('form8', { a: 1, b: 2 }, salt);
    const otherType = digestRecord('form10', { a: 1, b: 2 }, salt);
    expect(a.digestHex).toBe(b.digestHex);
    expect(a.digestHex).not.toBe(otherType.digestHex);
    expect(verifyRecordDigest('form8', { a: 1, b: 2 }, a.saltBase64url, a.digestHex)).toBe(true);
    expect(verifyRecordDigest('form8', { a: 1, b: 3 }, a.saltBase64url, a.digestHex)).toBe(false);
  });

  it('uses a fresh 256-bit salt by default', () => {
    const a = digestRecord('consent', { consent: true });
    const b = digestRecord('consent', { consent: true });
    expect(a.saltBase64url).not.toBe(b.saltBase64url);
    expect(a.digestHex).not.toBe(b.digestHex);
  });

  it('hashes document bytes with the specified document domain', () => {
    expect(digestDocument(Buffer.from('synthetic document'))).toMatch(/^[a-f0-9]{64}$/);
    expect(digestDocument(Buffer.from('synthetic document'))).toBe(digestDocument(Buffer.from('synthetic document')));
  });

  it('creates keyed pledge pseudonyms rather than unsalted hashes', () => {
    const key = Buffer.alloc(32, 9);
    expect(pledgePseudonym('pledge-1', key)).toBe(pledgePseudonym('pledge-1', key));
    expect(pledgePseudonym('pledge-1', key)).not.toBe(pledgePseudonym('pledge-2', key));
  });

  it('signs canonical JSON with Ed25519', () => {
    const pair = generateKeyPairSync('ed25519');
    const value = { caseRef: 'synthetic-case', decision: 'Granted' };
    const signature = signCanonicalJson(value, pair.privateKey);
    expect(verifyCanonicalJson(value, signature, pair.publicKey)).toBe(true);
    expect(verifyCanonicalJson({ ...value, decision: 'Withheld' }, signature, pair.publicKey)).toBe(false);
  });
});
