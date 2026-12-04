import { createHash, createHmac, randomBytes, timingSafeEqual, sign, verify, type KeyLike } from 'node:crypto';
import { canonicalJson } from './canonical.js';

export interface SaltedDigest {
  algorithm: 'SHA-256';
  domain: string;
  digestHex: string;
  saltBase64url: string;
  canonicalBytesBase64: string;
}

function sha256(bytes: Uint8Array | string): Buffer {
  return createHash('sha256').update(bytes).digest();
}

/**
 * Hash a canonical record with a fresh per-record salt.
 * The salt must be stored with the off-chain vault record, never in a SETHU claim.
 */
export function digestRecord(type: string, record: unknown, salt = randomBytes(32)): SaltedDigest {
  if (!/^[a-z][a-z0-9-]{0,63}$/.test(type)) throw new TypeError('Invalid record type for domain separation.');
  if (salt.byteLength < 32) throw new TypeError('Record salt must contain at least 256 bits.');
  const canonicalBytes = Buffer.from(canonicalJson(record), 'utf8');
  const domain = `avyav:v1:${type}|`;
  const digestHex = sha256(Buffer.concat([Buffer.from(domain, 'utf8'), salt, canonicalBytes])).toString('hex');
  return {
    algorithm: 'SHA-256', domain, digestHex,
    saltBase64url: Buffer.from(salt).toString('base64url'),
    canonicalBytesBase64: canonicalBytes.toString('base64')
  };
}

export function verifyRecordDigest(type: string, record: unknown, saltBase64url: string, expectedHex: string): boolean {
  const salt = Buffer.from(saltBase64url, 'base64url');
  const actual = Buffer.from(digestRecord(type, record, salt).digestHex, 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.byteLength === expected.byteLength && timingSafeEqual(actual, expected);
}

/** Document bytes use the exact unsalted formula required by the master prompt. */
export function digestDocument(bytes: Uint8Array): string {
  return sha256(Buffer.concat([Buffer.from('avyav:v1:doc|', 'utf8'), Buffer.from(bytes)])).toString('hex');
}

export function pledgePseudonym(pledgeReference: string, key: Uint8Array): string {
  if (key.byteLength < 32) throw new TypeError('Pledge pseudonym key must contain at least 256 bits.');
  return createHmac('sha256', key).update('avyav:v1:pledge|', 'utf8').update(pledgeReference, 'utf8').digest('hex');
}

export function signCanonicalJson(value: unknown, privateKey: KeyLike): string {
  return sign(null, Buffer.from(canonicalJson(value), 'utf8'), privateKey).toString('base64url');
}

export function verifyCanonicalJson(value: unknown, signatureBase64url: string, publicKey: KeyLike): boolean {
  try {
    return verify(null, Buffer.from(canonicalJson(value), 'utf8'), publicKey, Buffer.from(signatureBase64url, 'base64url'));
  } catch {
    return false;
  }
}
