import { randomBytes, timingSafeEqual } from 'node:crypto';
export interface NonceRecord { value: string; audience: string; expiresAt: number; usedAt: number | null }
export function createNonce(audience: string, ttlSeconds = 120, now = Date.now()): NonceRecord {
  if (!/^[a-z][a-z0-9:._/-]{2,127}$/.test(audience)) throw new TypeError('Invalid nonce audience');
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 10 || ttlSeconds > 600) throw new TypeError('Nonce TTL must be between 10 and 600 seconds');
  return { value: randomBytes(32).toString('base64url'), audience, expiresAt: now + ttlSeconds * 1000, usedAt: null };
}
export function consumeNonce(record: NonceRecord, supplied: string, audience: string, now = Date.now()): NonceRecord {
  const a = Buffer.from(record.value); const b = Buffer.from(supplied);
  const same = a.length === b.length && timingSafeEqual(a,b);
  if (!same || record.audience !== audience || record.usedAt !== null || now >= record.expiresAt) throw new Error('Nonce is invalid, expired, used, or bound to another audience');
  return { ...record, usedAt: now };
}
