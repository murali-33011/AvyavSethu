import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

export interface EncryptedVaultObject { algorithm: 'AES-256-GCM'; nonce: string; authTag: string; ciphertext: string }
function keyBytes(key: Uint8Array): Buffer {
  if (key.byteLength !== 32) throw new TypeError('Vault KEK must be exactly 32 bytes');
  return Buffer.from(key);
}
export function encryptVaultObject(plaintext: Uint8Array, key: Uint8Array, aad: string): EncryptedVaultObject {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', keyBytes(key), nonce);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { algorithm: 'AES-256-GCM', nonce: nonce.toString('base64url'), authTag: cipher.getAuthTag().toString('base64url'), ciphertext: ciphertext.toString('base64') };
}
export function decryptVaultObject(value: EncryptedVaultObject, key: Uint8Array, aad: string): Buffer {
  if (value.algorithm !== 'AES-256-GCM') throw new TypeError('Unsupported vault algorithm');
  const decipher = createDecipheriv('aes-256-gcm', keyBytes(key), Buffer.from(value.nonce, 'base64url'));
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(Buffer.from(value.authTag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(value.ciphertext, 'base64')), decipher.final()]);
}
