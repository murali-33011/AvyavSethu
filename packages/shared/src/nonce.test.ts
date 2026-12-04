import { describe, expect, it } from 'vitest';
import { consumeNonce, createNonce } from './nonce.js';
describe('one-time presentation nonces',()=>{
  it('binds nonce to audience and expires it',()=>{const n=createNonce('avyav-verifier-service',120,1000);expect(consumeNonce(n,n.value,n.audience,2000).usedAt).toBe(2000);expect(()=>consumeNonce(n,n.value,'other',2000)).toThrow();expect(()=>consumeNonce(n,n.value,n.audience,121001)).toThrow();});
  it('rejects invalid TTLs',()=>expect(()=>createNonce('avyav-verifier-service',1)).toThrow());
});
