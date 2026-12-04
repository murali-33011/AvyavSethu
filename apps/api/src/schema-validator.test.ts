import { describe, expect, it } from 'vitest';
import { validateClaims } from './schema-validator.js';
describe('registered SETHU schema validation',()=>{
  it('accepts valid S1 claims and rejects unknown properties',async()=>{
    const valid=await validateClaims('pledge.v1',{pledgeRef:'pseudo-1',organsPledged:'kidney',isAdult:true,pledgeTimestamp:'2026-12-04T09:10:00Z'});
    expect(valid.valid).toBe(true);
    const invalid=await validateClaims('pledge.v1',{pledgeRef:'pseudo-1',organsPledged:'kidney',isAdult:true,pledgeTimestamp:'2026-12-04T09:10:00Z',diagnosis:'must-not-appear'});
    expect(invalid.valid).toBe(false);
  });
  it('preserves the exact registered OrganPassport claim name',async()=>{
    const base={caseRef:'case-1',organId:'o1',organType:'Kidney',destinationDid:'did:sethu:target',preservationLimits:'cold',validUntil:'2026-12-05T00:00:00Z',authorisationRef:'s6',allocationRef:'s8',custodyLogHead:'a'.repeat(64)};
    expect((await validateClaims('organ-passport.v1',{...base,retrievingSurgeonRefretrievingSurgeonRef:'surgeon'})).valid).toBe(true);
    expect((await validateClaims('organ-passport.v1',{...base,retrievingSurgeonRef:'surgeon'})).valid).toBe(false);
  });
  it('rejects unknown schema IDs',async()=>expect((await validateClaims('not-registered',{})).valid).toBe(false));
});
