import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { evaluateBSD, evaluateKinship, evaluateForm8Integrity, evaluateLabAttestation, evaluateDiscard, evaluatePledgeStatus, chooseDeterministicAllocation, createCustodyEvent, verifyCustodyChain } from './scenario-rules.js';
const doc=(s:string)=>Buffer.from(s);
const hash=(b:Buffer)=>createHash('sha256').update(Buffer.from('avyav:v1:doc|')).update(b).digest('hex');
describe('scenario-specific fraud controls',()=>{
  it('requires four BSD signers, six hours and matching Form 10',()=>{const bytes=doc('form10');const r=evaluateBSD({boardSignerRefs:['a','b','c','d'],exam1At:'2026-12-04T09:10:00Z',exam2At:'2026-12-04T15:20:00Z',certifiedAt:'2026-12-04T15:30:00Z',form10Bytes:bytes,expectedForm10Hash:hash(bytes)});expect(r.passed).toBe(true);expect(r.intervalMinutes).toBe(370);});
  it('holds invalid or mismatched kinship, but only warns on unverifiable evidence',()=>{expect(evaluateKinship({signatureValid:false,namesMatch:true,outcome:'Match',manualCrossCheckRecorded:false}).held).toBe(true);expect(evaluateKinship({signatureValid:true,namesMatch:true,outcome:'Unverifiable',manualCrossCheckRecorded:false}).held).toBe(false);});
  it('raises three alerts for a changed Form 8 working copy',()=>{const original=doc('Form8: kidney');const r=evaluateForm8Integrity(original,doc('Form8: liver'),hash(original));expect(r.matches).toBe(false);expect(r.alerts).toEqual(['Coordinator','H1Head','GV']);});
  it('requires a rostered lab signer, matching report and two doctors',()=>{expect(evaluateLabAttestation({labSignerRostered:true,reportHashMatchesVault:true,physicianSignerRefs:['d1','d2']}).valid).toBe(true);expect(evaluateLabAttestation({labSignerRostered:true,reportHashMatchesVault:true,physicianSignerRefs:['d1']}).valid).toBe(false);});
  it('blocks single-doctor discard',()=>{expect(evaluateDiscard(['d1'],'a'.repeat(64)).allowed).toBe(false);expect(evaluateDiscard(['d1','d2'],'a'.repeat(64)).allowed).toBe(true);});
  it('blocks allocation when pledge is not active and deterministically selects the best eligible rank',()=>{expect(evaluatePledgeStatus('revoked').result).toBe('fail');expect(chooseDeterministicAllocation([{candidateRef:'b',rank:2,eligible:true},{candidateRef:'a',rank:1,eligible:true},{candidateRef:'c',rank:0,eligible:false}])?.candidateRef).toBe('a');});
  it('detects custody chain edits at the exact sequence',()=>{const a=createCustodyEvent(null,'organ-1','Harvested');const b=createCustodyEvent(a,'organ-1','InTransit');expect(verifyCustodyChain([a,b]).valid).toBe(true);expect(verifyCustodyChain([a,{...b,organRef:'organ-2'}]).brokenSeq).toBe(2);});
});
