import { createHash } from 'node:crypto';

export interface RuleCheck { source:'AVYAV'; code:string; result:'pass'|'fail'|'warn'; reason:string }
export interface BSDInput { boardSignerRefs:string[]; exam1At:string; exam2At:string; certifiedAt:string; form10Bytes:Uint8Array; expectedForm10Hash:string }
export function evaluateBSD(input:BSDInput): { passed:boolean; checks:RuleCheck[]; intervalMinutes:number|null } {
  const distinct = new Set(input.boardSignerRefs).size;
  const t1=Date.parse(input.exam1At), t2=Date.parse(input.exam2At), tc=Date.parse(input.certifiedAt);
  const interval = Number.isFinite(t1)&&Number.isFinite(t2)?Math.round((t2-t1)/60000):null;
  const timing = interval !== null && interval >= 360 && t2 > t1 && Number.isFinite(tc) && tc >= t2;
  const actualHash=createHash('sha256').update(Buffer.from('avyav:v1:doc|')).update(input.form10Bytes).digest('hex');
  const checks:RuleCheck[]=[
    {source:'AVYAV',code:'BSD_BOARD_OF_FOUR',result:distinct===4?'pass':'fail',reason:`${distinct} distinct board signers recorded; exactly four are required`},
    {source:'AVYAV',code:'BSD_EXAM_INTERVAL',result:timing?'pass':'fail',reason:timing?`Exam interval ${interval} minutes; certification follows the second examination`:'Two ordered examinations at least six hours apart and certification after exam two are required'},
    {source:'AVYAV',code:'FORM10_HASH',result:actualHash===input.expectedForm10Hash?'pass':'fail',reason:actualHash===input.expectedForm10Hash?'Form 10 bytes match the committed document hash':'Form 10 document hash mismatch'}
  ];
  return {passed:checks.every(c=>c.result==='pass'),checks,intervalMinutes:interval};
}

export interface KinshipInput { signatureValid:boolean; namesMatch:boolean; outcome:'Match'|'Mismatch'|'Unverifiable'; manualCrossCheckRecorded:boolean }
export function evaluateKinship(input:KinshipInput): {held:boolean;checks:RuleCheck[]} {
  const checks:RuleCheck[]=[];
  if (!input.signatureValid) checks.push({source:'AVYAV',code:'KINSHIP_SIGNATURE',result:'fail',reason:'Registry signature is invalid or absent'});
  else checks.push({source:'AVYAV',code:'KINSHIP_SIGNATURE',result:'pass',reason:'Registry signature verifies against the trusted key'});
  if (!input.namesMatch || input.outcome==='Mismatch') checks.push({source:'AVYAV',code:'KINSHIP_NAMES',result:'fail',reason:'Evidence names do not match the case patient'});
  else checks.push({source:'AVYAV',code:'KINSHIP_NAMES',result:'pass',reason:'Evidence names match the case patient'});
  if (input.outcome==='Unverifiable') checks.push({source:'AVYAV',code:'KINSHIP_MANUAL_CROSSCHECK',result:input.manualCrossCheckRecorded?'pass':'warn',reason:input.manualCrossCheckRecorded?'Coordinator recorded a manual cross-check':'Unverifiable evidence requires coordinator manual cross-check; it does not automatically hold the case'});
  return {held:checks.some(c=>c.result==='fail'),checks};
}

export function evaluateForm8Integrity(originalBytes:Uint8Array, workingCopyBytes:Uint8Array, committedHash:string): {matches:boolean;checks:RuleCheck[];alerts:string[]} {
  const hash=(bytes:Uint8Array)=>createHash('sha256').update(Buffer.from('avyav:v1:doc|')).update(bytes).digest('hex');
  const originalMatches=hash(originalBytes)===committedHash;
  const workingMatches=hash(workingCopyBytes)===committedHash;
  const matches=originalMatches&&workingMatches;
  return {matches,checks:[
    {source:'AVYAV',code:'FORM8_ORIGINAL_HASH',result:originalMatches?'pass':'fail',reason:originalMatches?'Original Form 8 matches the committed hash':'Original Form 8 does not match the committed hash'},
    {source:'AVYAV',code:'FORM8_WORKING_COPY_HASH',result:workingMatches?'pass':'fail',reason:workingMatches?'Working copy matches the committed hash':'Working copy was altered after commitment'}
  ],alerts:matches?[]:['Coordinator','H1Head','GV']};
}

export interface LabAttestationInput { labSignerRostered:boolean; reportHashMatchesVault:boolean; physicianSignerRefs:string[] }
export function evaluateLabAttestation(input:LabAttestationInput): {valid:boolean;checks:RuleCheck[]} {
  const doctors=new Set(input.physicianSignerRefs).size;
  const checks:RuleCheck[]=[
    {source:'AVYAV',code:'LAB_SIGNER_ROSTER',result:input.labSignerRostered?'pass':'fail',reason:input.labSignerRostered?'Lab signer is in the authorised roster':'Lab signer is not in the authorised roster'},
    {source:'AVYAV',code:'LAB_REPORT_HASH',result:input.reportHashMatchesVault?'pass':'fail',reason:input.reportHashMatchesVault?'Lab report digest matches the vault':'Lab report digest differs from the vault'},
    {source:'AVYAV',code:'DETERMINATION_TWO_PHYSICIANS',result:doctors>=2?'pass':'fail',reason:`${doctors} distinct physician signatures; two are required`}
  ];
  return {valid:checks.every(c=>c.result==='pass'),checks};
}
export function evaluateDiscard(doctorSignerRefs:string[], pathologyReportHash:string|null): {allowed:boolean;checks:RuleCheck[]} {
  const count=new Set(doctorSignerRefs).size;
  const hashValid=!!pathologyReportHash&&/^[a-f0-9]{64}$/.test(pathologyReportHash);
  const checks:RuleCheck[]=[
    {source:'AVYAV',code:'DISCARD_TWO_DOCTORS',result:count>=2?'pass':'fail',reason:`${count} distinct doctor signatures; two are required`},
    {source:'AVYAV',code:'DISCARD_PATHOLOGY_HASH',result:hashValid?'pass':'fail',reason:hashValid?'Pathology report hash is present':'A pathology report hash is required'}
  ];
  return {allowed:checks.every(c=>c.result==='pass'),checks};
}

export function evaluatePledgeStatus(status:'valid'|'suspended'|'revoked'|'expired'):RuleCheck {
  const active=status==='valid';
  return {source:'AVYAV',code:'PLEDGE_ACTIVE',result:active?'pass':'fail',reason:active?'Pledge is active':`Pledge status is ${status}; allocation and gate progression are blocked`};
}
export interface RankedAllocationCandidate { candidateRef:string; rank:number; eligible:boolean; withdrawn?:boolean }
export function chooseDeterministicAllocation(candidates:readonly RankedAllocationCandidate[]):RankedAllocationCandidate|null {
  const seen=new Set<string>();
  for(const c of candidates){if(!c.candidateRef||!Number.isFinite(c.rank)||seen.has(c.candidateRef))throw new TypeError('Allocation candidates must have unique references and finite ranks');seen.add(c.candidateRef);}
  return [...candidates].filter(c=>c.eligible&&!c.withdrawn).sort((a,b)=>a.rank-b.rank||a.candidateRef.localeCompare(b.candidateRef))[0]??null;
}
export interface CustodyEvent { seq:number; organRef:string; state:'Harvested'|'InTransit'|'Implanted'|'Discarded'; previousHash:string|null; eventHash:string }
export function createCustodyEvent(previous:CustodyEvent|null,organRef:string,state:CustodyEvent['state']):CustodyEvent {
  const seq=(previous?.seq??0)+1;const previousHash=previous?.eventHash??null;
  const eventHash=createHash('sha256').update('avyav:v1:custody|').update(canonicalCustody({seq,organRef,state,previousHash})).digest('hex');
  return {seq,organRef,state,previousHash,eventHash};
}
export function verifyCustodyChain(events:readonly CustodyEvent[]):{valid:boolean;brokenSeq:number|null} {
  let previous:string|null=null;
  for(let i=0;i<events.length;i++){
    const e=events[i]!;
    const expected: string=createHash('sha256').update('avyav:v1:custody|').update(canonicalCustody({seq:e.seq,organRef:e.organRef,state:e.state,previousHash:previous})).digest('hex');
    if(e.seq!==i+1||e.previousHash!==previous||e.eventHash!==expected)return{valid:false,brokenSeq:e.seq};
    previous=e.eventHash;
  }
  return{valid:true,brokenSeq:null};
}
function canonicalCustody(value:unknown):string { return JSON.stringify(value,Object.keys(value as object).sort()); }
