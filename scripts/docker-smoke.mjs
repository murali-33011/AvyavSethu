import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

const base=process.env.API_BASE??'http://127.0.0.1:8081';
const envText=(()=>{try{return readFileSync(new URL('../.env',import.meta.url),'utf8')}catch{return ''}})();
const envPin=envText.split(/\r?\n/).map(line=>line.match(/^PRESENTER_PIN=(.*)$/)?.[1]).find(Boolean)?.replace(/^['\"]|['\"]$/g,'');
const pin=process.env.PRESENTER_PIN??envPin;
assert.ok(pin&&pin.length>=6,'PRESENTER_PIN must be set for the local smoke test');
async function call(path,{method='GET',body}={}) {
  const response=await fetch(new URL(path,base),{method,headers:{'content-type':'application/json','x-presenter-pin':pin},...(body===undefined?{}:{body:JSON.stringify(body)})});
  const data=await response.json();
  assert.ok(response.ok,`${method} ${path} returned ${response.status}: ${data.error??'request failed'}`);
  return data;
}
async function createCase(scenario,label){return call('/api/cases',{method:'POST',body:{scenario,label}});}
async function toConsent(id){
  await call(`/api/cases/${id}/transition`,{method:'POST',body:{to:'Registered',actor:'SmokeTest'}});
  await call(`/api/cases/${id}/transition`,{method:'POST',body:{to:'BSDCertified',actor:'SmokeTest'}});
  await call(`/api/cases/${id}/transition`,{method:'POST',body:{to:'ConsentRecorded',actor:'SmokeTest',bsdCertifiedAt:'2026-12-04T09:10:00.000Z',consentAt:'2026-12-04T15:20:00.000Z'}});
}
async function kinship(id,guardianDid){return call(`/api/cases/${id}/kinship`,{method:'POST',body:{guardianDid,signatureValid:true,namesMatch:true,outcome:'Match',manualCrossCheckRecorded:false,evidenceHash:'a'.repeat(64),actor:'SmokeTest'}});}
async function toGate(id){await call(`/api/cases/${id}/transition`,{method:'POST',body:{to:'GateGranted',actor:'SmokeTest',boardSigners:['board-a','board-b','board-c','board-d'],gateChecks:true,withdrawal:false}});}
const health=await call('/api/health');
assert.equal(health.mode,'live','Docker smoke expects the real SETHU adapter mode');
assert.equal(health.liveIssuanceEnabled,false,'Live issuance must remain locked in automated smoke');
assert.equal(health.liveStatusWritesEnabled,false,'Live status writes must remain locked in automated smoke');
assert.equal(health.livePresentationsEnabled,false,'Live presentation creation must remain locked in automated smoke');
const registry=await call('/api/registry');
assert.equal(registry.dids.length,15);assert.equal(registry.schemas.length,10);assert.equal(registry.issuerApprovals.length,10);
const preflight=await call('/api/system/preflight');
assert.equal(preflight.ready,true,'All read-only SETHU preflight checks must pass');assert.equal(preflight.checks.length,36);
const manifest=await call('/api/agents/manifest');assert.equal(manifest.advisory,true);assert.equal(manifest.agents.length,2);

// S1: successful rule-based path and AGT-1/AGT-2 advisory calls, no live credential write.
const s1=await createCase('S1','SMOKE · S1 standard pathway');
const committed=await call(`/api/cases/${s1.id}/records`,{method:'POST',body:{recordType:'pledge',record:{pledgeReference:'SYNTHETIC-S1-SMOKE',organsPledged:['kidney'],isAdult:true},actor:'NOTTO'}});
assert.equal(committed.plaintextEncrypted,true);assert.equal(committed.storedOffChain,true);
await toConsent(s1.id);await kinship(s1.id,'did:sethu:6e4c2929d767c9ea4de663c0969b29a0');await toGate(s1.id);
const a1=await call(`/api/cases/${s1.id}/agents/run`,{method:'POST',body:{agent:'AGT-1',trigger:'a1.pregate_report',context:{}}});
assert.equal(a1.advisory,true);assert.equal(a1.agent,'AGT-1');assert.equal(a1.audit.advisoryOnly,true);
const a2=await call(`/api/cases/${s1.id}/agents/run`,{method:'POST',body:{agent:'AGT-2',trigger:'a2.compile_audit_trail',context:{events:[],caseStateHistory:[{caseRef:s1.id,scenario:'S1',state:'GateGranted'}],s10Refs:[]}}});
assert.equal(a2.advisory,true);assert.equal(a2.agent,'AGT-2');

// S2: withdrawal blocks the case without issuing or revoking any live credential.
const s2=await createCase('S2','SMOKE · S2 consent withdrawal');
const withdrawal=await call(`/api/cases/${s2.id}/withdrawal`,{method:'POST',body:{timing:'beforeBSD',actor:'P2'}});assert.equal(withdrawal.state,'Blocked');

// S3: valid coded lab attestation blocks the gate and creates human alerts.
const s3=await createCase('S3','SMOKE · S3 ineligibility');await toConsent(s3.id);await kinship(s3.id,'did:sethu:65c5ac39d9ba83818c42d692c714a676');await toGate(s3.id);
const ineligibility=await call(`/api/cases/${s3.id}/ineligibility`,{method:'POST',body:{labSignerRostered:true,reportHashMatchesVault:true,physicianSignerRefs:['physician-a','physician-b'],actor:'H1Head'}});assert.equal(ineligibility.state,'Blocked');assert.equal(ineligibility.alerts.length,3);

// S4: Form 8 tampering is detected against the encrypted write-once commitment.
const s4=await createCase('S4','SMOKE · S4 Form 8 integrity');await toConsent(s4.id);await kinship(s4.id,'did:sethu:d147864637e97407b055d41f6827a892');
const original='Synthetic Form 8: patient P4; organs: kidneys; two witnesses recorded.';
const form=await call(`/api/cases/${s4.id}/forms`,{method:'POST',body:{formType:'Form8',version:1,content:original,actor:'H1'}});
const tamper=await call(`/api/cases/${s4.id}/attacks/form8-tamper`,{method:'POST',body:{formId:form.formId,workingCopy:original.replace('kidneys','liver')}});assert.equal(tamper.held,true);assert.equal(tamper.finding,'FormHashMismatch');

const ledger=await call('/api/ledger/verify');assert.equal(ledger.valid,true);
const blocked=await fetch(new URL(`/api/cases/${s1.id}/credentials`,base),{method:'POST',headers:{'content-type':'application/json','x-presenter-pin':pin},body:JSON.stringify({issuerDid:'did:sethu:887e9e5f3176fe82ba918b573cd410a8',holderDid:'did:sethu:25a54fce8f9486b6ff6433ccd9876616',schemaId:'pledge.v1',idempotencyKey:randomUUID(),claims:{pledgeRef:'synthetic-smoke',organsPledged:'kidney',isAdult:true,pledgeTimestamp:new Date().toISOString()}})});
assert.equal(blocked.status,423,'Credential issuance must remain locked in automated smoke');
console.log('Live smoke passed: 36-check SETHU preflight, 15 DIDs, 10 schemas, 10 issuer approvals, S1-S4 scenario flows, authenticated AGT-1/AGT-2 calls, ledger integrity, and closed live-write gates.');
