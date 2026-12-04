import assert from 'node:assert/strict';

const base = process.env.API_BASE ?? 'http://127.0.0.1:8081';
const pin = process.env.PRESENTER_PIN;
assert.ok(pin && pin.length >= 6, 'PRESENTER_PIN must be set for the local smoke test');

async function call(path, { method = 'GET', body } = {}) {
  const response = await fetch(new URL(path, base), {
    method,
    headers: { 'content-type': 'application/json', 'x-presenter-pin': pin },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const data = await response.json();
  assert.ok(response.ok, `${method} ${path} returned ${response.status}: ${data.error ?? 'request failed'}`);
  return data;
}
async function createCase(scenario, label) {
  return call('/api/cases', { method: 'POST', body: { scenario, label } });
}
async function toConsent(id) {
  await call(`/api/cases/${id}/transition`, { method: 'POST', body: { to: 'Registered', actor: 'SmokeTest' } });
  await call(`/api/cases/${id}/transition`, { method: 'POST', body: { to: 'BSDCertified', actor: 'SmokeTest' } });
  await call(`/api/cases/${id}/transition`, { method: 'POST', body: { to: 'ConsentRecorded', actor: 'SmokeTest', bsdCertifiedAt: '2026-12-04T09:10:00.000Z', consentAt: '2026-12-04T15:20:00.000Z' } });
}
async function toGate(id) {
  await toConsent(id);
  await call(`/api/cases/${id}/transition`, { method: 'POST', body: { to: 'GateGranted', actor: 'SmokeTest', boardSigners: ['board-a','board-b','board-c','board-d'], gateChecks: true, withdrawal: false } });
}
async function kinship(id, guardianDid) {
  return call(`/api/cases/${id}/kinship`, { method: 'POST', body: { guardianDid, signatureValid: true, namesMatch: true, outcome: 'Match', manualCrossCheckRecorded: false, evidenceHash: 'a'.repeat(64), actor: 'SmokeTest' } });
}

const health = await call('/api/health');
assert.equal(health.mode, 'mock');

// S1: case state, encrypted record, mock issue/read-back, selective presentation and verify report.
const s1 = await createCase('S1', 'SMOKE · P1 success');
await toConsent(s1.id);
await kinship(s1.id, 'did:sethu:6e4c2929d767c9ea4de663c0969b29a0');
await call(`/api/cases/${s1.id}/transition`, { method: 'POST', body: { to: 'GateGranted', actor: 'SmokeTest', boardSigners: ['board-a','board-b','board-c','board-d'], gateChecks: true, withdrawal: false } });
const record = await call(`/api/cases/${s1.id}/records`, { method: 'POST', body: { recordType: 'pledge', record: { pledgeReference: 'smoke-pledge-P1', patientRef: 'synthetic-P1', organs: ['kidney'], isAdult: true }, actor: 'NOTTO' } });
const issued = await call(`/api/cases/${s1.id}/credentials`, { method: 'POST', body: { issuerDid: 'did:sethu:887e9e5f3176fe82ba918b573cd410a8', holderDid: 'did:sethu:25a54fce8f9486b6ff6433ccd9876616', schemaId: 'pledge.v1', claims: { pledgeRef: record.pledgeRef, organsPledged: 'kidney', isAdult: true, pledgeTimestamp: new Date().toISOString(), registryRecordHash: record.digestHex } } });
assert.equal(issued.readBack.verified, true);
const verify = await call(`/api/credentials/${issued.credentialId}/verify`);
assert.equal(verify.verified, true);
const presentation = await call(`/api/credentials/${issued.credentialId}/present`, { method: 'POST', body: { holderDid: 'did:sethu:25a54fce8f9486b6ff6433ccd9876616', audience: 'smoke-gate-1', disclose: ['organsPledged'] } });
assert.equal(presentation.verification.holderBinding, true);

// S2: withdrawal blocks the case without attempting a credential or legal action.
const s2 = await createCase('S2', 'SMOKE · P2 withdrawal');
const withdrawal = await call(`/api/cases/${s2.id}/withdrawal`, { method: 'POST', body: { timing: 'beforeBSD', actor: 'P2' } });
assert.equal(withdrawal.state, 'Blocked');

// S3: valid coded lab attestation closes the gate and alerts the human reviewers.
const s3 = await createCase('S3', 'SMOKE · P3 ineligibility');
await toConsent(s3.id);
await kinship(s3.id, 'did:sethu:65c5ac39d9ba83818c42d692c714a676');
await call(`/api/cases/${s3.id}/transition`, { method: 'POST', body: { to: 'GateGranted', actor: 'SmokeTest', boardSigners: ['board-a','board-b','board-c','board-d'], gateChecks: true, withdrawal: false } });
const ineligibility = await call(`/api/cases/${s3.id}/ineligibility`, { method: 'POST', body: { labSignerRostered: true, reportHashMatchesVault: true, physicianSignerRefs: ['physician-a','physician-b'], actor: 'H1Head' } });
assert.equal(ineligibility.state, 'Blocked');
assert.equal(ineligibility.alerts.length, 3);

// S4: a changed working copy is detected against the write-once Form 8 anchor.
const s4 = await createCase('S4', 'SMOKE · P4 tampering');
await toConsent(s4.id);
await kinship(s4.id, 'did:sethu:d147864637e97407b055d41f6827a892');
const original = 'Synthetic Form 8: patient P4; organs: kidneys; two witnesses recorded.';
const form = await call(`/api/cases/${s4.id}/forms`, { method: 'POST', body: { formType: 'Form8', version: 1, content: original, actor: 'H1' } });
const tamper = await call(`/api/cases/${s4.id}/attacks/form8-tamper`, { method: 'POST', body: { formId: form.formId, workingCopy: original.replace('kidneys','liver') } });
assert.equal(tamper.held, true);
assert.equal(tamper.finding, 'FormHashMismatch');

// M6 read-only inspectors and ledger integrity.
const registry = await call('/api/registry');
assert.equal(registry.dids.length, 15);
assert.equal(registry.schemas.length, 10);
assert.ok(registry.issuerApprovals.every((x) => x.status === 'Approved'));
const credentials = await call('/api/credentials');
assert.ok(credentials.credentials.some((x) => x.credential_id === issued.credentialId));
const presentations = await call('/api/presentations');
assert.ok(presentations.presentations.length >= 1);
const ledger = await call('/api/ledger/entries');
assert.equal(ledger.valid, true);
const custody = await call(`/api/cases/${s1.id}/custody`);
assert.equal(custody.events.length, 0);
const alerts = await call('/api/alerts');
assert.ok(alerts.alerts.length >= 3);
const findings = await call('/api/findings');
assert.ok(findings.findings.some((x) => x.finding_code === 'FormHashMismatch'));

console.log('Docker smoke passed: S1 issue/read-back/presentation, S2 withdrawal, S3 ineligibility, S4 Form 8 tamper, 15-DID registry, credential/presentation inspectors, ledger integrity, alerts/findings and custody view.');
