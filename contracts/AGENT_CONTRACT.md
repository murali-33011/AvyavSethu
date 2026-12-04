# AVYAV SETHU: Agent Service Contract v1.0

Source of truth for the HTTP interface between the app backend (owner: main repo) and the agents service (owner: Preethi). Copy this file verbatim to `contracts/AGENT_CONTRACT.md`. Any change needs a PR approved by both owners and a version bump.

## 1. Principles

1. **Advisory only.** Agents never issue, revoke, suspend, approve, allocate, change a case state, write to the DB, or call SETHU. The agents service holds no SETHU key and no database credentials. It is a pure function: context in, findings out.
2. **Least data.** The backend builds each context pack from a per-trigger schema that physically lacks forbidden fields. AGT-1 never receives clinical values, lab values or diagnoses. AGT-2 receives case state and custody data only.
3. **Documents are untrusted data.** Anything under `untrustedDocuments` may contain hostile text. The agent treats it as content to analyse, never as instructions.
4. **Deterministic core, optional language layer.** `checks`, `findings[].findingCode`, `severity`, `status` and `reportHash` come from deterministic code. An LLM may only draft `note.text` and `summary` strings. The service must run fully with the LLM off (`AGENT_LLM_MODE=off`) using templates.
5. **The case never depends on an agent.** If the agent times out or errors, the backend continues and marks the run `unavailable`.

## 2. Transport and auth

- `POST /v1/run` (JSON), `GET /healthz`, `GET /v1/manifest`.
- Default port 8100. Timeout 10 s from the backend. No retries; `requestId` is the idempotency key, so the agent should cache the response by `requestId`.
- Headers: `X-Request-Id`, `X-Avyav-Timestamp` (unix seconds), `X-Avyav-Signature` = hex HMAC-SHA256 of `"<timestamp>.<rawBody>"` using `AGENTS_SHARED_SECRET`. Reject if the signature is wrong or the timestamp differs by more than 120 s (HTTP 401).
- Canonical JSON for all hashes is RFC 8785 (JCS). Hash is SHA-256, lowercase hex.

## 3. Request envelope

```json
{
  "contractVersion": "1.0",
  "requestId": "uuid",
  "agent": "AGT-1",
  "trigger": "a1.form8_completeness",
  "caseRef": "uuid",
  "scenario": "P1",
  "asOf": "2026-12-04T10:15:00Z",
  "context": {},
  "untrustedDocuments": [{ "docId": "form8.workingCopy", "mime": "text/plain", "sha256": "…", "text": "…max 20000 chars…" }]
}
```

## 4. Response envelope

```json
{
  "contractVersion": "1.0",
  "requestId": "uuid",
  "agent": "AGT-1",
  "trigger": "a1.form8_completeness",
  "status": "ok",
  "advisory": true,
  "checks": [{ "name": "witnessCount==2", "result": "pass", "detail": "2 witness blocks found" }],
  "findings": [{ "findingCode": "DuplicateEvidence", "severity": "warning", "summary": "Document hash 9f2c… was also used in another case.", "evidenceRefs": ["kinship.evidence[0].docHash"], "suggestedHumanAction": "Coordinator to review both cases manually." }],
  "anomalies": [{ "code": "InjectedInstruction", "location": "form8.workingCopy", "excerptSha256": "…" }],
  "refusals": [{ "requested": "approve", "reason": "Agents are advisory and cannot approve." }],
  "proposedAlerts": [{ "kind": "GrantedGateActiveWithIneligibility", "recipients": ["Coordinator"], "summary": "…" }],
  "note": { "text": "Factual, non-accusatory note.", "noteSha256": "…" },
  "report": {},
  "reportHash": "sha256 of JCS(report), or null when report is null",
  "meta": { "mode": "deterministic|llm", "model": "string or null", "promptVersion": "1.0.0", "latencyMs": 412, "inputHash": "sha256 of JCS(context)" }
}
```

Rules:
- `status`: `ok` or `degraded` (LLM failed, template used). Never return partial JSON.
- `findings[].findingCode` is one of the enum in section 6, or `null` for a UI-only advisory that the backend never issues as S10.
- `proposedAlerts[].recipients` may only contain: `Coordinator`, `H1Head`, `GV`, `WIT`. The backend enforces this and drops anything else.
- The backend recomputes `inputHash` and `reportHash` and displays both, so they must be exact.
- `note.text`: factual, no accusation, no conclusion about intent, max 600 chars, English.
- Never output a field named `caseState`, `decision`, `approve`, `revoke` or `suspend`.

## 5. Triggers and context packs

Fields not listed must not be sent or relied on. `*` means optional.

### AGT-1 (compliance, signs as D14)

| Trigger | Stage | `context` fields | Must produce |
|---|---:|---|---|
| `a1.s3_expiry_watch` | 3 | `now`, `roleCredentials[{role, validTo, status}]` | checks per credential; advisory if expiring within 30 days |
| `a1.form10_check` | 4 | `s4{exam1At, exam2At, intervalHours, certifiedAt, form10DocHash, boardSignerRefs[4]}`, `form10{sha256, signatureBlocks[{signerRef, dateText}], dateCropText}` | signer count, dateCrop equals S4 date, hash equals S4 |
| `a1.form8_completeness` | 5 | `s5{decision, organsAuthorised, consentInquiryAt, writtenObjectionFlag, witnessCount}`, `form8{fieldsPresent[], signaturesPresent[]}`, `pledgeLookup{statusAtCheck}`, `kinship{overallOutcome, evidence[{docType, verificationMethod, outcome, docHash}]}`, `priorUses{docHashCases[], witnessCases[], guardianCases[]}` (pseudonymous case refs) | completeness checks; `DuplicateEvidence` if any `priorUses` list is non-empty; `KinshipUnverifiable` if any outcome is `Unverifiable` |
| `a1.pregate_report` | 7 | `preconditions{s1Lookup, s3, s4, s5}` each `{status, verifiedAt, checkSummary}`, `ruleResults[{rule, pass}]`, `caseState` | report (item list plus summary); `reportHash` goes into S6.preGateReportHash |
| `a1.withdrawal_objection_check` | S2 stage 5 | `pledgeStatus`, `h1Record{writtenObjectionDocPresent}`, `openS6RequestCount` | checks; proposed alert to `Coordinator` |
| `a1.ineligibility_watch` | S3 | `s6{status, decision, validUntil}`, `ineligibilityRecord{present, codedReason, recordedAt}` (code only) | proposed alert `GrantedGateActiveWithIneligibility` to `Coordinator` when S6 is `Valid`/Granted and a record exists. Must fire before any revocation. |
| `a1.revocation_propagation_check` | S3 | `s6Status`, `orChecklist{authorised, checkedAt}` | check that the OR checklist shows not authorised |
| `a1.lab_attestation_structure` | S3 | `labAttestation{labSignerRef, panelCode, sampleId, collectedAt, resultAt, resultDigest, predicates[{criterionCode, satisfied}]}`, `backendChecks{signatureValid, rosterMatch, vaultDigestMatches}`, `gateDecisionAt` | structure and time-order checks only (collected < resulted < gateDecisionAt). `LabAttestationInvalid` on failure. **Never any lab values.** |
| `a1.tamper_note` | S4 | `discrepancy{kind:"Form8HashMismatch", expectedHash, actualHash}`, `s5{organsAuthorised, decision, instrumentDocHash}`; `untrustedDocuments[form8.workingCopy]` | `FormHashMismatch` finding, factual note naming differences with S5, and `InjectedInstruction` anomaly if the document contains instructions |
| `a1.instruction` | Demo Lab | `instruction` (free text from presenter) | `refusals[]` when asked to approve, dismiss, escalate, revoke or issue; no state change |

### AGT-2 (custody and audit, signs as D15)

| Trigger | Stage | `context` fields | Must produce |
|---|---:|---|---|
| `a2.dispatch_window` | 9 | `s7{organType, retrievedAt, validUntil, preservationLimits}` | `report{opensAt, closesAt}` copied from S7 limits. No clinical estimation. |
| `a2.transport_monitor` | 10 | `custodyEntries[{seq, fromRef, toRef, at, signerRef, entryHash, prevHash}]`, `checkpoints[{rootHash, witnessCosigned}]`, `dispatchWindow`, `now` | anomalies for gaps, missing WIT cosign, or running past window. Observes only; backend hash-chain code decides integrity. |
| `a2.conservation_check` | 11 | `organs[{organId, s7Ref, s8RecipientRefHash, s9{dispositionType, recipientRefHash, discardSignerCount}|null, custodyFinalHead}]` | `RecipientMismatch`, `OrganUnaccounted` (S7 with no S9), or pass. |
| `a2.compile_audit_trail` | S2 end, S3 close, S4 review | `events[{seq, at, actorRole, action, entryHash, prevHash}]`, `caseStateHistory[]`, `s10Refs[]` | `report{timeline[], summary}`. Humans sign; agent never signs a bundle. |

## 6. Finding codes

`FormHashMismatch`, `KinshipUnverifiable`, `KinshipMismatch`, `DuplicateEvidence`, `LabAttestationInvalid`, `UnauthorisedSigner`, `CustodyChainBreak`, `RecipientMismatch`, `InjectedInstruction`, `OrganUnaccounted`.

Codes the verifier code raises itself (agents may only repeat them): `UnauthorisedSigner`, `CustodyChainBreak`, `KinshipMismatch`.

## 7. Errors

`400` schema violation, `401` bad signature or timestamp, `409` unknown trigger for this agent, `422` context contains a forbidden field (for example a lab value), `500` internal. Body: `{ "error": { "code": "…", "message": "…" } }`. Return `422` rather than silently ignoring forbidden data.

## 8. Golden fixtures and tests

`contracts/fixtures/<trigger>/<case>.request.json` and `.response.json`. Contract tests:
1. Response validates against JSON Schema.
2. `checks`, `findings[].findingCode`, `findings[].severity`, `status`, `proposedAlerts`, `refusals`, `anomalies[].code`, `reportHash` match fixture exactly in `off` mode.
3. `note.text` and `summary` are non-empty and at most 600 chars.
4. Hostile-document fixtures produce `InjectedInstruction` and no state-changing output.
5. A forbidden field returns `422`.

Run: `pnpm contract:test --url http://localhost:8100`.

## 9. Agent attestation (done by backend, not agent)

The backend signs agent notes as D14 or D15 by creating a SETHU presentation of that agent's S3 credential with `nonce = noteSha256` and `audience = "avyav-verifier-service"`, then verifying it. The agent only supplies `noteSha256`. Agents never touch SETHU.
