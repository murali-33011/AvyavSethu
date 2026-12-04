# SETHU provisioning snapshot

Read-only verification performed 2026-12-04 using the configured team API key. The key itself is never stored in this document.

## DID roster

The 15 DIDs supplied by the project owner all resolve successfully. The team wallet list returns 18 entries; the other three are the earlier warm-up identities (`Technical club`, `Ashaaaaaaaaaaa`) and a generic `Guardian` entry. They are not substituted for the supplied production actors.

| Actor | Role | DID |
|---|---|---|
| NOTTO_Issuer1 | Issuer | `did:sethu:887e9e5f3176fe82ba918b573cd410a8` |
| GovVerifier_Issuer2 | Issuer | `did:sethu:bc79a4df6dd020139eeca49d48828cef` |
| HospitalH1_Issuer3 | Issuer | `did:sethu:cc8a00a7b9ca22f5c2328c863e2c02bf` |
| HospitalH2_Issuer4 | Issuer | `did:sethu:e8fc9e1ba7745bb3713798869081670d` |
| WitAudit_Issuer5 | Issuer | `did:sethu:bde01df17859cd82628ccba4d0104262` |
| Patient1 | Holder | `did:sethu:25a54fce8f9486b6ff6433ccd9876616` |
| Patient2 | Holder | `did:sethu:c00e33c2f2788b1d3689dff40f2e2823` |
| Patient3 | Holder | `did:sethu:e212f20c94fbd53c9fa3e452b1da2b2f` |
| Patient4 | Holder | `did:sethu:988df9ac0cc09b032b3e53936f413bfe` |
| Agent1 | Verifier | `did:sethu:fd59c9116b375102e78d57ecc04b05b6` |
| Agent2 | Verifier | `did:sethu:1c8a8e8e0c6292e8a1616d6e290e6171` |
| Transport Operator | Holder | `did:sethu:ae35bf2f812988efe47dd88d721dbb73` |
| Guardian1 | Holder | `did:sethu:6e4c2929d767c9ea4de663c0969b29a0` |
| Guardian3 | Holder | `did:sethu:65c5ac39d9ba83818c42d692c714a676` |
| Guardian4 | Holder | `did:sethu:d147864637e97407b055d41f6827a892` |

## Active schemas and issuer mapping

All ten schemas below were found in `GET /v1/schemas/approved`; all ten `GET /v1/schemas/{schema_id}` calls returned `status: active`. The corresponding public schema documents were fetched and compared recursively against `config/schemas/*.json`; all ten matched exactly.

| Schema | Live schema ID | Credential type | Issuer |
|---|---|---|---|
| S1 | `pledge.v1` | PledgeCredential | NOTTO_Issuer1 |
| S2 | `nominee.v1` | Nominee | NOTTO_Issuer1 |
| S3 | `role-authorisation.v1` | RoleAuthorisation | GovVerifier_Issuer2 |
| S4 | `bsd-certification.v1` | BSDCertification | HospitalH1_Issuer3 |
| S5 | `consent-decision.v1` | ConsentDecision | HospitalH1_Issuer3 |
| S6 | `gate.v1` | Gate | HospitalH1_Issuer3 |
| S7 | `organ-passport.v1` | OrganPassport | HospitalH1_Issuer3 |
| S8 | `allocation-record.v1` | AllocationRecord | NOTTO_Issuer1 |
| S9 | `final-disposition.v1` | FinalDisposition | HospitalH2_Issuer4 |
| S10 | `audit-attestation.v1` | AuditAttestation | WitAudit_Issuer5 |

The proposed `avyav.*.v1` IDs are not the current IDs returned by SETHU. The app uses the actual active IDs above. Do not change to the aliases unless those aliases are registered and active in SETHU.

## Remaining live provisioning gap

The read-only issuer lookup `GET /v1/issuers/{issuer_did}/schemas/{schema_id}` returned HTTP 404 for all ten expected issuer/schema pairs. The schemas are active and their `author_did` values match the five-issuer mapping above, but schema authorship is not the same as issuer approval. The issuer requests/approvals therefore remain unconfirmed. No issuer request, credential, presentation, DID or schema was created by this verification.

Before live issuance, the five issuers must have the ten requested/approved pairs confirmed in SETHU. The API's documented workflow uses `POST /v1/issuers` to request a pair and requires operator approval; this is a separate state-changing action and is not performed by preflight.
