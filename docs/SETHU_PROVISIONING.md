# SETHU provisioning snapshot

This document preserves the original 2026-12-04 provisioning snapshot and records the 2026-12-05 holder additions separately. Read-only verification used the configured team API key; the key itself is never stored in this document. The original D1-D15 table below is the baseline roster, not the complete current configuration.

## DID roster

The original production roster was D1–D15, and all 15 supplied DIDs resolved successfully during the 2026-12-04 snapshot. Five additional organisation-holder DIDs were supplied and added to the application configuration on 2026-12-05. The team wallet list also returns earlier warm-up identities; they are not substituted for any configured production actor.

| Alias | Actor | Role | DID |
|---|---|---|---|
| D1 | NOTTO | Issuer | `did:sethu:887e9e5f3176fe82ba918b573cd410a8` |
| D2 | Government Verifier / State AA | Issuer | `did:sethu:bc79a4df6dd020139eeca49d48828cef` |
| D3 | Hospital H1 | Issuer | `did:sethu:cc8a00a7b9ca22f5c2328c863e2c02bf` |
| D4 | Hospital H2 | Issuer | `did:sethu:e8fc9e1ba7745bb3713798869081670d` |
| D5 | Transport Operator | Holder | `did:sethu:ae35bf2f812988efe47dd88d721dbb73` |
| D6 | Witness / Auditor (Wit/Audit_Issuer5) | Issuer | `did:sethu:bde01df17859cd82628ccba4d0104262` |
| D7 | Patient P1 | Holder | `did:sethu:25a54fce8f9486b6ff6433ccd9876616` |
| D8 | Patient P2 | Holder | `did:sethu:c00e33c2f2788b1d3689dff40f2e2823` |
| D9 | Patient P3 | Holder | `did:sethu:e212f20c94fbd53c9fa3e452b1da2b2f` |
| D10 | Patient P4 | Holder | `did:sethu:988df9ac0cc09b032b3e53936f413bfe` |
| D11 | Guardian G1 | Holder | `did:sethu:6e4c2929d767c9ea4de663c0969b29a0` |
| D12 | Guardian G3 | Holder | `did:sethu:65c5ac39d9ba83818c42d692c714a676` |
| D13 | Guardian G4 | Holder | `did:sethu:d147864637e97407b055d41f6827a892` |
| D14 | AGT-1 compliance | Verifier | `did:sethu:fd59c9116b375102e78d57ecc04b05b6` |
| D15 | AGT-2 custody / audit | Verifier | `did:sethu:1c8a8e8e0c6292e8a1616d6e290e6171` |

## Additional holder identities added 2026-12-05

The following five DIDs were supplied after the original D1-D15 snapshot and added to `config/sethu.ids.json`. They are configured as Organization / Holder identities only. They are not issuer identities and are not added to the issuer/schema approval matrix.

| Alias | Entity | Role | DID |
|---|---|---|---|
| NOTTO_Holder1 | NOTTO Holder 1 | Holder | `did:sethu:6492bb1a04c805bc3d3d8b6fe78a9b63` |
| GovVerifier_Holder2 | Government Verifier Holder 2 | Holder | `did:sethu:86e8d25298d1a0065abe6aef3f23f3cc` |
| HospitalH1_Holder3 | Hospital H1 Holder 3 | Holder | `did:sethu:fdfa5574527d08ecaf01ab142f543641` |
| HospitalH2_Holder4 | Hospital H2 Holder 4 | Holder | `did:sethu:e504906ccf45dd496da36d3028e29060` |
| WitnessAuditor_Holder5 | Witness / Auditor Holder 5 | Holder | `did:sethu:7097060a65f063c0f5248d90b5353241` |

The current configured roster therefore contains 20 DIDs: the original 15 plus these five holders. The latest read-only preflight recorded on 2026-12-05 passed 41/41 checks across the configured identities, schemas, and issuer/schema approvals.

## Active schemas and issuer mapping

All ten schemas below were found in `GET /v1/schemas/approved`; all ten `GET /v1/schemas/{schema_id}` calls returned `status: active`. The corresponding public schema documents were fetched and compared recursively against `config/schemas/*.json`; all ten matched exactly.

| Schema | Live schema ID | Credential type | Issuer alias | Issuer name |
|---|---|---|---|---|
| S1 | `pledge.v1` | PledgeCredential | D1 | NOTTO_Issuer1 |
| S2 | `nominee.v1` | Nominee | D1 | NOTTO_Issuer1 |
| S3 | `role-authorisation.v1` | RoleAuthorisation | D2 | GovVerifier_Issuer2 |
| S4 | `bsd-certification.v1` | BSDCertification | D3 | HospitalH1_Issuer3 |
| S5 | `consent-decision.v1` | ConsentDecision | D3 | HospitalH1_Issuer3 |
| S6 | `gate.v1` | Gate | D3 | HospitalH1_Issuer3 |
| S7 | `organ-passport.v1` | OrganPassport | D3 | HospitalH1_Issuer3 |
| S8 | `allocation-record.v1` | AllocationRecord | D1 | NOTTO_Issuer1 |
| S9 | `final-disposition.v1` | FinalDisposition | D4 | HospitalH2_Issuer4 |
| S10 | `audit-attestation.v1` | AuditAttestation | D6 | D6 (`Wit/Audit_Issuer5`) |

The proposed `avyav.*.v1` IDs are not the current IDs returned by SETHU. The app uses the actual active IDs above. Do not change to the aliases unless those aliases are registered and active in SETHU.

## Issuer request status (2026-12-04)

All ten issuer/schema requests were submitted once through `POST /v1/issuers`. The first three returned HTTP 201. The fourth initially returned HTTP 429; the process stopped immediately. The remaining seven were subsequently submitted with 2.5-second spacing, each returning HTTP 201. No retry was used.

A fresh authenticated `GET /v1/issuers/{issuer_did}/schemas/{schema_id}` returned HTTP 200 for all ten pairs:

| Schema | Issuer alias | Current status |
|---|---|---|
| S1 `pledge.v1` | D1 / NOTTO | Approved |
| S2 `nominee.v1` | D1 / NOTTO | Approved |
| S8 `allocation-record.v1` | D1 / NOTTO | Approved |
| S3 `role-authorisation.v1` | D2 / Government Verifier | Approved |
| S4 `bsd-certification.v1` | D3 / Hospital H1 | Approved |
| S5 `consent-decision.v1` | D3 / Hospital H1 | Approved |
| S6 `gate.v1` | D3 / Hospital H1 | Approved |
| S7 `organ-passport.v1` | D3 / Hospital H1 | Approved |
| S9 `final-disposition.v1` | D4 / Hospital H2 | Approved |
| S10 `audit-attestation.v1` | D6 / Wit/Audit_Issuer5 | Approved |

The read-only preflight on 2026-12-04 confirmed all ten issuer/schema pairs are Approved. No further issuer requests are needed. The S10 issuer DID is `did:sethu:bde01df17859cd82628ccba4d0104262` and is D6 (the source roster label is Wit/Audit_Issuer5).

## Remaining live readiness blockers

- The current configured DID roster contains 20 identities: the original D1-D15 plus five additional organisation-holder identities added on 2026-12-05.
- All ten issuer/schema pairs passed the latest recorded live read-only preflight; the 2026-12-05 preflight completed 41/41 checks.
- A real external credential read-back and SETHU verification path was exercised successfully on 2026-12-05. This was read-only verification and does not establish live-write acceptance.
- Live credential issuance, presentation creation, and status mutation remain disabled by default. They require explicit approval and controlled synthetic acceptance testing.


## Design/schema alignment note

The uploaded schema-design PDF describes the intended semantic field `retrievingSurgeonRef` for S7. The currently active S7 schema JSON exposes the flattened property `retrievingSurgeonRefretrievingSurgeonRef`. The registered schema was compared against the live SETHU document and matches exactly; do not silently rename or mutate the live schema. Treat this as a documented schema-design discrepancy for organiser/schema-owner resolution.
