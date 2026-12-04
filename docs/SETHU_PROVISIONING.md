# SETHU provisioning snapshot

Read-only verification performed 2026-12-04 using the configured team API key. The key itself is never stored in this document.

## DID roster

The production DID roster is exactly D1–D15, and all 15 supplied DIDs resolve successfully. There are no D16–D18 requirements. The team wallet list also returns three earlier warm-up identities (`Technical club`, `Ashaaaaaaaaaaa`) and a generic `Guardian` entry; they are not part of the production roster and are not substituted for any production actor.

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

- The production DID roster is complete: D1–D15. No additional DIDs are required by the approved project design.
- All ten issuer/schema pairs passed the live read-only preflight on 2026-12-04.
- The `/v1/verify` response envelope was confirmed with a malformed synthetic token; the successful credential and presentation verification paths still need an end-to-end test before enabling production writes. The mock credential path is explicitly labelled simulated and is not represented as a SETHU credential.
- No credentials or presentations have been issued by the live integration during this work.


## Design/schema alignment note

The uploaded schema-design PDF describes the intended semantic field `retrievingSurgeonRef` for S7. The currently active S7 schema JSON exposes the flattened property `retrievingSurgeonRefretrievingSurgeonRef`. The registered schema was compared against the live SETHU document and matches exactly; do not silently rename or mutate the live schema. Treat this as a documented schema-design discrepancy for organiser/schema-owner resolution.
