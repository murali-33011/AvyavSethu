# Build status — AVYAV SETHU demo

## Scope boundary

This implementation covers the demo website, backend, data model, cryptography, SETHU integration and deterministic scenario rules. The separate agent service and agentic workflows belong to Preethi and are out of scope. Do not edit `services/agents-stub` or implement AGT-1/AGT-2. The existing stub is preserved unchanged.

## M0 — repository foundation

Implemented: pnpm monorepo, TypeScript configuration, Zod environment loader, secret redaction/scanning, PostgreSQL 16 Compose service, migration baseline and CI foundation. `.env` is ignored and not committed. The single team SETHU API key is server-side only.

## M1 — SETHU client and cryptographic base (partial)

Implemented:
- Live REST client with HTTPS enforcement, redirect rejection, request timeout, token-bucket pacing, `Retry-After` handling, 401 stop and `KEY_PAUSED` circuit breaker.
- Read-only smoke and preflight scripts; live DID/schema/issuer status recorded in `docs/SETHU_PROVISIONING.md`.
- Live schema JSON documents match all ten supplied schema files exactly. Use actual IDs `pledge.v1` through `audit-attestation.v1`; never mutate the registered schemas.
- Ten issuer requests submitted once. A fresh live read-only preflight on 2026-12-04 confirmed all ten issuer/schema pairs are Approved.
- The production roster is complete at exactly D1-D15; all 15 supplied DIDs resolve. There are no D16-D18 requirements. Three additional generic/warm-up wallet entries are outside the production roster.
- RFC 8785 canonical JSON, domain-separated salted SHA-256, document hashing, HMAC pledge pseudonyms, Ed25519 detached signatures, one-time nonce helpers.
- Explicit Ed25519 mock credential adapter, mock selective disclosure/presentation and replay protection; record/replay fixture tape hashes requests and never records raw request bodies.

Not complete: the live issue/presentation/verify/read-back adapter remains disabled until a real valid credential and selective presentation pass the live SETHU verification contract end-to-end. All 36 read-only preflight checks now pass. Mock output is labelled `AVYAV-MOCK` and is not represented as SETHU.

## M2 — data engine and persistence (partial)

Implemented:
- PostgreSQL domain migration for cases, actors, registry, roster/trust leaves, signer keys, write-once encrypted vault objects, forms/signatures, credential index, nonces, presentations, custody, append-only ledger, checkpoints, alerts, findings, agent-run metadata, SETHU call traces and credential budget.
- `avyav_app` least-privilege role creation and grants; vault objects reject UPDATE/DELETE; ledger entries reject UPDATE/DELETE.
- AES-256-GCM vault primitive with authenticated associated data; random per-record salts stored off-chain.
- Deterministic case-transition guard, ledger hash-chain verification, Merkle root, custody-chain checks, BSD/Form 10, kinship, Form 8 tamper, lab attestation, discard and allocation helpers.
- Fastify API for case creation/transitions, encrypted record commitment, mock credential issue/read-back, nonce-bound mock presentation, mock status changes and ledger verification. API requires presenter PIN for state-changing actions and has a per-IP rate limit.
- Next.js operations console with case register, workflow, proof trace and mock data-path/credential lab.
- Docker Compose API/web/Postgres services and local migration runner.

Remaining M2 work: full actor/permission enforcement, Merkle inclusion proofs/checkpoints, signer-key lifecycle and broader integration tests. The custody event API and write-once form APIs are present; scenario-specific controls are now wired for S1/S3/S4 kinship evidence, S2 withdrawal, S3 lab ineligibility and S4 Form 8 integrity review. These controls run only in MOCK mode and expose their simulated nature.

## M3–M7 — partial / remaining

- M3: S1 mock issue/read-back/selective presentation and proof trace exist; complete the full S1 actor/claim lifecycle and verify-report UX.
- M4: S4 Form 8 encrypted commitment and tamper detection are wired; complete Hash Lab visualisation, durable alert fan-out and review workflow.
- M5: S2 withdrawal timing and S3 lab-ineligibility controls are wired; complete real detached-signature verification against the S3 trust list, duplicate-evidence checks, guardian consent credential lifecycle and end-to-end scenario assertions.
- M6: The console now exposes read-only Trust Registry, Credential/Presentation inspectors, a mock Verify Report, Ledger Explorer and Custody View. Alert/finding review, checkpoint/Merkle inclusion proof display and richer role-scoped access controls remain.
- M7: Complete Demo mode, attack bar, presenter mode, replay fixtures, production hardening and deployment verification.

## Verification

Latest clean temporary-checkout run:
- Typechecks passed for web, API, shared, SETHU client and unchanged agent stub.
- Tests passed in the latest full run: shared 25, SETHU client 14, API 5, web 2, existing agent stub 3 (49 total, including two production identity-manifest contract tests).
- Production builds passed for web and API plus shared/client/stub packages.
- Local PostgreSQL migrations `0001_initial.sql` and `0002_domain.sql` applied successfully; the restricted `avyav_app` role could connect.
- Live API smoke against local Postgres passed: case creation and transitions, failed 3-of-4 gate moved the case to Held, encrypted vault insert, mock S1 credential schema validation/read-back, selective presentation, and ledger verification.
- Database trigger tests confirmed vault UPDATE and ledger UPDATE are rejected.
- Tests/builds run from `/tmp` because the mounted repository filesystem blocks pnpm symlink creation (`EPERM`).

## Live safety status

The SETHU production roster is D1-D15 only; there are no D16-D18 requirements. The live readiness check enforces the 15-DID manifest.

Live issuance is not enabled. The production DID roster D1-D15 is complete. All ten issuer/schema pairs now pass live read-only preflight. The `/v1/verify` response envelope was confirmed with an invalid synthetic token, but successful credential/presentation verification still needs an end-to-end test before live writes are enabled. No live credentials or presentations were issued. All sample data is synthetic. This is a design demonstration, not a legal/clinical system or a DPDP compliance claim.
