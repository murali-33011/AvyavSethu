# AVYAV SETHU build status

## Current implementation direction

The repository now targets the real SETHU API in the application runtime. The four demo scenarios remain synthetic AVYAV workflow demonstrations. Live SETHU credential writes are independently gated and remain disabled until the controlled acceptance test is explicitly approved.

## Verified platform provisioning

- Exactly 15 supplied DIDs, D1-D15. No additional DIDs are to be created.
- Ten registered schemas, from `pledge.v1` through `audit-attestation.v1`.
- Ten issuer/schema approvals.
- The last documented read-only preflight passed all 36 checks on 2026-12-04.
- Do not re-provision identities, schemas or issuer approvals unless a fresh read-only check proves a specific item is no longer valid.

## Real SETHU integration in the working tree

- The SETHU client implements authenticated schema and issuer lookups, credential issuance, authoritative credential read-back, status lookup, presentation creation, verification, and status operations.
- Credential issuance checks the current live schema and issuer status before the write.
- The application verifies the returned credential ID, issuer, holder, schema, compact credential, claims, cryptographic verification report and authoritative revocation/suspension state before recording a credential as verified locally.
- SETHU write calls are not automatically retried. A durable idempotency record is committed before issuance. Ambiguous outcomes are marked for reconciliation and cannot be resubmitted using a new key through the same attempt.
- Real presentations are verified by SETHU against the generated nonce and audience before being recorded.
- Real status changes update local state only after SETHU returns authoritative status.
- `SETHU_MODE=live` is the configured local runtime mode. `SETHU_ISSUANCE_ENABLED`, `SETHU_PRESENTATIONS_ENABLED` and `SETHU_STATUS_WRITES_ENABLED` remain `false` by default. Do not enable them before explicit approval and acceptance testing.
- Read-only `/api/system/preflight` checks the live 15-DID roster, ten active schemas and ten issuer approvals.

## Agent integration in the working tree

- Preethi's AGT-1 and AGT-2 FastAPI service is included in Compose.
- The API calls `/v1/run` using the service's timestamped HMAC-SHA256 contract and validates request correlation, agent/trigger identity, advisory status and required response collections.
- Agent execution metadata and hashes are written to `agent_runs`.
- Deterministic agent mode is the default. The agent container receives only `AGENTS_SHARED_SECRET`; it does not receive the SETHU key, database credentials, vault keys or session secrets.
- Agent results are advisory only. They cannot issue, revoke or suspend credentials, change case state, approve allocation or replace an authorised human.
- All 14 documented triggers remain implemented in the agent service. The console currently exposes an AGT-1 instruction review and AGT-2 audit summary action. AGT-2 context is enriched from case-specific custody events and S10 audit credentials when available. Full trigger-to-workflow orchestration remains to be completed and tested.

## Four demo scenarios

- S1: standard donation pathway.
- S2: consent withdrawal and human alerts.
- S3: coded medical ineligibility and gate review.
- S4: Form 8 integrity breach and tamper detection.

These are synthetic workflow cases, not claims of actual clinical or legal decisions. Local scenario rules operate independently of SETHU mode. If a scenario requires revoking an actual live SETHU credential, the operation is blocked unless the separate status-write gate is explicitly enabled.

## Verification completed in this integration pass

- TypeScript typechecks passed across the web, API, shared package and SETHU client.
- All 50 JavaScript/TypeScript tests passed (web 2, shared 25, SETHU client 15, API 5, retained stub 3).
- All 50 AGT-1/AGT-2 Python tests passed.
- Production builds passed for the web and API.
- Secret scan and Compose configuration validation passed.
- Docker Compose built and started Postgres, the non-root agent service, API and web. Migration `0004_live_integrations.sql` applied successfully.
- Live-mode Docker smoke passed: all 36 read-only SETHU preflight checks, all 15 DIDs, ten active schemas, ten approved issuer/schema pairs, S1-S4 synthetic scenarios, authenticated AGT-1 and AGT-2 calls, ledger integrity, and the three live write gates remaining closed.
- Container boundary check confirmed the API has the SETHU key while the agent container does not receive the SETHU key, database URL or signer key.
- Web returned HTTP 200 and the four case cards were present in the rendered page.

## Remaining engineering and verification work

- Run TypeScript typechecks, unit tests and production builds after the integration changes.
- Run Python agent tests and API-to-agent HMAC integration smoke.
- Build and start the Compose stack, apply migration `0004_live_integrations.sql`, and run the read-only live SETHU preflight through the application.
- Verify all four scenario flows against the live-mode API without creating live credentials.
- Review live SETHU credential response claim shape and presentation binding behavior against the actual service. The code is based on the published OpenAPI contract, but successful live issue/read-back/presentation acceptance has not yet been demonstrated.
- Complete full agent trigger orchestration, role/permission enforcement, alert review workflows, Merkle inclusion proofs/checkpoints, signer-key lifecycle and broader security review.
- Refine the interface after the integration tests pass.

## Safety status

No live credential has been issued by this integration work. Live credential issuance, presentation creation and status changes are disabled. Synthetic data only. Do not send real patient information to SETHU or the agent service during acceptance testing. A failed or timed-out SETHU issuance must be reconciled before any retry.

This project is a design demonstration, not a certified clinical, legal or production transplant-management system. Human authority and applicable institutional processes remain mandatory.
