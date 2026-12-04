# AVYAV SETHU build status

Last updated: 2026-12-05

## Project direction

AVYAV is a SETHU-first trust and workflow demonstration for synthetic organ-donation and transplantation cases. SETHU supplies the decentralised identities, registered schemas, issuer approvals, verifiable credentials, credential status, presentations, and verification APIs. AVYAV supplies the local case state machine, policy gates, encrypted demo-record handling, custody timeline, findings/alerts, append-only hash-linked ledger, and operator console.

The four case tracks are synthetic: S1 standard donation pathway, S2 consent withdrawal, S3 medical ineligibility and gate review, and S4 Form 8 integrity breach. They demonstrate evidence-backed progression and fail-closed review behaviour. They are not clinical or legal decisions.

## Current SETHU integration

- 20 provisioned DIDs are configured: the original 15 identities plus five additional organisation-holder DIDs supplied on 2026-12-05.
- The five additional identities are NOTTO_Holder1, GovVerifier_Holder2, HospitalH1_Holder3, HospitalH2_Holder4, and WitnessAuditor_Holder5. They are holders only and do not receive issuer permissions.
- Ten SETHU schemas are configured using their actual registered IDs: `pledge.v1`, `nominee.v1`, `role-authorisation.v1`, `bsd-certification.v1`, `consent-decision.v1`, `gate.v1`, `organ-passport.v1`, `allocation-record.v1`, `final-disposition.v1`, and `audit-attestation.v1`.
- All ten configured issuer/schema pairs were approved in the latest recorded read-only preflight.
- The latest live preflight completed 41/41 checks across the 20 configured DIDs, ten schemas, and ten issuer/schema approvals.
- `config/sethu.credentials.json` contains a point-in-time snapshot of 41 external credential references. These are inventory metadata, not copies of signed credential payloads.
- The API combines the 41 external references with local AVYAV credential index entries in the Credential Inspector. External credentials are read from SETHU and verified through its verification and status endpoints when the user selects Verify.
- A live external credential read-back and verification was exercised successfully during the 2026-12-05 integration work. This validates that read-only verification path, not live write acceptance.
- The app does not assume an undocumented SETHU credential collection/list endpoint. The supplied inventory must be refreshed from a current SETHU export when the inventory changes.

## Live write safety

`SETHU_MODE=live` is used for read-only preflight and verification. These write gates remain false by default:

- `SETHU_ISSUANCE_ENABLED`
- `SETHU_STATUS_WRITES_ENABLED`
- `SETHU_PRESENTATIONS_ENABLED`

No live credential issuance, status mutation, or presentation creation was performed as part of the latest integration. Do not enable these gates without explicit platform/operator approval and a controlled synthetic acceptance test. SETHU write requests are not automatically retried because a timeout can leave the remote outcome ambiguous.

## Agent integration

- AGT-1 and AGT-2 are provided by the FastAPI service in `services/agents`.
- The API calls the service using the timestamped HMAC-SHA256 contract and validates request correlation, agent/trigger identity, advisory status, and required response collections.
- Agent execution metadata and hashes are recorded in `agent_runs`.
- Deterministic mode is the default. The agent container receives only `AGENTS_SHARED_SECRET`; it does not receive the SETHU key, database credentials, vault keys, or session secrets.
- Agent results are advisory only. They cannot issue, revoke, or suspend credentials, change case state, approve allocation, or replace an authorised human.
- The console exposes an AGT-1 compliance review and AGT-2 audit summary. Full trigger-to-workflow orchestration is not complete.

## Data and architecture

- Next.js web console: `apps/web`.
- Fastify API and orchestration: `apps/api`.
- SETHU API adapter: `packages/sethu-client`.
- Shared state machine, cryptography, and utilities: `packages/shared`.
- AGT-1/AGT-2 FastAPI service: `services/agents`.
- PostgreSQL stores synthetic case state and application metadata. Sensitive record content is encrypted before storage in the vault table.
- External SETHU credential payloads remain on SETHU. AVYAV stores credential references/metadata and claim hashes for its local workflow.
- Ledger entries are hash-linked and store hashes/references rather than raw sensitive medical content.
- The default Docker Compose deployment uses its local PostgreSQL service and persistent `postgres_data` volume. Neon URLs in `.env` are overridden by Compose and are not used by the default local run.

## Latest verification recorded (2026-12-05)

- Docker API build passed.
- Docker web production build passed.
- Full workspace production build passed with `NODE_ENV` unset for the Next.js build process.
- Workspace typecheck passed.
- Workspace tests passed: 53 JavaScript/TypeScript tests across web (2), shared (25), SETHU client (16), API (7), and retained agent stub (3).
- Secret scan passed.
- `git diff --check` and `docker compose config -q` passed.
- Live SETHU preflight: ready, 20 DIDs, 41/41 checks passed.
- API health reported database connected, SETHU live mode, and all three live write gates disabled.
- A real external credential read-back and SETHU verification returned a valid result with eight passing checks.
- Web returned HTTP 200; Docker services were running and healthy at the time of verification.

## Remaining work and limitations

- Complete controlled end-to-end acceptance for live issuance, presentation creation, and status mutation before considering any write gate.
- Complete full AGT-1/AGT-2 trigger-to-workflow orchestration.
- Complete broader role/permission hardening and security review.
- Complete signer-key lifecycle work and Merkle inclusion proofs/checkpoints.
- Refresh the external credential inventory from SETHU when it changes.
- This is a design demonstration, not a certified clinical, legal, or production transplant-management system.

## Safety

Use synthetic identities and records only. Do not send real patient information to SETHU or the agent service during development or acceptance testing. Human authority and applicable institutional processes remain mandatory.
