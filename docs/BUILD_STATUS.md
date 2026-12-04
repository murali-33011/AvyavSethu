# Build status

## Scope boundary

The current implementation owner is responsible for the demo website, backend, data model, cryptography, SETHU integration and deterministic scenario rules. The real agent service and agentic workflows belong to Preethi and are out of scope. Do not edit `services/agents` or implement AGT-1/AGT-2 here. Existing M0 agent-stub foundation is preserved but is not being expanded.

## M0 — repository foundation (implemented; review checkpoint)

- Monorepo workspace, TypeScript base configuration, package manager pin
- Zod environment loader; `.env` is gitignored and the example contains names and safe defaults only
- Exactly one team SETHU API key (`SETHU_API_KEY`); no per-actor API-key configuration
- Secret redaction utility and repository secret scanner
- PostgreSQL 16 Compose service and migration baseline
- CI workflow for secret scan, typecheck, tests and builds

## M1 — SETHU client and cryptographic base (partial; schema/DID checks verified, issuer approvals pending)

Implemented:

- Live SETHU HTTP client using the currently published OpenAPI paths for DID resolution, schema lookup, issuer lookup, issuance, presentation, verification and status changes
- Bearer key stays server-side; request traces record method/path/status/latency only, never headers or bodies
- HTTPS enforcement outside localhost, 10-second timeout, redirect rejection, token-bucket rate control, `Retry-After` circuit delay, immediate stop on HTTP 401, and circuit breaker on `KEY_PAUSED`
- Read-only SETHU health/auth smoke script and preflight for the 15 supplied DIDs, 10 active schemas and 10 issuer/schema approvals
- Current SETHU provisioning snapshot: all 15 supplied DIDs resolve; all 10 live schema IDs are active; live schema documents exactly match the supplied JSON files
- The actual live schema IDs are the platform IDs (`pledge.v1`, `nominee.v1`, etc.), not the proposed `avyav.*.v1` aliases
- All ten issuer-pair lookups currently return HTTP 404; no issuer requests or credentials have been created
- RFC 8785 canonical record hashing with per-record 256-bit random salts and domain separation; unsalted document-byte digest per the master prompt; HMAC-SHA-256 pledge pseudonym; Ed25519 detached-signature helpers
- Tests for crypto, live-client error handling, rate-limit handling, 401 stop behaviour and preflight logic
- SETHU API contract notes based on the live public OpenAPI document

Not complete / blockers:

- The previous API key returned HTTP 401; the owner has since updated it and the read-only authenticated wallet request now returns HTTP 200. No key value was printed.
- The 15 supplied DIDs now resolve and the ten schema definitions are present and verified against the live schema documents. The remaining SETHU gate is the ten issuer/schema approvals (all read-only lookups currently return HTTP 404).
- Mock, record and replay SETHU adapters, credential read-back persistence, browser app, API server, Postgres application schema, four scenario workflows and inspectors remain to be implemented.

## Source inputs now present

- `01_MASTER_PROMPT_APP.md`
- `03_AGENT_CONTRACT (1).md` (reference only for this website scope)
- Four Patient Scenarios (Integrated Design) PDF
- Schema Designs, Fraud-Gap Fixes, DIDs PDF
- SETHU Warm-up Assignment DOCX
- AI Agents Info DOCX (reference only; no agent implementation)

## Verification completed for M1 work

Run in a temporary clean checkout because the mounted workspace filesystem rejects pnpm's symlink creation (`EPERM`):

- Shared package tests: 10 passed
- SETHU client/preflight tests: 8 passed
- Existing agents-stub tests: 3 passed (no agent-stub files changed in M1)
- Shared and SETHU client TypeScript typechecks passed
- Shared and SETHU client builds passed
- Repository secret scan passed

## Safety / quota

- No live DID, schema, issuer request, credential or presentation was created. Read-only DID, schema and issuer lookups were performed after the owner confirmed the key update.
- Read-only authenticated checks after the key update returned HTTP 200. Fifteen DID resolutions passed, all ten schemas were active and matched their registered JSON documents exactly, and the ten issuer-pair lookups returned HTTP 404.
- Do not run live issuance until the ten issuer/schema approvals are confirmed. No issuer requests have been submitted; that is a separate state-changing operation requiring an explicit go-ahead.
- The live budget remains subject to the master prompt's per-milestone cap and `CREDENTIAL_BUDGET` hard stop.
