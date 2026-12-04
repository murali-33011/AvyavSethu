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

## M1 — SETHU client and cryptographic base (partial; blocked on provisioning/auth)

Implemented:

- Live SETHU HTTP client using the currently published OpenAPI paths for DID resolution, schema lookup, issuer lookup, issuance, presentation, verification and status changes
- Bearer key stays server-side; request traces record method/path/status/latency only, never headers or bodies
- HTTPS enforcement outside localhost, 10-second timeout, redirect rejection, token-bucket rate control, `Retry-After` circuit delay, immediate stop on HTTP 401, and circuit breaker on `KEY_PAUSED`
- Read-only SETHU health/auth smoke script and preflight that checks 18 DIDs, 10 active schemas and 10 approved issuer/schema pairs
- RFC 8785 canonical record hashing with per-record 256-bit random salts and domain separation; unsalted document-byte digest per the master prompt; HMAC-SHA-256 pledge pseudonym; Ed25519 detached-signature helpers
- Tests for crypto, live-client error handling, rate-limit handling, 401 stop behaviour and preflight logic
- SETHU API contract notes based on the live public OpenAPI document

Not complete / blockers:

- The live authenticated read-only smoke request returned HTTP 401. Per the master prompt, no further authenticated SETHU calls were made. No replacement key was requested and no key value was printed.
- `config/sethu.ids.json` and the 10 schema JSON files have not been supplied. The master prompt says these are provisioned by the SETHU team; this project must not create live DIDs or schemas to fill the gap.
- Mock, record and replay SETHU adapters and credential read-back persistence still need implementation.
- The browser app, API server, Postgres application schema, four scenario workflows and inspectors are not yet implemented.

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

- No live DID, schema, issuer request, credential or presentation was created.
- The only authenticated live probe was a read-only wallet-list request; it returned HTTP 401 and live authenticated work stopped.
- Do not run live issuance until the owner has confirmed the SETHU account/key is ready and the provisioned identity/schema manifest is available.
- The live budget remains subject to the master prompt's per-milestone cap and `CREDENTIAL_BUDGET` hard stop.
