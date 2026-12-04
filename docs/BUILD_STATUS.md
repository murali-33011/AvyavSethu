# Build status

## M0 — foundation (partial; awaiting owner review)

- Monorepo workspace, TypeScript base configuration, package manager pin
- Zod environment loader; `.env` is gitignored and the example contains names and safe defaults only
- One team SETHU API key (`SETHU_API_KEY`); no per-actor API-key configuration
- Secret redaction utility and repository secret scanner
- Agent stub transport with raw-body HMAC-SHA256 authentication, timestamp window, forbidden-context rejection, canonical context hashing, and instruction refusals
- PostgreSQL 16 Compose service and migration baseline
- CI workflow for secret scan, typecheck, tests and builds

## Verification completed

- Shared package: 5 unit tests passed
- Agent stub: 3 unit tests passed
- TypeScript typecheck and build passed
- Secret scan passed
- Signed agent request returned HTTP 200 with an advisory refusal; forbidden lab-value context returned HTTP 422

## Blockers / pending source material

The master prompt references two design PDFs, a SETHU warm-up DOCX, and an agents-information DOCX. These were not present in the supplied attachments. The actor-visibility matrix and additional integration constraints must be taken from those sources before the related implementation is finalized.

The current agent stub is a transport and safety foundation, not the complete deterministic trigger implementation. The golden fixtures and full trigger-specific checks remain to be implemented.

The real `services/agents` implementation is owned by Preethi and must not be edited by the app build agent. Confirm Preethi's repository access before the integration milestone.
