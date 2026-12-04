# AVYAV SETHU

Synthetic organ-donation trust and audit demonstration. See `docs/BUILD_STATUS.md` for the honest milestone status and `docs/SETHU_PROVISIONING.md` for live identity/schema/issuer readiness.

## Prerequisites

- Node.js 20+
- pnpm 10+
- Docker Engine with Compose

## Configure

```bash
cp .env.example .env
```

Set strong values for `APP_DB_PASSWORD`, `SIGNER_KEK` (32-byte hex or base64url), `PLEDGE_PSEUDONYM_KEY` (at least 32 bytes), `SESSION_SECRET` (at least 32 characters), `PRESENTER_PIN` (at least 6 characters) and `AGENTS_SHARED_SECRET` (at least 32 characters). Keep `.env` private. Do not put `SETHU_API_KEY` in a `NEXT_PUBLIC_*` variable.

The local Compose stack uses `SETHU_MODE=live` for read-only preflight, schema/issuer checks and real verification paths. Live credential issuance, presentation creation and status changes remain independently locked by default. Keep the three `SETHU_*_ENABLED` write flags set to `false` until the controlled synthetic acceptance test has been approved. The four case scenarios use synthetic data and local deterministic AVYAV rules.

## Start the full local stack

```bash
pnpm install
pnpm secret-scan
docker compose up --build
```

Open `http://localhost:3000`. The API is on `http://localhost:8081`; Postgres is on `localhost:5432`. Compose runs migrations and creates the restricted `avyav_app` database role before starting the API. Once the stack is healthy, run `pnpm docker:smoke` to exercise the live read-only SETHU preflight, agent HMAC integration and the disabled-write safety gates. The smoke test does not issue or revoke a credential.

## Run checks

```bash
pnpm -r typecheck
pnpm -r test
pnpm -r build
pnpm secret-scan
pnpm contract:test
pnpm audit --audit-level high
```

## Live SETHU

Live integration is implemented against the published SETHU contract. The application performs live schema/issuer checks, authoritative credential read-back, verification and status lookups. Write gates remain disabled. Use the protected `/api/system/preflight` endpoint or `pnpm sethu:preflight` for a deliberate read-only preflight. Never create replacement DIDs or schemas from this repository. A live issue/read-back acceptance test requires explicit approval and synthetic claims only.
