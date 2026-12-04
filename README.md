# AVYAV SETHU

Synthetic organ-donation trust and audit demonstration. See `docs/BUILD_STATUS.md` for the honest milestone status and `docs/SETHU_PROVISIONING.md` for live identity/schema/issuer readiness.

## Run locally after a fresh clone

### Prerequisites

- Git
- Docker Desktop with the WSL 2 backend on Windows, or Docker Engine with the Compose v2 plugin on Linux/macOS
- No host-installed Node.js or pnpm is required to start the website. The Docker images install the app dependencies and build the services.

### 1. Clone the repository

```bash
git clone https://github.com/murali-33011/AvyavSethu.git
cd AvyavSethu
```

### 2. Add the environment file

Place the supplied `.env` file in the repository root, beside `docker-compose.yml`. If you are creating your own local configuration instead, start with:

```bash
cp .env.example .env
```

Then edit `.env` and set the required values: `APP_DB_PASSWORD`, `SIGNER_KEK` (32-byte hex or base64url), `PLEDGE_PSEUDONYM_KEY` (at least 32 bytes), `SESSION_SECRET` (at least 32 characters), `PRESENTER_PIN` (at least 6 characters) and `AGENTS_SHARED_SECRET` (at least 32 characters). Keep `.env` private and never commit it. Do not put `SETHU_API_KEY` in a `NEXT_PUBLIC_*` variable.

The local Compose stack uses `SETHU_MODE=live` for read-only preflight, schema/issuer checks and real verification paths. Live credential issuance, presentation creation and status changes remain independently locked by default. Keep `SETHU_ISSUANCE_ENABLED`, `SETHU_STATUS_WRITES_ENABLED` and `SETHU_PRESENTATIONS_ENABLED` set to `false`. The four case scenarios use synthetic data and local deterministic AVYAV rules.

### 3. Build and start the full stack

```bash
docker compose up --build -d
```

Wait until the services are healthy:

```bash
docker compose ps
```

Compose runs database migrations and creates the restricted `avyav_app` database role before the API starts. The authenticated agents service is also started and health-checked before the API.

Open the website at **http://localhost:3000**. The web container also publishes guest port `8000` for VirtualBox NAT forwarding, so a Windows host rule `127.0.0.1:8000` → Kali guest `10.0.2.15:8000` opens the same site at **http://localhost:8000**. The API is available at `http://localhost:8081`; Postgres is on `localhost:5432`. The presenter PIN is the value of `PRESENTER_PIN` in the supplied `.env` file.

On Windows, run these commands in PowerShell instead of the Bash commands above:

```powershell
git clone https://github.com/murali-33011/AvyavSethu.git
Set-Location AvyavSethu
# Copy the supplied private .env file into this folder, beside docker-compose.yml.
# If you do not have one, create a template with: Copy-Item .env.example .env
docker compose up --build -d
docker compose ps
```

If port 3000 is already in use on a native host, change `3000:3000` in `docker-compose.yml` to an unused host port such as `3001:3000`, then run `docker compose up -d` again and open `http://localhost:3001`. Keep the `8000:3000` mapping if you use the VirtualBox forwarding rule above.

### 4. View logs or stop the stack

```bash
docker compose logs -f web api
docker compose down
```

`docker compose down` keeps the database volume. To permanently delete the local database and all local demo records as well, use `docker compose down -v`.

### 5. Optional smoke test

If Node.js 20+ and pnpm 10+ are installed on the host, run:

```bash
pnpm install
pnpm secret-scan
pnpm docker:smoke
```

The smoke test exercises the live read-only SETHU preflight, agent HMAC integration and disabled-write safety gates. It does not issue, revoke, suspend or reinstate a credential.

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

Live operations are intentionally fail-closed. Before enabling them, all ten issuer/schema pairs are Approved, but the successful credential issue/read-back and presentation verification paths must pass end-to-end tests before live writes are enabled. Never create replacement DIDs or schemas from this repository. Use `pnpm sethu:preflight` for a deliberate authenticated preflight; it performs read-only checks and can make multiple API requests.

## SETHU registry and credential inventory integration

AVYAV includes the original 15 provisioned identities plus five additional SETHU holder DIDs supplied by the SETHU team: NOTTO_Holder1, GovVerifier_Holder2, HospitalH1_Holder3, HospitalH2_Holder4 and WitnessAuditor_Holder5. They are represented as Organization / Holder identities and are kept separate from issuer permissions. Their public DID identifiers are in `config/sethu.ids.json`; the API uses the same configuration for Trust Registry display and live preflight. Existing issuer DIDs, the ten AVYAV schemas and all ten issuer/schema approvals are retained. The five added holders do not receive issuer permissions merely by being added as holders.

The SETHU credential inventory supplied on 5 December 2026 is recorded in `config/sethu.credentials.json`. It contains 41 credential references with their schema, issuer DID, holder DID, format, active status and SETHU storage timestamp. This file is an inventory/index, not a copy of the signed credential payloads. The Credential Inspector combines these external SETHU references with AVYAV's locally indexed credentials. SETHU references are labelled as external and are not assigned a synthetic AVYAV case. Selecting **Verify** for an external credential makes a read-only SETHU credential read-back, calls `/v1/verify`, and checks the authoritative revocation and suspension status. Verification requires the live SETHU API to be reachable. The signed credential itself remains on SETHU; AVYAV does not copy its claims into the local case database.

The supplied inventory is a point-in-time snapshot. If the SETHU team adds or changes credentials later, update `config/sethu.credentials.json` from their current inventory/export. The app does not assume an undocumented `/v1/credentials` collection/list endpoint. DID documents and current credential validity are checked against SETHU at runtime where the verification action is used; a row marked Active in the supplied inventory is not itself a fresh cryptographic verification result.

No SETHU write operations are needed for this integration. Live issuance, status changes (revoke/suspend/reinstate) and live presentation creation remain disabled by default. The existing AVYAV case data, credential index, database ledger, custody events and workflow rules are not migrated or overwritten by this inventory integration.

## Where PostgreSQL and Neon are used

The API is the application backend. It uses PostgreSQL through `pg` (`apps/api/src/db.ts`) and the `DATABASE_URL` connection string. PostgreSQL stores AVYAV's operational data, including synthetic cases and their current states, actors, registry/trust records, uploaded/form metadata and signatures, encrypted-vault object references/ciphertext, local credential index and claim hashes, presentation requests and nonce records, custody events, alerts, findings, agent run audit metadata, SETHU API-call telemetry, issuance attempt/idempotency records, budget counters, migrations, and the append-only hash-linked ledger entries. Sensitive record content is encrypted before it is stored in the vault table; the ledger stores hashes/references rather than putting raw sensitive medical content into each ledger entry.

**Important for the current Docker setup:** `docker-compose.yml` explicitly sets `DATABASE_URL` and `DATABASE_ADMIN_URL` for the API/migration process to the Compose `postgres` service. Therefore, when started with the current `docker compose up` workflow, the running app uses the local Docker PostgreSQL container and the persistent `postgres_data` volume. The Neon URLs present in your `.env` are overridden by those Compose environment entries and are not the database used by that Docker run. This is deliberate isolation so local demos do not modify the Neon database. The local Postgres service is exposed on guest port 5432. `docker compose down` preserves its volume; `docker compose down -v` deletes it.

To point a deployment at Neon, you must intentionally change the Compose database URL overrides to the Neon pooled URL for the runtime role and the Neon admin URL for migrations, confirm TLS (`sslmode=require`), and ensure the Neon role has the migration privileges required by `apps/api/src/migrate.ts`. Do not do this casually on a demo stack: it changes where case records and ledger entries are written. Keep the Neon connection strings private and never commit `.env`.
