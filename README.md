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
