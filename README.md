<h1 align="center">AVYAV SETHU</h1>

**A SETHU-first, verifiable trust and workflow demonstration for the organ-donation and transplantation journey.**

AVYAV is built around one central idea: a high-stakes organ-donation workflow should not depend on disconnected documents, informal hand-offs, or one organisation simply trusting another organisation's database. Each important assertion should have a known issuer, a defined subject, a verifiable credential, an accountable holder, and a checkable history. The participating institutions should be able to verify what they need without being given unrestricted access to every underlying record.

SETHU is the trust foundation of this project. AVYAV uses SETHU's decentralised identifiers (DIDs), registered credential schemas, issuer approvals, verifiable credentials, credential status, presentations, and verification APIs to model that cross-organisation trust. AVYAV supplies the case workflow, policy gates, local encrypted record handling, custody timeline, audit ledger, and operator console around that trust layer. It is not a replacement for SETHU, NOTTO, a hospital information system, or the judgement of authorised clinical and administrative personnel.


## 1. The problem being addressed

An organ-donation and transplantation journey crosses multiple independent parties. Depending on the stage, those parties can include the national transplant authority, a government or state verifier, the originating hospital, the receiving hospital, the patient or donor-side subject, a guardian, a transport operator, and an auditor or witness.

Each party has a different responsibility and sees only part of the overall process. The trust problem is therefore broader than storing a record:

- **Identity:** How does one organisation know which institution or person is making an assertion?
- **Authority:** Is that organisation authorised to issue this particular kind of evidence?
- **Integrity:** Can the receiving party detect whether evidence or a committed document has changed?
- **Verification:** Can another authorised party check an assertion with its issuer and its current status instead of relying on a screenshot or a copied database row?
- **Consent and eligibility:** Can a change, withdrawal, failed check, or missing prerequisite stop progression rather than being buried in a document trail?
- **Custody and accountability:** Can the hand-offs and decisions across the journey be reconstructed and audited?
- **Privacy:** Can a verifier receive the minimum necessary proof without every participant receiving the full underlying medical or personal record?

AVYAV demonstrates a way to connect these concerns. It treats the workflow as a sequence of evidence-backed steps, not as a single editable status field.

## 2. Why SETHU is the centre of the design

SETHU provides the shared trust infrastructure between organisations. AVYAV does not invent a parallel identity network or treat a local database entry as proof that another institution has made a valid assertion.

The integration uses the SETHU platform for:

1. **Decentralised identity:** The participating issuers, holders, and verifiers are represented by provisioned `did:sethu` identifiers. The API resolves identities against SETHU when a live operation requires it.
2. **Credential schemas:** The application uses the schema identifiers actually registered and active on SETHU. These schemas define the shape and meaning of the evidence being exchanged.
3. **Issuer authorisation:** Before a credential can be issued, the integration checks that the relevant issuer is approved for the requested schema. A DID existing in the registry does not automatically grant it issuer authority.
4. **Verifiable credentials:** The model represents assertions such as pledges, nominee information, role authorisation, brain-stem-death certification, consent, gate clearance, organ passport, allocation, final disposition, and audit attestation as schema-governed credentials.
5. **Credential read-back and verification:** After an authorised issuance flow, AVYAV reads the credential back from SETHU and verifies it rather than trusting only the initial write response.
6. **Status checks:** Credential validity is checked against SETHU's authoritative status endpoint, including revocation and suspension state.
7. **Presentations:** The client supports holder-bound, audience- and nonce-bound presentations with selective disclosure where the credential format supports it.

The SETHU API key stays server-side. It is not sent to the browser or the agents service. SETHU write operations are not automatically retried: a timeout after a write can have an ambiguous outcome, so the application records an idempotent issuance attempt for reconciliation rather than risking a duplicate credential.

### 2.1 The trust relationships and trust triangles

The project is easiest to understand as several connected trust relationships. These are conceptual views of the responsibilities modelled by AVYAV; they are not claims that SETHU itself exposes separate products called these triangles.

**A. Credential trust triangle: issuer, holder, verifier**

- **Issuer:** An authorised institution makes a claim and signs/issues a credential under an approved SETHU schema.
- **Holder:** The person or organisation to which the credential is bound controls or presents that credential in the model.
- **Verifier:** Another authorised participant checks the issuer, schema, holder binding, cryptographic proof, presentation context, and current status.

The point is that a verifier does not have to accept an unverified statement just because it came from a familiar organisation. The trust check is tied to the credential and its issuer authority.

**B. Institutional trust triangle: national authority, government verifier, hospitals**

- **NOTTO** represents the national transplant authority role in the configured model, including the pledge/nominee and allocation-record issuer mappings.
- **Government Verifier / State Appropriate Authority** represents the government-side authorisation role.
- **Hospital H1 and Hospital H2** represent the clinical institution roles in the scenario, including certification, consent, gate, organ-passport, and final-disposition evidence.

These organisations are not interchangeable. The configured issuer-to-schema approval matrix constrains which issuer can issue which evidence. For example, a holder DID added for an organisation does not become an issuer simply because the organisation is present in the registry.

**C. Journey and custody trust triangle: originating institution, transfer participants, receiving institution**

- The originating hospital is responsible for the relevant source-side clinical evidence and release-stage records in the demonstration.
- A transport operator can act as a credential holder in the hand-off model, with custody events recording movement and responsibility.
- The receiving hospital is represented in the later-stage and final-disposition portion of the workflow.

The custody timeline and hash-linked event records make hand-offs reviewable. This does not replace operational chain-of-custody procedures or prove that a physical organ was handled correctly; it demonstrates how evidence and event continuity can be represented and checked.

**D. Human oversight across every triangle**

Patients, guardians, authorised clinicians, coordinators, board signers, government reviewers, and auditors retain their distinct responsibilities. Automated checks and agents can surface missing evidence or inconsistencies, but they do not become the decision-maker. A failed check can hold a case for human review; it cannot be silently overridden by an agent response.

### 2.2 Configured SETHU identities and credential schemas

The current configuration contains **20 provisioned DIDs**: the original 15 project identities plus five additional organisation-holder identities supplied for the integration. They cover issuer, holder, and verifier roles. The five additional holders are NOTTO_Holder1, GovVerifier_Holder2, HospitalH1_Holder3, HospitalH2_Holder4, and WitnessAuditor_Holder5. They are holder identities only and are not added to the issuer-approval matrix.

The ten configured schema and issuer mappings are:

| Evidence | SETHU schema ID | Configured issuer |
|---|---|---|
| Pledge | `pledge.v1` | NOTTO |
| Nominee | `nominee.v1` | NOTTO |
| Role authorisation | `role-authorisation.v1` | Government Verifier / State AA |
| Brain-stem-death certification | `bsd-certification.v1` | Hospital H1 |
| Consent decision | `consent-decision.v1` | Hospital H1 |
| Gate clearance | `gate.v1` | Hospital H1 |
| Organ passport | `organ-passport.v1` | Hospital H1 |
| Allocation record | `allocation-record.v1` | NOTTO |
| Final disposition | `final-disposition.v1` | Hospital H2 |
| Audit attestation | `audit-attestation.v1` | Witness / Auditor issuer |

The live configuration and detailed identity/schema mapping are maintained in [`config/sethu.ids.json`](config/sethu.ids.json). The provisioning notes are in [`docs/SETHU_PROVISIONING.md`](docs/SETHU_PROVISIONING.md). The application checks live SETHU state; a configuration snapshot or an inventory label is not a substitute for a current verification.

The repository also includes a **point-in-time inventory of 41 external SETHU credential references** in [`config/sethu.credentials.json`](config/sethu.credentials.json). These are index references and metadata, not copies of the signed credential payloads. The Credential Inspector combines them with credentials indexed locally by AVYAV. When an external entry is verified, AVYAV reads the authoritative credential and status from SETHU and calls the SETHU verification endpoint. Inventory entries must be refreshed from the SETHU team's current export when the platform inventory changes; the application does not assume an undocumented collection/list endpoint.

## 3. The four cases AVYAV demonstrates

The application currently provides four synthetic case tracks. They are designed to exercise different trust and workflow failure conditions, not to simulate every possible transplant pathway.

### S1. Standard donation pathway

Demonstrates the ordinary sequence from registration through brain-stem-death certification, consent recording, and gate review. The workflow checks that the stages occur in the required order, that consent is not dated before certification, and that gate progression has the required independent sign-offs and mandatory checks.

### S2. Consent withdrawal

Demonstrates that consent is not a one-time checkbox. A withdrawal at different points in the journey is evaluated against the relevant pledge, nominee, consent, or gate evidence. The workflow blocks further progression where required and creates alerts for accountable reviewers. In live mode, any corresponding SETHU status write remains subject to its separate disabled-by-default safety gate.

### S3. Medical ineligibility and gate review

Demonstrates a coded medical/laboratory ineligibility signal, including checks for the rostered source and matching record digest. An adverse or unverifiable result places the case on hold and routes it for human review. The demonstration does not make a real clinical determination.

### S4. Form 8 integrity breach

Demonstrates document integrity checking. AVYAV commits a hash for the synthetic Form 8 record, then compares a working copy against the committed document hash. A mismatch raises a finding and alerts reviewers, and the case is held rather than allowing the altered copy to pass unnoticed.

Across all four cases, the application exposes the case state, rule checks, evidence references, findings/alerts where applicable, custody events, and ledger trace. Scenario-specific behaviour is implemented locally and remains synthetic; it is not evidence that a real clinical process has been completed.

## 4. Application workflow

The application is organised around a case lifecycle and the evidence that supports each transition.

1. **Create or select a synthetic case.** Choose S1, S2, S3, or S4 and give the case a label. The case begins in Draft.
2. **Register the case and record evidence.** The coordinator progresses the case through permitted states. Synthetic source records can be committed to the encrypted local vault; AVYAV calculates salted digests so integrity can be checked without putting raw personal data on SETHU.
3. **Check institutional credentials.** Where a SETHU credential operation is used, the server checks the issuer DID, holder DID, active schema, and issuer/schema approval before issuance. It reads the credential back and verifies it before recording local index metadata.
4. **Evaluate certification and consent.** The workflow checks ordering and required evidence. Consent withdrawal or an ineligibility signal blocks progression and can place the case on hold.
5. **Perform gate review.** Gate progression requires the configured checks and four distinct board signers. A missing prerequisite, failed check, or recorded withdrawal prevents the transition.
6. **Record movement and custody.** Custody events record the actor, time, state, and event hash, with predecessor linkage for continuity review.
7. **Verify, present, and audit evidence.** Credential verification checks SETHU's authoritative credential and status. Presentation support binds the holder, audience, and nonce. The inspector surfaces the credential inventory, DID registry, issuer/schema approvals, custody chain, findings, and append-only ledger.
8. **Use agents as assistants, not authorities.** AGT-1 provides a compliance-oriented review and AGT-2 summarises audit/custody evidence. Their outputs are advisory, contract-validated, and audited. They cannot approve allocation, issue/revoke credentials, or change case state.

The state machine is fail-closed: invalid or out-of-order transitions are rejected or held. It does not delegate transition authority to an LLM or agent.

## 5. Architecture and responsibility boundaries

```text
                           SETHU TRUST PLATFORM
        DIDs · Schemas · Issuer approvals · Credentials · Status
                    Presentations · Verification APIs
                                  ▲
                                  │ authenticated server-side API
                                  │
┌──────────────────────┐    ┌──────┴────────────────┐    ┌──────────────────────┐
│ Next.js web console  │───▶│ Fastify application  │───▶│ PostgreSQL            │
│ Cases / inspectors   │    │ API and policy gates │    │ Cases, metadata,      │
│ Presenter interface │    │ SETHU adapter         │    │ audit and ledger      │
└──────────────────────┘    └─────────┬────────────┘    └──────────────────────┘
                                      │ authenticated HMAC contract
                                      ▼
                             ┌──────────────────────┐
                             │ FastAPI agents       │
                             │ AGT-1 / AGT-2         │
                             │ Advisory only         │
                             └──────────────────────┘
```

### Web console: `apps/web`

A Next.js application provides the case register, scenario workbench, workflow controls, trust registry, credential inspector, ledger view, and custody timeline. It calls the application API; the browser does not receive the SETHU API key or direct database credentials.

### Application API: `apps/api`

A Fastify/TypeScript service owns application rules, presenter-protected operations, case state transitions, encrypted record handling, SETHU integration, credential indexing, custody events, alerts/findings, and ledger operations. It is the boundary between the browser, the local database, SETHU, and the agents service.

### SETHU adapter: `packages/sethu-client`

A dedicated TypeScript client handles authenticated SETHU requests, identity/schema/issuer preflight, credential issuance and read-back, status lookup, presentation, verification, and guarded status operations. It rejects redirects, applies request timeouts, handles authentication/rate-limit failures without unsafe automatic retries, and records API-call telemetry without exposing secrets.

### Shared domain and cryptography: `packages/shared`

Shared code contains the case state machine, canonical JSON handling, hashing, nonce utilities, redaction helpers, and authenticated encryption functions used by the API and tests.

### Agent service: `services/agents`

A separate FastAPI service implements AGT-1 and AGT-2 under a timestamped HMAC-SHA256 request contract. The default configured mode is deterministic and makes no LLM network calls. The API validates response correlation and contract fields and records agent run metadata and hashes. The agent container receives its shared HMAC secret, not the SETHU API key, database credentials, vault key, or session secret. Agent output is advisory only.

### Data and audit layer

PostgreSQL stores synthetic case state and operational metadata. Sensitive record content is encrypted before it is stored in the vault table. SETHU credential payloads remain on SETHU; AVYAV stores local credential references/metadata and claim hashes needed for its workflow. The append-only ledger links entries with predecessor hashes and records payload hashes/references rather than placing raw medical content in ledger entries. Custody events have their own event-hash continuity checks.

### Trust and safety boundaries

- SETHU is the source of truth for its DIDs, registered schemas, issuer approvals, external credential payloads, and authoritative credential status.
- AVYAV is the source of truth for its local synthetic case workflow, local policy checks, encrypted demo records, application findings, and local audit/custody metadata.
- Agents are advisory and cannot make authoritative workflow or credential changes.
- Human actors remain responsible for clinical, legal, allocation, and institutional decisions.
- Live issuance, live status writes, and live presentation creation are independently disabled by default. Read-only live preflight and verification do not imply that write operations are enabled or production-approved.

## 6. Current integration status and known limitations

The current configured runtime is SETHU live mode for read-only identity/schema/issuer checks and credential verification. The latest recorded preflight completed **41 of 41 checks** against **20 configured DIDs**, and the ten issuer/schema pairs were approved at the time of that check. The 41 external credential references are a supplied inventory snapshot, not 41 credentials freshly reverified at every application start.

The latest integration verification also exercised a real external credential read-back and SETHU verification successfully. That proves the read-only verification path used in that test; it does not prove that live issuance, status mutation, or presentation creation has passed production acceptance.

The following remain important boundaries or future work:

- Live credential issuance, revocation/suspension/reinstatement, and presentation creation remain disabled by default and require explicit approval and controlled acceptance testing.
- Full AGT-1/AGT-2 trigger-to-workflow orchestration is not complete. The console currently exposes the compliance review and audit summary actions; agents remain advisory.
- This is not a certified production system. Role/permission hardening, broader security review, signer-key lifecycle, Merkle inclusion proofs/checkpoints, and complete operational acceptance remain outside the verified demonstration scope.
- Never use real patient data in this demo. Use synthetic identities and records only.

For the detailed API contract and provisioning evidence, see [`docs/SETHU_API_NOTES.md`](docs/SETHU_API_NOTES.md), [`docs/SETHU_PROVISIONING.md`](docs/SETHU_PROVISIONING.md), and [`docs/BUILD_STATUS.md`](docs/BUILD_STATUS.md).

## 7. Run AVYAV SETHU locally

The supported quick-start path uses Docker Compose. You do not need Node.js or pnpm installed on the host just to run the website and services.

### Prerequisites

- Git
- Docker Desktop with the WSL 2 backend on Windows, or Docker Engine and the Docker Compose v2 plugin on Linux/macOS
- The SETHU API key and local secrets required by your environment if you want live read-only SETHU connectivity

### Step 1. Clone the repository

```bash
git clone https://github.com/murali-33011/AvyavSethu.git
cd AvyavSethu
```

### Using GitHub's ZIP download instead of Git

If you download the repository with GitHub's **Code → Download ZIP** option, extract the ZIP first, open a terminal in the extracted `AvyavSethu` folder (the folder containing `docker-compose.yml`), and continue with Step 2. Git is not required for this ZIP-based setup.

### Step 2. Create the environment file

Copy the supplied demo configuration. It contains **synthetic demo-only secrets** so the local stack can start without asking judges to generate keys or obtain a SETHU API key first:

```bash
cp .env.example .env
```

The default is `SETHU_MODE=mock`. This starts the complete local workflow using the built-in SETHU simulator, with credential issuance/status/presentation write gates disabled. It does not contact the external SETHU service. To demonstrate live, read-only SETHU verification, change `SETHU_MODE=live` and provide an authorised `SETHU_API_KEY` in `.env`. Do not enable the three SETHU write gates for this demo.

The sample secrets are for local synthetic demonstrations only. Replace them before any shared, public or production deployment. Never use real patient data.

### Step 3. Build and start the stack

```bash
docker compose up --build -d
```

Wait for the services to become healthy, then check:

```bash
docker compose ps
```

The API waits for PostgreSQL and the agents service, runs database migrations, and then the web console starts. The API and database are kept on the private Docker network; only the web console is published to the host. This avoids unnecessary host-port conflicts.

### Step 4. Open the application

Open **http://localhost:3000** in your browser. The demo presenter PIN is `246810` from the supplied `.env.example`.

The default `WEB_PORT=3000` publishes the web container on port `3000` of the machine running Docker. If port `3000` is already in use on that machine, change `WEB_PORT` in `.env` to an unused port such as `3001`, restart with `docker compose up -d`, and open `http://localhost:3001`.

For the VirtualBox/Kali setup where the Windows host forwards `127.0.0.1:8000` to Kali guest `10.0.2.15:3000`, **keep `WEB_PORT=3000` in Kali's `.env`**. In VirtualBox NAT Port Forwarding, set Host IP `127.0.0.1`, Host Port `8000`, Guest IP `10.0.2.15`, and Guest Port `3000`. Then open `http://localhost:8000` on Windows. Do not set `WEB_PORT=8000` for this mapping: `WEB_PORT` is the guest-side published port, not the Windows host port.

### Windows PowerShell equivalent

```powershell
git clone https://github.com/murali-33011/AvyavSethu.git
Set-Location AvyavSethu
Copy-Item .env.example .env
docker compose up --build -d
docker compose ps
```

Then open `http://localhost:3000`.

### Step 5. View logs and stop the application

```bash
docker compose logs -f web api agents
docker compose down
```

`docker compose down` stops and removes the containers but preserves the named PostgreSQL volume. To permanently delete the local database and all local demo records as well, use:

```bash
docker compose down -v
```

This permanently deletes the local Compose database volume. Do not run it if you need to keep your local demo cases.

### Optional: run checks from the host

For development and test commands outside Docker, install Node.js 20 or later and pnpm 10 or later, then run:

```bash
pnpm install
pnpm -r typecheck
pnpm -r test
pnpm -r build
pnpm secret-scan
pnpm contract:test
```

For an environment configured with authorised live SETHU credentials, the read-only SETHU preflight can be run deliberately with:

```bash
pnpm sethu:preflight
```

It makes authenticated requests to the configured SETHU API. It does not issue credentials or change credential status. The live integration smoke script is intended for maintainers running the API with an explicit development-only host port mapping and authorised SETHU access. The standard judge quick-start does not require this script.

### Local database versus Neon

The default Docker Compose configuration deliberately uses the local `postgres` service and its persistent `postgres_data` volume. It does **not** use Neon, even if `DATABASE_URL` and `DATABASE_ADMIN_URL` in `.env` contain Neon connection strings, because Compose overrides both values for the API and migration process. This keeps local demonstration data isolated from the shared Neon database.

Pointing a deployment at Neon is a separate deployment change: the Compose database URL overrides must be deliberately changed to the Neon runtime and admin URLs, TLS must be enabled (`sslmode=require`), and the migration role must have the required privileges. Do not make that change just to run the local demo.

## 8. Repository map

```text
apps/
  api/                 Fastify API, domain orchestration, database access
  web/                 Next.js application and operator console
packages/
  sethu-client/        SETHU API adapter, preflight and credential operations
  shared/              State machine, hashing, encryption and shared utilities
services/
  agents/              FastAPI AGT-1 and AGT-2 advisory service
  agents-stub/         Retained contract/test stub
config/
  sethu.ids.json       Provisioned DIDs, schema and issuer mapping
  sethu.credentials.json  External SETHU credential inventory snapshot
docs/
  BUILD_STATUS.md      Verified status, limitations and remaining work
  SETHU_API_NOTES.md   SETHU API contract notes
  SETHU_PROVISIONING.md  DID/schema/issuer provisioning record
```

## 9. Project principle

**SETHU establishes portable trust in identities and credentials. AVYAV applies that trust to a guarded, evidence-backed demonstration workflow. Humans retain authority; agents remain advisory; failed checks stop progression; and the audit trail makes the recorded process reviewable.**
