# AVYAV SETHU Agents Service (AGT-1 & AGT-2)

Read-only advisory FastAPI service on port 8100 implementing Agent Contract v1.0.

- **Modes**: `AGENT_LLM_MODE=off` (default, deterministic templates, zero network calls) or `on` (Gemini wording only; falls back to `status=degraded` on error/timeout).
- **Env vars**: `AGENTS_SHARED_SECRET` (required HMAC secret), `AGENT_LLM_MODE`, `AGENTS_LLM_API_KEY` (required when `on`), `PORT` (default `8100`).
- **Local run**:
  ```sh
  cd services/agents && .venv/bin/uvicorn agents_service.main:app --host 0.0.0.0 --port 8100 --app-dir src
  ```
- **Docker**:
  ```sh
  docker build -t avyav-agents:local services/agents
  docker run --rm -p 8100:8100 -e AGENTS_SHARED_SECRET=local-secret -e AGENT_LLM_MODE=off avyav-agents:local
  ```
- **Tests**:
  - Unit & security: `cd services/agents && .venv/bin/pytest`
  - Contract harness (from repo root after M0 merge): `pnpm contract:test --url http://localhost:8100`
