# AVYAV SETHU

Synthetic organ-donation trust and audit demonstration. This repository is under active milestone-based development; see `docs/BUILD_STATUS.md`.

## Prerequisites

- Node.js 20+
- pnpm 10+
- Docker Engine/Desktop with Compose

## Environment

Copy `.env.example` to `.env` and populate secrets locally. Never commit `.env`. The live SETHU integration uses **one team API key** for all configured DIDs; actor separation is performed by selecting the relevant DID, not by maintaining per-actor API keys.

## Local infrastructure

```bash
docker compose up -d postgres
pnpm install
pnpm secret-scan
```

Automated tests and CI must use mock SETHU. Live issuance is quota-limited and must only be run deliberately by the owner.
