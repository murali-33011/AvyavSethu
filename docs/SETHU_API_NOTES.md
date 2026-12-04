# SETHU API contract notes

Inspected the live public OpenAPI document from `SETHU_API_BASE/openapi.yaml` on 2026-12-04. The API client is based on the published contract, not guessed response payloads.

- Public DID resolution: `GET /v1/resolve/{did}`
- Authenticated schema lookup: `GET /v1/schemas/{schema_id}`
- Authenticated issuer approval lookup: `GET /v1/issuers/{issuer_did}/schemas/{schema_id}`
- Credential issuance: `POST /v1/credentials`
- Presentation: `POST /v1/presentations`
- Verification: `POST /v1/verify` (public)
- Status: `POST /v1/credentials/{credential_id}/revoke|suspend|reinstate`

The public API contract currently describes `/health` and `/openapi.yaml`; the warm-up document's example for listing DIDs and some other route details must be reconciled against the current deployed OpenAPI before use. No live DID, schema, issuer, or credential has been created by the M1 work.

SETHU's OpenAPI description says its platform keeps DID private keys custodially and does not put personal data on chain. AVYAV will still send only the minimum permitted claims and salted record digests, per the master prompt. SETHU's exact ledger/transaction metadata is not assumed or fabricated.
