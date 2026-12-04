# SETHU API contract notes

Inspected the deployed SETHU OpenAPI document on 2026-12-04. The live adapter is based on that contract.

- Public DID resolution: `GET /v1/resolve/{did}`
- Authenticated schema lookup: `GET /v1/schemas/{schema_id}`
- Authenticated issuer approval lookup: `GET /v1/issuers/{issuer_did}/schemas/{schema_id}`
- Credential issuance: `POST /v1/credentials`
- Authoritative credential read-back: `GET /v1/credentials/{credential_id}`
- Credential status: `GET /v1/credentials/{credential_id}/status`
- Presentation: `POST /v1/presentations`
- Verification: `POST /v1/verify` (public)
- Status writes: `POST /v1/credentials/{credential_id}/revoke|suspend|reinstate`

The issue request uses `issuer_did`, `schema_id`, `holder_did`, `claims`, and optional `valid_until`. Immediately before issuance, the adapter rechecks that the schema is active, the issuer/schema pair is approved, and both issuer and holder DIDs resolve to the expected DID documents. The API returns a credential ID and compact credential. The adapter reads the credential back and verifies it through `/v1/verify` before it records local success.

The presentation request uses `credential_id`, `holder_did`, `disclose`, `nonce`, and `audience`. The returned presentation is verified through `/v1/verify` with the same nonce and audience. Selective disclosure is accepted only when supported by the stored credential format.

The status response contains `revoked` and `suspended` booleans. Local status is updated only from an authoritative SETHU response.

SETHU calls use the team's API key in the server-side bearer authorization header. The key is not sent to the browser or agent container. Redirects are rejected, requests time out, 401 stops further calls, `KEY_PAUSED` opens a circuit breaker, and 429 is surfaced without an automatic retry. A write request is never automatically retried because a timeout may occur after the remote side has committed it.

The SETHU OpenAPI description says the platform keeps DID private keys custodially and does not put personal data on chain. AVYAV still sends only the minimum permitted claims and salted record digests. Exact transaction metadata is not fabricated.

Live issuance, presentations and status writes remain independently disabled by default. A controlled synthetic acceptance test and explicit operator approval are required before enabling any of those writes.
