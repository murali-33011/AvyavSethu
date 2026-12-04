# UI inventory

Audit baseline: `app/build` source plus the currently deployed `origin/main` frontend, because the host-visible Docker app is built from the latter. Screenshots in `before/` capture the case-operations route at the requested viewport sizes. The referenced `docs/prompts/01_MASTER_PROMPT_APP.md` is not present in `app/build` or `main`; this inventory therefore follows the actual frontend/API contracts.

## Case operations

### Panels and data
- Four scenario selectors: S1 standard donation pathway, S2 consent withdrawal, S3 medical ineligibility, S4 Form 8 integrity breach; each shows the scenario summary and current case state when present.
- Case register: total/visible case count, search by label/ID/scenario/state, scenario filter, case label, case ID prefix, scenario, current state, case selection.
- Case creation: scenario selector, label input, presenter PIN prerequisite.
- Selected case: full case ID, scenario, version, state.
- Deterministic workflow: Registered, BSDCertified, ConsentRecorded, GateGranted.
- Board signer references when the case is at ConsentRecorded.
- Next-step guidance derived from the selected scenario and workflow state.

### Actions and controls
- Open/create each scenario case.
- Select a case.
- Create a synthetic case.
- Register case, record BSD certification, record consent, evaluate surgical gate, begin custody transit.
- Presenter PIN lock/unlock control.
- S1: registry signature validity, patient-name match, registry outcome, manual cross-check, Verify kinship.
- S2: withdrawal timing (before BSD, after S5, after S6, after incision), Record withdrawal.
- S3: lab signer roster, vault digest match, two physician signer references, Record unsuitable result.
- S4: original Form 8 editor, Commit original, working-copy editor, Check for tampering.
- Scenario result summary and Raw JSON view.
- Synthetic pledge JSON editor, Encrypt and commit record, record hash/domain/pseudonym, credential pipeline.
- Issue mock or real SETHU credential subject to system gates, read-back checks, credential status, selective presentation, suspend, revoke, reinstate.
- Proof checks with source tags and reason text; ledger chain verification state.
- AGT-1 compliance review and AGT-2 audit summary; advisory output, checks, findings, input/report hashes.

## Trust registry
- PIN-protected read-only route.
- Counts for production DIDs, active schemas and approved issuer/schema pairs.
- DID records grouped by Issuer, Holder and Verifier; entity, role, DID.
- Issuer/schema approval matrix.

## Credential inspector
- PIN-protected read-only route.
- Credential list with schema, credential ID, case reference and status.
- Verify action and report with all checks and reasons.
- Verified presentations with audience, credential reference and disclosed claim names.

## Ledger explorer
- PIN-protected read-only route.
- Chain-validity state and immutable entry count.
- Verify chain action.
- Entry sequence, event type, actor, timestamp, entry hash and predecessor hash.

## Custody view
- PIN-protected read-only route for the selected case.
- Selected case reference, custody event count and chain status.
- Custody event timeline with organ reference, state, actor, timestamp and event hash.

## Shared shell
- Sidebar navigation: Case operations, Trust registry, Credential inspector, Ledger explorer, Custody view.
- Mode chip and live write-gate status.
- Synthetic-data notice and SETHU approval gate notice.
- Error feedback and legal/clinical demo disclaimer.
- Source tags: SETHU, AVYAV, AGENT, SIMULATED.

## Audit limitations / dependencies
- `docs/prompts/01_MASTER_PROMPT_APP.md` is missing from the required base branch.
- The deployed `main` UI includes AGT-1/AGT-2 controls and the live system-flags display; those are not present in `app/build`. The redesign retains the deployed controls, but the PR target branch must receive the already-existing agent API integration separately before merge/deployment.
- The existing frontend does not expose a separate Form 8 diff endpoint or custody role-specific presentation data. No backend changes were made to invent either capability.

### Data that the current API does not expose
- Full DID documents are not returned by `/api/registry`; the UI displays registered DID identifiers and available role metadata only.
- Decoded credential headers, payload claims and disclosure metadata are not returned by `/api/credentials` or the verification response; the UI shows the indexed credential metadata, presentations and available verification checks only.
- The ledger API exposes entry timestamps and hashes but no distinct `last verified at` timestamp; the UI does not invent one.
- The custody API exposes the event chain but not separate transport-scan versus receiving-operating-room disclosure payloads; the UI does not fabricate either view.

### Follow-up usability fixes
- Presenter PIN attempts no longer have a per-IP failed-attempt lockout. Invalid values return HTTP 401 consistently; constant-time comparison remains. The independent API-wide request budget remains enabled.
- The synthetic-demo/fictional-record banner and the top-right SETHU approval-gate banner text have been removed from the page header. The application disclaimer remains in the footer and sidebar.
- Sidebar navigation remains fixed while each inspector constrains its own lists/tables to the available viewport and scrolls those regions internally.
- Buttons, tabs, navigation items, copy controls, scenario cards and form fields use a consistent rounded, layered interaction style with hover/focus states.
- Compose exposes guest port 8000 as an alias for the web container's port 3000 to support the existing VirtualBox host-8000 to guest-8000 forwarding rule.
