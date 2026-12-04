# UI/UX follow-up acceptance

## Changes
- Removed the per-IP presenter PIN failed-attempt lockout. Invalid PINs consistently return HTTP 401; correct PIN remains accepted after repeated failures. Constant-time comparison remains. The independent API-wide request budget is unchanged.
- Removed the top synthetic-demonstration banner and the top SETHU approval-gate label. The legal/clinical disclaimer remains in the footer/sidebar.
- Kept the left navigation fixed and constrained registry, credential, ledger and custody content to the viewport, with scrolling contained to their own data regions.
- Applied consistent rounded, elevated button, tab, navigation, form-control and copy-control styling.
- Published guest port 8000 to web container port 3000 for the existing VirtualBox NAT forwarding rule, while retaining port 3000 for native local access.
- Added fresh-clone Docker Compose instructions for Windows, Linux and macOS to the root README.

## Verification
- API TypeScript production build: passed.
- Web Next.js production build and type check: passed.
- API, SETHU-client and shared-package tests: 47 passed (7 + 15 + 25), including repeated invalid PIN and subsequent correct PIN acceptance.
- Runtime PIN check: 12 invalid attempts returned HTTP 401; the correct PIN then returned HTTP 200.
- Runtime health: API healthy, database connected, local Compose mode `live`; issuance, presentation and status-write gates remain `false` in `.env`.
- Web HTTP checks: port 3000 returned 200; port 8000 returned 200.
- Browser viewport audit: no page-level horizontal or vertical overflow at 1920×900 or 1366×650 for Case Operations, Trust Registry, Credential Inspector, Ledger Explorer or Custody View. Inner data lists remain independently scrollable.
- Compose configuration validation and `git diff --check`: passed.
- No SETHU write operation was performed during this UI work.

Screenshots and viewport measurements are in `before/` and `inspect/`.
