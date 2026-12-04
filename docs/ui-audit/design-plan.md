# AVYAV SETHU UI redesign plan

## Direction
A calm clinical-governance console. The information architecture prioritises case selection, the current rule-checked stage and the evidence needed for the next action. Dense evidence stays in bounded panes rather than shrinking the type.

## Colour tokens
- `canvas`: cool neutral workspace background (`#f3f5f9`)
- `surface`: white work surfaces (`#ffffff`)
- `line`: cool structural border (`#e2e6ef`)
- `ink`: primary text (`#20283a`)
- `muted`: secondary text (`#697487`)
- `accent`: indigo actions and selected navigation (`#4d4be5`)
- Semantic green, amber and red are reserved for verified, gated and failed states.
- Source tags are consistent: SETHU blue, AVYAV indigo, AGENT green, SIMULATED violet.

## Type roles
DM Sans for interface text; DM Mono for hashes, IDs and technical values. Body text 14px minimum, table text 13px minimum, captions 12px minimum. IDs and hashes use tabular/monospace presentation and truncation with full values available through the title tooltip.

## Page wireframes

### Case operations
```text
┌ Sidebar ┬ Header: title / mode / presenter lock ───────────────────────────┐
│        ├ Synthetic-data notice ───────────────────────────────────────────┤
│        ├ S1 scenario ┬ S2 scenario ┬ S3 scenario ┬ S4 scenario ───────────┤
│        ├ Case register ┬ Selected case + workflow ┬ Scenario/Record/Proof/Agents tabs ┤
│        └ Footer ──────────────────────────────────────────────────────────┘
```

### Trust registry
```text
┌ Sidebar ┬ Header + subtitle ──────────────────────────────────────────────┐
│        ├ DID / schema / approval counters ────────────────────────────────┤
│        ├ Issuers ┬ Holders ┬ Verifiers ───────────────────────────────────┤
│        └ Issuer-by-schema approval matrix ────────────────────────────────┘
```

### Credential inspector
```text
┌ Sidebar ┬ Header + subtitle ──────────────────────────────────────────────┐
│        ├ Credential list + filters/selection ┬ Verify report ────────────┤
│        └ Verified presentations ─────────────────────────────────────────┘
```

### Ledger explorer
```text
┌ Sidebar ┬ Header + subtitle ──────────────────────────────────────────────┐
│        ├ Chain health / verify action ───────────────────────────────────┤
│        └ Internally scrolling entries with current and predecessor hashes ┘
```

### Custody view
```text
┌ Sidebar ┬ Header + subtitle ──────────────────────────────────────────────┐
│        ├ Case / event count / chain status ──────────────────────────────┤
│        └ Signed custody event timeline ─────────────────────────────────┘
```

## Principles
1. Keep every existing action and source label; no invented metrics or synthetic results.
2. Use a three-pane master/detail/workspace layout for case operations.
3. Use tabs for secondary case tools and bounded internal scrolling for long lists.
4. Keep presenter access visible in the header; never store the PIN in browser storage.
5. Use plain-language next-step guidance and explain disabled prerequisites.
6. Use semantic colour with text labels; do not rely on colour alone.
7. Motion is limited to short state transitions and respects reduced-motion preferences.

## Default-pattern review and revisions
- Replaced the single long column with a fixed-height application shell, scenario strip and three-pane workspace.
- Replaced the stacked case labs with Scenario, Record, Proof trace and Agents tabs.
- Moved presenter PIN access into a persistent header lock/popover.
- Replaced raw scenario JSON as the default with a readable summary and an explicit Raw JSON toggle.
- Replaced the raw credential pipeline with six labelled stages and state cues.
- Avoided repeated shadowed cards and gradient backgrounds; borders and surface tint establish hierarchy.
- Kept a single indigo action family and reserved semantic colours for status/check outcomes.
