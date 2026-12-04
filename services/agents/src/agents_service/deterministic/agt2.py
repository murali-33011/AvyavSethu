"""Deterministic handlers for all 4 AGT-2 (Custody & Audit, D15) triggers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..hashing import sha256_text
from ..schemas import AnomalyItem, CheckItem, FindingItem, UntrustedDocument
from ..validation.trigger_fields import (
    A2CompileAuditTrailContext,
    A2ConservationCheckContext,
    A2DispatchWindowContext,
    A2TransportMonitorContext,
)
from .agt1 import DeterministicOutcome
from .reports import build_audit_trail_report, build_dispatch_window_report, format_iso_utc
from .templates import default_note_from_facts


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _run_dispatch_window(ctx: A2DispatchWindowContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    report = build_dispatch_window_report(ctx)
    opens_at = _to_utc(ctx.s7.preservationLimits.opensAt)
    closes_at = _to_utc(ctx.s7.preservationLimits.closesAt)
    window_valid = opens_at < closes_at

    checks = [
        CheckItem(
            name="preservationLimitsPresent",
            result="pass",
            detail=f"Copied S7 preservationLimits for {ctx.s7.organType}: {report['opensAt']} to {report['closesAt']}.",
        ),
        CheckItem(
            name="dispatchWindowOrderValid",
            result="pass" if window_valid else "fail",
            detail=f"opensAt ({report['opensAt']}) {'<' if window_valid else '>='} closesAt ({report['closesAt']}).",
        ),
    ]

    note = default_note_from_facts(
        "a2.dispatch_window",
        sum(1 for c in checks if c.result == "pass"),
        len(checks),
        [],
        len(anomalies),
        0,
        0,
    )
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=anomalies,
        refusals=[],
        proposedAlerts=[],
        report=report,
        note_text=note,
        facts_for_llm={
            "trigger": "a2.dispatch_window",
            "organType": ctx.s7.organType,
            "opensAt": report["opensAt"],
            "closesAt": report["closesAt"],
            "windowValid": window_valid,
        },
    )


def _run_transport_monitor(ctx: A2TransportMonitorContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    checks: list[CheckItem] = []
    observed_anomalies = list(anomalies)

    ordered = sorted(ctx.custodyEntries, key=lambda e: (e.seq, _to_utc(e.at)))
    gap_detected = False
    chain_obs_detected = False

    for idx, entry in enumerate(ordered):
        if idx > 0:
            prev = ordered[idx - 1]
            if entry.seq != prev.seq + 1:
                gap_detected = True
                observed_anomalies.append(
                    AnomalyItem(
                        code="CustodySequenceGap",
                        location=f"custodyEntries[{idx}].seq",
                        excerptSha256=sha256_text(f"prev={prev.seq},curr={entry.seq}"),
                    )
                )
            if entry.prevHash is not None and entry.prevHash != prev.entryHash:
                chain_obs_detected = True
                observed_anomalies.append(
                    AnomalyItem(
                        code="HashChainDiscontinuity",
                        location=f"custodyEntries[{idx}].prevHash",
                        excerptSha256=sha256_text(f"{entry.seq}:{entry.prevHash}!={prev.entryHash}"),
                    )
                )

    checks.append(
        CheckItem(
            name="custodySequenceContiguous",
            result="fail" if gap_detected else "pass",
            detail=(
                f"{len(ordered)} custody entries checked without sequence gaps."
                if not gap_detected
                else "Observed sequence gap or duplicate seq in custodyEntries (backend verifier authoritative)."
            ),
        )
    )
    checks.append(
        CheckItem(
            name="custodyPrevHashObserved",
            result="warn" if chain_obs_detected else "pass",
            detail=(
                "All consecutive custodyEntries prevHash values match prior entryHash."
                if not chain_obs_detected
                else "Observed prevHash mismatch in custodyEntries (backend verifier authoritative)."
            ),
        )
    )

    missing_cosigns = [i for i, cp in enumerate(ctx.checkpoints) if not cp.witnessCosigned]
    for idx in missing_cosigns:
        cp = ctx.checkpoints[idx]
        observed_anomalies.append(
            AnomalyItem(
                code="MissingWitnessCosign",
                location=f"checkpoints[{idx}]",
                excerptSha256=sha256_text(cp.rootHash),
            )
        )
    checks.append(
        CheckItem(
            name="checkpointsWitnessCosigned",
            result="fail" if missing_cosigns else "pass",
            detail=(
                f"All {len(ctx.checkpoints)} checkpoint(s) have WIT cosign."
                if not missing_cosigns
                else f"{len(missing_cosigns)} checkpoint(s) missing WIT cosign."
            ),
        )
    )

    opens_at = _to_utc(ctx.dispatchWindow.opensAt)
    closes_at = _to_utc(ctx.dispatchWindow.closesAt)
    now_utc = _to_utc(ctx.now)
    past_window = now_utc > closes_at or any(
        _to_utc(e.at) > closes_at or _to_utc(e.at) < opens_at for e in ordered
    )
    if past_window:
        observed_anomalies.append(
            AnomalyItem(
                code="DispatchWindowExceeded",
                location="dispatchWindow",
                excerptSha256=sha256_text(f"now={format_iso_utc(now_utc)},closesAt={format_iso_utc(closes_at)}"),
            )
        )
    checks.append(
        CheckItem(
            name="withinDispatchWindow",
            result="fail" if past_window else "pass",
            detail=(
                f"Transport timestamps within window {format_iso_utc(opens_at)}..{format_iso_utc(closes_at)}."
                if not past_window
                else f"Observed transport timestamp or now ({format_iso_utc(now_utc)}) outside dispatch window."
            ),
        )
    )

    note = default_note_from_facts(
        "a2.transport_monitor",
        sum(1 for c in checks if c.result == "pass"),
        len(checks),
        [],
        len(observed_anomalies),
        0,
        0,
    )
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=observed_anomalies,
        refusals=[],
        proposedAlerts=[],
        report=None,
        note_text=note,
        facts_for_llm={
            "trigger": "a2.transport_monitor",
            "checks": [c.model_dump() for c in checks],
            "anomalyCodes": [a.code for a in observed_anomalies],
        },
    )


def _run_conservation_check(ctx: A2ConservationCheckContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    checks: list[CheckItem] = []
    findings: list[FindingItem] = []

    for idx, organ in enumerate(ctx.organs):
        if organ.s9 is None:
            checks.append(
                CheckItem(
                    name=f"organ.{organ.organId}.finalDisposition",
                    result="fail",
                    detail=f"Organ {organ.organId} (s7Ref={organ.s7Ref}) has no S9 final disposition.",
                )
            )
            findings.append(
                FindingItem(
                    findingCode="OrganUnaccounted",
                    severity="critical",
                    summary=f"Retrieved organ {organ.organId} has an S7 record without a corresponding S9 disposition.",
                    evidenceRefs=[f"organs[{idx}].s7Ref"],
                    suggestedHumanAction="Coordinator and WIT to account for final disposition of the retrieved organ.",
                )
            )
            continue

        disp_norm = organ.s9.dispositionType.strip().lower()
        if disp_norm == "authoriseddiscard":
            signer_count = organ.s9.discardSignerCount if organ.s9.discardSignerCount is not None else 0
            discard_ok = signer_count >= 2
            checks.append(
                CheckItem(
                    name=f"organ.{organ.organId}.discardSigners>=2",
                    result="pass" if discard_ok else "fail",
                    detail=f"AuthorisedDiscard for {organ.organId} has discardSignerCount={signer_count}.",
                )
            )
            if not discard_ok:
                findings.append(
                    FindingItem(
                        findingCode=None,
                        severity="warning",
                        summary=f"AuthorisedDiscard for organ {organ.organId} lists fewer than 2 discard signers ({signer_count}).",
                        evidenceRefs=[f"organs[{idx}].s9.discardSignerCount"],
                        suggestedHumanAction="Coordinator to verify dual-signer discard attestation.",
                    )
                )
        else:
            if organ.s8RecipientRefHash and organ.s9.recipientRefHash:
                recipient_match = organ.s8RecipientRefHash.strip().lower() == organ.s9.recipientRefHash.strip().lower()
            else:
                recipient_match = organ.s8RecipientRefHash == organ.s9.recipientRefHash

            checks.append(
                CheckItem(
                    name=f"organ.{organ.organId}.recipientMatchesS8",
                    result="pass" if recipient_match else "fail",
                    detail=(
                        f"Organ {organ.organId} S9 recipientRefHash matches S8."
                        if recipient_match
                        else f"Organ {organ.organId} S9 recipientRefHash differs from S8 recipientRefHash."
                    ),
                )
            )
            if not recipient_match:
                findings.append(
                    FindingItem(
                        findingCode="RecipientMismatch",
                        severity="critical",
                        summary=f"Organ {organ.organId} S9 recipientRefHash differs from S8 allocation recipientRefHash.",
                        evidenceRefs=[f"organs[{idx}].s8RecipientRefHash", f"organs[{idx}].s9.recipientRefHash"],
                        suggestedHumanAction="Coordinator and GV to review organ allocation vs disposition records.",
                    )
                )

    note = default_note_from_facts(
        "a2.conservation_check",
        sum(1 for c in checks if c.result == "pass"),
        len(checks),
        [f.summary for f in findings],
        len(anomalies),
        0,
        0,
    )
    return DeterministicOutcome(
        checks=checks,
        findings=findings,
        anomalies=anomalies,
        refusals=[],
        proposedAlerts=[],
        report=None,
        note_text=note,
        facts_for_llm={
            "trigger": "a2.conservation_check",
            "checks": [c.model_dump() for c in checks],
            "findings": [f.summary for f in findings],
        },
    )


def _run_compile_audit_trail(ctx: A2CompileAuditTrailContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    ordered = sorted(ctx.events, key=lambda e: (e.seq, format_iso_utc(e.at), e.entryHash))
    observed_anomalies = list(anomalies)
    discontinuity_seqs: list[int] = []

    for idx, event in enumerate(ordered):
        if idx > 0:
            prev = ordered[idx - 1]
            if event.prevHash != prev.entryHash:
                discontinuity_seqs.append(event.seq)
                observed_anomalies.append(
                    AnomalyItem(
                        code="HashChainDiscontinuity",
                        location=f"events[seq={event.seq}].prevHash",
                        excerptSha256=sha256_text(f"{event.seq}:{event.prevHash}!={prev.entryHash}"),
                    )
                )

    report = build_audit_trail_report(ctx, discontinuity_seqs)
    checks = [
        CheckItem(
            name="auditEventsOrderedBySeq",
            result="pass",
            detail=f"Sorted {len(ordered)} audit event(s) by seq.",
        ),
        CheckItem(
            name="auditPrevHashContinuityObserved",
            result="warn" if discontinuity_seqs else "pass",
            detail=(
                "No prevHash discontinuities observed."
                if not discontinuity_seqs
                else f"Observed prevHash discontinuities at seq {discontinuity_seqs} (backend chain code authoritative)."
            ),
        ),
    ]

    note = default_note_from_facts(
        "a2.compile_audit_trail",
        sum(1 for c in checks if c.result == "pass"),
        len(checks),
        [],
        len(observed_anomalies),
        0,
        0,
    )
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=observed_anomalies,
        refusals=[],
        proposedAlerts=[],
        report=report,
        note_text=note,
        facts_for_llm={
            "trigger": "a2.compile_audit_trail",
            "eventCount": len(ordered),
            "discontinuitySeqs": discontinuity_seqs,
        },
    )


def execute_agt2(
    trigger: str,
    validated_context: Any,
    _: list[UntrustedDocument],
    anomalies: list[AnomalyItem],
) -> DeterministicOutcome:
    """Dispatch validated context to the corresponding AGT-2 trigger handler."""
    if trigger == "a2.dispatch_window":
        return _run_dispatch_window(validated_context, anomalies)
    if trigger == "a2.transport_monitor":
        return _run_transport_monitor(validated_context, anomalies)
    if trigger == "a2.conservation_check":
        return _run_conservation_check(validated_context, anomalies)
    if trigger == "a2.compile_audit_trail":
        return _run_compile_audit_trail(validated_context, anomalies)
    raise ValueError(f"Unsupported AGT-2 trigger: {trigger}")

