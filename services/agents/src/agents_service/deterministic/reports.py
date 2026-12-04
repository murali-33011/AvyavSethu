"""Stable, canonical deterministic report builders."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..validation.trigger_fields import (
    A1PregateReportContext,
    A2CompileAuditTrailContext,
    A2DispatchWindowContext,
)
from .templates import sanitize_factual_text


def format_iso_utc(dt: datetime) -> str:
    """Format a datetime consistently in UTC ISO-8601 Z representation."""
    if dt.tzinfo is None:
        utc_dt = dt.replace(tzinfo=timezone.utc)
    else:
        utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_pregate_report(ctx: A1PregateReportContext) -> dict[str, Any]:
    """Build a stable pre-gate report suitable for S6.preGateReportHash."""
    precondition_order = ("s1Lookup", "s3", "s4", "s5")
    precondition_items = []
    all_preconditions_met = True

    for key in precondition_order:
        item = getattr(ctx.preconditions, key)
        met = item.status.strip().lower() in {"verified", "valid", "pass", "passed", "complete", "completed", "ok"}
        if not met:
            all_preconditions_met = False
        precondition_items.append(
            {
                "kind": "precondition",
                "key": key,
                "status": item.status,
                "verifiedAt": format_iso_utc(item.verifiedAt) if item.verifiedAt is not None else None,
                "checkSummary": item.checkSummary or "",
                "pass": met,
            }
        )

    sorted_rules = sorted(ctx.ruleResults, key=lambda r: r.rule)
    rule_items = [
        {
            "kind": "rule",
            "key": r.rule,
            "pass": r.pass_,
        }
        for r in sorted_rules
    ]
    all_rules_passed = all(r.pass_ for r in sorted_rules)

    passed_rules_count = sum(1 for r in sorted_rules if r.pass_)
    summary = sanitize_factual_text(
        f"Pre-gate assessment for stage {ctx.caseState}: "
        f"{sum(1 for i in precondition_items if i['pass'])}/{len(precondition_items)} preconditions verified, "
        f"{passed_rules_count}/{len(rule_items)} rules passed."
    )

    return {
        "stageRef": ctx.caseState,
        "allPreconditionsMet": all_preconditions_met,
        "allRulesPassed": all_rules_passed,
        "items": precondition_items + rule_items,
        "summary": summary,
    }


def build_dispatch_window_report(ctx: A2DispatchWindowContext) -> dict[str, Any]:
    """Copy opensAt and closesAt directly from S7 preservationLimits."""
    return {
        "opensAt": format_iso_utc(ctx.s7.preservationLimits.opensAt),
        "closesAt": format_iso_utc(ctx.s7.preservationLimits.closesAt),
    }


def build_audit_trail_report(
    ctx: A2CompileAuditTrailContext,
    discontinuity_seqs: list[int],
) -> dict[str, Any]:
    """Build deterministic timeline and summary in seq order."""
    ordered_events = sorted(ctx.events, key=lambda e: (e.seq, format_iso_utc(e.at), e.entryHash))
    timeline = [
        {
            "seq": event.seq,
            "at": format_iso_utc(event.at),
            "actorRole": event.actorRole,
            "action": event.action,
            "entryHash": event.entryHash,
            "prevHash": event.prevHash,
        }
        for event in ordered_events
    ]
    summary = sanitize_factual_text(
        f"Compiled {len(timeline)} audit event(s), {len(ctx.caseStateHistory)} state transition(s), "
        f"and {len(ctx.s10Refs)} S10 reference(s); "
        f"{len(discontinuity_seqs)} prevHash discontinuity/discontinuities observed."
    )
    return {
        "timeline": timeline,
        "caseStateHistory": ctx.caseStateHistory,
        "s10Refs": ctx.s10Refs,
        "discontinuityCount": len(discontinuity_seqs),
        "summary": summary,
    }

