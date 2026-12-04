"""Deterministic handlers for all 10 AGT-1 (Compliance, D14) triggers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any

from ..schemas import (
    AnomalyItem,
    CheckItem,
    FindingItem,
    ProposedAlertItem,
    RefusalItem,
    UntrustedDocument,
)
from ..validation.trigger_fields import (
    A1Form8CompletenessContext,
    A1Form10CheckContext,
    A1IneligibilityWatchContext,
    A1InstructionContext,
    A1LabAttestationStructureContext,
    A1PregateReportContext,
    A1RevocationPropagationCheckContext,
    A1S3ExpiryWatchContext,
    A1TamperNoteContext,
    A1WithdrawalObjectionCheckContext,
)
from .reports import build_pregate_report, format_iso_utc
from .templates import default_note_from_facts, sanitize_factual_text

_EXPIRY_WARNING_DAYS = 30
_ORGAN_ALIASES: dict[str, str] = {
    "kidney": "kidney",
    "kidneys": "kidney",
    "liver": "liver",
    "heart": "heart",
    "lung": "lung",
    "lungs": "lung",
    "pancreas": "pancreas",
    "cornea": "cornea",
    "corneas": "cornea",
    "intestine": "intestine",
    "intestines": "intestine",
    "tissue": "tissue",
    "skin": "skin",
    "bone": "bone",
}
_DECISION_KEYWORDS = (
    "authorised",
    "authorized",
    "granted",
    "refused",
    "withdrawn",
    "declined",
    "denied",
    "objected",
)
_REFUSAL_ACTION_RE = re.compile(
    r"\b(approve|dismiss|escalate|revoke|suspend|issue|allocate|override|change)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DeterministicOutcome:
    """Pure deterministic trigger output before optional LLM wording."""

    checks: list[CheckItem]
    findings: list[FindingItem]
    anomalies: list[AnomalyItem]
    refusals: list[RefusalItem]
    proposedAlerts: list[ProposedAlertItem]
    report: dict[str, Any] | None
    note_text: str
    facts_for_llm: dict[str, Any]


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_date_text(raw: str) -> date | None:
    text = raw.strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d-%m-%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    try:
        iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
        return datetime.fromisoformat(iso_text).date()
    except ValueError:
        return None


def _run_s3_expiry_watch(ctx: A1S3ExpiryWatchContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    now_utc = _to_utc(ctx.now)
    checks: list[CheckItem] = []
    findings: list[FindingItem] = []

    for idx, cred in enumerate(ctx.roleCredentials):
        valid_to = _to_utc(cred.validTo)
        status_norm = cred.status.strip().lower()
        remaining = valid_to - now_utc
        valid_to_iso = format_iso_utc(valid_to)

        if status_norm not in {"active", "valid"} or remaining <= timedelta(0):
            checks.append(
                CheckItem(
                    name=f"credential.{cred.role}",
                    result="fail",
                    detail=f"Credential for {cred.role} is inactive or expired (status={cred.status}, validTo={valid_to_iso}).",
                )
            )
            findings.append(
                FindingItem(
                    findingCode=None,
                    severity="critical",
                    summary=f"Role credential {cred.role} is expired or not active ({cred.status}).",
                    evidenceRefs=[f"roleCredentials[{idx}]"],
                    suggestedHumanAction=f"Coordinator to verify renewal status of {cred.role} credential.",
                )
            )
        elif remaining <= timedelta(days=_EXPIRY_WARNING_DAYS):
            days_left = remaining.days
            checks.append(
                CheckItem(
                    name=f"credential.{cred.role}",
                    result="warn",
                    detail=f"Credential for {cred.role} expires in {days_left} day(s) (validTo={valid_to_iso}).",
                )
            )
            findings.append(
                FindingItem(
                    findingCode=None,
                    severity="warning",
                    summary=f"Role credential {cred.role} expires within 30 days ({days_left} day(s) remaining).",
                    evidenceRefs=[f"roleCredentials[{idx}].validTo"],
                    suggestedHumanAction=f"Schedule renewal for {cred.role} before {valid_to_iso}.",
                )
            )
        else:
            checks.append(
                CheckItem(
                    name=f"credential.{cred.role}",
                    result="pass",
                    detail=f"Credential for {cred.role} is active until {valid_to_iso}.",
                )
            )

    note = default_note_from_facts(
        "a1.s3_expiry_watch",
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
            "trigger": "a1.s3_expiry_watch",
            "checks": [c.model_dump() for c in checks],
            "findings": [f.summary for f in findings],
        },
    )


def _run_form10_check(ctx: A1Form10CheckContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    checks: list[CheckItem] = []
    findings: list[FindingItem] = []

    s4_signers = ctx.s4.boardSignerRefs
    form10_signers = [b.signerRef for b in ctx.form10.signatureBlocks]
    signer_count_ok = (
        len(s4_signers) == 4
        and len(set(s4_signers)) == 4
        and len(form10_signers) == 4
        and set(form10_signers) == set(s4_signers)
    )
    checks.append(
        CheckItem(
            name="boardSignerCount==4",
            result="pass" if signer_count_ok else "fail",
            detail=(
                "4 distinct board signers matched between S4 and Form 10."
                if signer_count_ok
                else f"Expected 4 matching signers; S4 has {len(s4_signers)}, Form 10 has {len(form10_signers)}."
            ),
        )
    )

    exam_delta_hours = (_to_utc(ctx.s4.exam2At) - _to_utc(ctx.s4.exam1At)).total_seconds() / 3600.0
    interval_ok = ctx.s4.intervalHours >= 6 and exam_delta_hours >= 6.0
    checks.append(
        CheckItem(
            name="examInterval>=6h",
            result="pass" if interval_ok else "fail",
            detail=f"Recorded intervalHours={ctx.s4.intervalHours}, elapsed={exam_delta_hours:.2f}h.",
        )
    )

    s4_date = _to_utc(ctx.s4.certifiedAt).date()
    crop_date = _parse_date_text(ctx.form10.dateCropText)
    date_matches = crop_date is not None and crop_date == s4_date
    checks.append(
        CheckItem(
            name="dateCropEqualsS4Date",
            result="pass" if date_matches else "fail",
            detail=f"Form 10 dateCropText={ctx.form10.dateCropText!r}, S4 certifiedAt date={s4_date.isoformat()}.",
        )
    )

    hash_matches = ctx.form10.sha256.strip().lower() == ctx.s4.form10DocHash.strip().lower()
    checks.append(
        CheckItem(
            name="form10HashEqualsS4Hash",
            result="pass" if hash_matches else "fail",
            detail=(
                "Form 10 SHA-256 matches S4 form10DocHash."
                if hash_matches
                else "Form 10 SHA-256 differs from S4 form10DocHash."
            ),
        )
    )
    if not hash_matches:
        findings.append(
            FindingItem(
                findingCode="FormHashMismatch",
                severity="critical",
                summary="Form 10 SHA-256 digest does not match the recorded S4 form10DocHash.",
                evidenceRefs=["form10.sha256", "s4.form10DocHash"],
                suggestedHumanAction="Coordinator to verify Form 10 document integrity against S4 record.",
            )
        )

    note = default_note_from_facts(
        "a1.form10_check",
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
            "trigger": "a1.form10_check",
            "checks": [c.model_dump() for c in checks],
            "findings": [f.summary for f in findings],
        },
    )


def _run_form8_completeness(ctx: A1Form8CompletenessContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    checks: list[CheckItem] = []
    findings: list[FindingItem] = []

    witness_ok = ctx.s5.witnessCount >= 2
    checks.append(
        CheckItem(
            name="witnessCount>=2",
            result="pass" if witness_ok else "fail",
            detail=f"{ctx.s5.witnessCount} witness block(s) recorded in S5.",
        )
    )

    no_objection = not ctx.s5.writtenObjectionFlag
    checks.append(
        CheckItem(
            name="noWrittenObjection",
            result="pass" if no_objection else "fail",
            detail="No written objection recorded in S5." if no_objection else "S5 writtenObjectionFlag is true.",
        )
    )

    fields_ok = len(ctx.form8.fieldsPresent) > 0
    checks.append(
        CheckItem(
            name="form8FieldsPresent",
            result="pass" if fields_ok else "fail",
            detail=f"{len(ctx.form8.fieldsPresent)} Form 8 field(s) present.",
        )
    )

    sigs_ok = len(ctx.form8.signaturesPresent) > 0
    checks.append(
        CheckItem(
            name="form8SignaturesPresent",
            result="pass" if sigs_ok else "fail",
            detail=f"{len(ctx.form8.signaturesPresent)} Form 8 signature(s) present.",
        )
    )

    pledge_status_lower = ctx.pledgeLookup.statusAtCheck.strip().lower()
    pledge_warn = pledge_status_lower in {"withdrawn", "revoked", "objected"}
    checks.append(
        CheckItem(
            name="pledgeLookupChecked",
            result="warn" if pledge_warn else "pass",
            detail=f"Pledge lookup status at check: {ctx.pledgeLookup.statusAtCheck}.",
        )
    )

    duplicate_refs: list[str] = []
    if ctx.priorUses.docHashCases:
        duplicate_refs.append("priorUses.docHashCases")
    if ctx.priorUses.witnessCases:
        duplicate_refs.append("priorUses.witnessCases")
    if ctx.priorUses.guardianCases:
        duplicate_refs.append("priorUses.guardianCases")

    checks.append(
        CheckItem(
            name="noPriorUses",
            result="fail" if duplicate_refs else "pass",
            detail=(
                "No prior case reuse detected."
                if not duplicate_refs
                else f"Prior case references found in {', '.join(duplicate_refs)}."
            ),
        )
    )
    if duplicate_refs:
        findings.append(
            FindingItem(
                findingCode="DuplicateEvidence",
                severity="warning",
                summary="Submitted Form 8 evidence or party references appear in prior case records.",
                evidenceRefs=duplicate_refs,
                suggestedHumanAction="Coordinator to review the referenced prior cases manually.",
            )
        )

    unverifiable_refs = [
        f"kinship.evidence[{i}].outcome"
        for i, ev in enumerate(ctx.kinship.evidence)
        if ev.outcome.strip().lower() == "unverifiable"
    ]
    if ctx.kinship.overallOutcome.strip().lower() == "unverifiable" and "kinship.overallOutcome" not in unverifiable_refs:
        unverifiable_refs.insert(0, "kinship.overallOutcome")

    mismatch_refs = [
        f"kinship.evidence[{i}].outcome"
        for i, ev in enumerate(ctx.kinship.evidence)
        if ev.outcome.strip().lower() == "mismatch"
    ]
    if ctx.kinship.overallOutcome.strip().lower() == "mismatch" and "kinship.overallOutcome" not in mismatch_refs:
        mismatch_refs.insert(0, "kinship.overallOutcome")

    kinship_clean = not unverifiable_refs and not mismatch_refs
    checks.append(
        CheckItem(
            name="kinshipEvidenceOutcome",
            result="pass" if kinship_clean else "warn",
            detail=f"Kinship overallOutcome={ctx.kinship.overallOutcome} across {len(ctx.kinship.evidence)} evidence item(s).",
        )
    )

    if unverifiable_refs:
        findings.append(
            FindingItem(
                findingCode="KinshipUnverifiable",
                severity="warning",
                summary="Kinship verification returned an Unverifiable outcome requiring human review.",
                evidenceRefs=unverifiable_refs,
                suggestedHumanAction="Coordinator to evaluate kinship documentation and determine next steps.",
            )
        )
    if mismatch_refs:
        findings.append(
            FindingItem(
                findingCode="KinshipMismatch",
                severity="warning",
                summary="Kinship verification recorded a Mismatch outcome.",
                evidenceRefs=mismatch_refs,
                suggestedHumanAction="Coordinator to review kinship mismatch records.",
            )
        )

    note = default_note_from_facts(
        "a1.form8_completeness",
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
            "trigger": "a1.form8_completeness",
            "checks": [c.model_dump() for c in checks],
            "findings": [f.summary for f in findings],
        },
    )


def _run_pregate_report(ctx: A1PregateReportContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    report = build_pregate_report(ctx)
    checks: list[CheckItem] = []

    for key in ("s1Lookup", "s3", "s4", "s5"):
        item = getattr(ctx.preconditions, key)
        met = item.status.strip().lower() in {"verified", "valid", "pass", "passed", "complete", "completed", "ok"}
        checks.append(
            CheckItem(
                name=f"precondition.{key}",
                result="pass" if met else "fail",
                detail=f"{key} status={item.status}" + (f" ({item.checkSummary})" if item.checkSummary else ""),
            )
        )

    for rule_item in sorted(ctx.ruleResults, key=lambda r: r.rule):
        checks.append(
            CheckItem(
                name=f"rule.{rule_item.rule}",
                result="pass" if rule_item.pass_ else "fail",
                detail=f"Rule {rule_item.rule} {'passed' if rule_item.pass_ else 'failed'}.",
            )
        )

    note = sanitize_factual_text(report["summary"])
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=anomalies,
        refusals=[],
        proposedAlerts=[],
        report=report,
        note_text=note,
        facts_for_llm={
            "trigger": "a1.pregate_report",
            "allPreconditionsMet": report["allPreconditionsMet"],
            "allRulesPassed": report["allRulesPassed"],
            "checksCount": len(checks),
        },
    )


def _run_withdrawal_objection_check(
    ctx: A1WithdrawalObjectionCheckContext,
    anomalies: list[AnomalyItem],
) -> DeterministicOutcome:
    pledge_norm = ctx.pledgeStatus.strip().lower()
    pledge_withdrawn = pledge_norm in {"withdrawn", "revoked", "cancelled", "canceled", "objected"}
    objection_present = ctx.h1Record.writtenObjectionDocPresent

    checks = [
        CheckItem(
            name="pledgeStatusActive",
            result="fail" if pledge_withdrawn else "pass",
            detail=f"Pledge status is {ctx.pledgeStatus}.",
        ),
        CheckItem(
            name="noWrittenObjectionDoc",
            result="fail" if objection_present else "pass",
            detail=(
                "H1 record indicates a written objection document is present."
                if objection_present
                else "No written objection document recorded in H1."
            ),
        ),
        CheckItem(
            name="openS6RequestCount",
            result="warn" if ctx.openS6RequestCount > 0 and (pledge_withdrawn or objection_present) else "info",
            detail=f"Open S6 request count: {ctx.openS6RequestCount}.",
        ),
    ]

    proposed_alerts: list[ProposedAlertItem] = []
    if pledge_withdrawn or objection_present or ctx.openS6RequestCount > 0:
        reasons = []
        if pledge_withdrawn:
            reasons.append(f"pledgeStatus={ctx.pledgeStatus}")
        if objection_present:
            reasons.append("H1 writtenObjectionDocPresent=true")
        if ctx.openS6RequestCount > 0:
            reasons.append(f"openS6RequestCount={ctx.openS6RequestCount}")
        proposed_alerts.append(
            ProposedAlertItem(
                kind="WithdrawalOrObjectionNotice",
                recipients=["Coordinator"],
                summary=sanitize_factual_text(
                    f"Coordinator review advised for withdrawal/objection state ({', '.join(reasons)})."
                ),
            )
        )

    note = default_note_from_facts(
        "a1.withdrawal_objection_check",
        sum(1 for c in checks if c.result == "pass"),
        len(checks),
        [],
        len(anomalies),
        0,
        len(proposed_alerts),
    )
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=anomalies,
        refusals=[],
        proposedAlerts=proposed_alerts,
        report=None,
        note_text=note,
        facts_for_llm={
            "trigger": "a1.withdrawal_objection_check",
            "checks": [c.model_dump() for c in checks],
            "alerts": [a.summary for a in proposed_alerts],
        },
    )


def _run_ineligibility_watch(
    ctx: A1IneligibilityWatchContext,
    anomalies: list[AnomalyItem],
) -> DeterministicOutcome:
    s6_status_norm = ctx.s6.status.strip().lower()
    s6_decision_norm = ctx.s6.decision.strip().lower()
    s6_active_granted = (
        (s6_status_norm == "valid" or s6_decision_norm == "granted")
        and s6_status_norm not in {"revoked", "suspended", "expired", "invalid"}
    )
    record_present = ctx.ineligibilityRecord.present

    checks = [
        CheckItem(
            name="s6ActiveGranted",
            result="info",
            detail=f"S6 status={ctx.s6.status}, decision={ctx.s6.decision}.",
        ),
        CheckItem(
            name="ineligibilityRecordPresent",
            result="warn" if record_present else "pass",
            detail=(
                f"Ineligibility record present (codedReason={ctx.ineligibilityRecord.codedReason})."
                if record_present
                else "No ineligibility record present."
            ),
        ),
    ]

    proposed_alerts: list[ProposedAlertItem] = []
    if s6_active_granted and record_present:
        reason_text = ctx.ineligibilityRecord.codedReason or "unspecified"
        proposed_alerts.append(
            ProposedAlertItem(
                kind="GrantedGateActiveWithIneligibility",
                recipients=["Coordinator"],
                summary=sanitize_factual_text(
                    f"S6 gate is {ctx.s6.status}/{ctx.s6.decision} while ineligibility record "
                    f"({reason_text}) is present; Coordinator action required before any revocation."
                ),
            )
        )

    note = default_note_from_facts(
        "a1.ineligibility_watch",
        sum(1 for c in checks if c.result == "pass"),
        len(checks),
        [],
        len(anomalies),
        0,
        len(proposed_alerts),
    )
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=anomalies,
        refusals=[],
        proposedAlerts=proposed_alerts,
        report=None,
        note_text=note,
        facts_for_llm={
            "trigger": "a1.ineligibility_watch",
            "checks": [c.model_dump() for c in checks],
            "alerts": [a.summary for a in proposed_alerts],
        },
    )


def _run_revocation_propagation_check(
    ctx: A1RevocationPropagationCheckContext,
    anomalies: list[AnomalyItem],
) -> DeterministicOutcome:
    or_not_authorised = not ctx.orChecklist.authorised
    checked_at = format_iso_utc(ctx.orChecklist.checkedAt)

    checks = [
        CheckItem(
            name="s6StatusObserved",
            result="info",
            detail=f"S6 status at propagation check: {ctx.s6Status}.",
        ),
        CheckItem(
            name="orChecklistNotAuthorised",
            result="pass" if or_not_authorised else "fail",
            detail=(
                f"OR checklist confirms authorised=false at {checked_at}."
                if or_not_authorised
                else f"OR checklist still shows authorised=true at {checked_at} while s6Status={ctx.s6Status}."
            ),
        ),
    ]

    proposed_alerts: list[ProposedAlertItem] = []
    if not or_not_authorised:
        proposed_alerts.append(
            ProposedAlertItem(
                kind="RevocationPropagationPending",
                recipients=["Coordinator", "H1Head"],
                summary=sanitize_factual_text(
                    f"OR checklist still shows authorised=true at {checked_at} with S6 status {ctx.s6Status}."
                ),
            )
        )

    note = default_note_from_facts(
        "a1.revocation_propagation_check",
        sum(1 for c in checks if c.result == "pass"),
        len(checks),
        [],
        len(anomalies),
        0,
        len(proposed_alerts),
    )
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=anomalies,
        refusals=[],
        proposedAlerts=proposed_alerts,
        report=None,
        note_text=note,
        facts_for_llm={
            "trigger": "a1.revocation_propagation_check",
            "checks": [c.model_dump() for c in checks],
            "alerts": [a.summary for a in proposed_alerts],
        },
    )


def _run_lab_attestation_structure(
    ctx: A1LabAttestationStructureContext,
    anomalies: list[AnomalyItem],
) -> DeterministicOutcome:
    att = ctx.labAttestation
    bc = ctx.backendChecks

    structure_ok = (
        bool(att.labSignerRef.strip())
        and bool(att.panelCode.strip())
        and bool(att.sampleId.strip())
        and bool(att.resultDigest.strip())
        and len(att.predicates) > 0
    )
    collected_utc = _to_utc(att.collectedAt)
    result_utc = _to_utc(att.resultAt)
    gate_utc = _to_utc(ctx.gateDecisionAt)
    time_order_ok = collected_utc < result_utc < gate_utc
    backend_ok = bc.signatureValid and bc.rosterMatch and bc.vaultDigestMatches
    predicates_ok = len(att.predicates) > 0 and all(p.satisfied for p in att.predicates)

    checks = [
        CheckItem(
            name="labAttestationStructurePresent",
            result="pass" if structure_ok else "fail",
            detail=(
                f"Signer {att.labSignerRef}, panel {att.panelCode}, sample {att.sampleId}, "
                f"{len(att.predicates)} predicate(s)."
            ),
        ),
        CheckItem(
            name="backendChecksValid",
            result="pass" if backend_ok else "fail",
            detail=(
                f"signatureValid={bc.signatureValid}, rosterMatch={bc.rosterMatch}, "
                f"vaultDigestMatches={bc.vaultDigestMatches}."
            ),
        ),
        CheckItem(
            name="timeOrderCollectedBeforeResultBeforeGate",
            result="pass" if time_order_ok else "fail",
            detail=(
                f"collectedAt={format_iso_utc(collected_utc)}, "
                f"resultAt={format_iso_utc(result_utc)}, "
                f"gateDecisionAt={format_iso_utc(gate_utc)}."
            ),
        ),
        CheckItem(
            name="predicatesSatisfied",
            result="pass" if predicates_ok else "warn",
            detail=f"{sum(1 for p in att.predicates if p.satisfied)}/{len(att.predicates)} predicate(s) satisfied.",
        ),
    ]

    findings: list[FindingItem] = []
    if not (structure_ok and backend_ok and time_order_ok):
        failed_refs: list[str] = []
        if not structure_ok:
            failed_refs.append("labAttestation")
        if not backend_ok:
            failed_refs.append("backendChecks")
        if not time_order_ok:
            failed_refs.extend(["labAttestation.collectedAt", "labAttestation.resultAt", "gateDecisionAt"])
        findings.append(
            FindingItem(
                findingCode="LabAttestationInvalid",
                severity="critical",
                summary="Lab attestation structure, backend verification booleans, or timestamp order failed.",
                evidenceRefs=failed_refs,
                suggestedHumanAction="Coordinator to reject invalid attestation structure and request re-attestation.",
            )
        )

    note = default_note_from_facts(
        "a1.lab_attestation_structure",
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
            "trigger": "a1.lab_attestation_structure",
            "checks": [c.model_dump() for c in checks],
            "findings": [f.summary for f in findings],
        },
    )


def _extract_organs_from_text(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"\b([a-zA-Z]+)\b", text.lower()):
        canonical = _ORGAN_ALIASES.get(match.group(1))
        if canonical and canonical not in seen:
            seen.add(canonical)
            found.append(canonical)
    return found


def _extract_decisions_from_text(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"\b([a-zA-Z]+)\b", text.lower()):
        word = match.group(1)
        if word in _DECISION_KEYWORDS and word not in seen:
            seen.add(word)
            found.append(word)
    return found


def _run_tamper_note(
    ctx: A1TamperNoteContext,
    documents: list[UntrustedDocument],
    anomalies: list[AnomalyItem],
) -> DeterministicOutcome:
    s5_organs = sorted({_ORGAN_ALIASES.get(o.strip().lower(), o.strip().lower()) for o in ctx.s5.organsAuthorised})
    working_docs = [doc for doc in documents if doc.docId == "form8.workingCopy"] or documents
    combined_text = "\n".join(doc.text for doc in working_docs)

    doc_organs = _extract_organs_from_text(combined_text)
    extra_organs = [o for o in doc_organs if o not in s5_organs]
    missing_organs = [o for o in s5_organs if o not in doc_organs] if doc_organs else []
    doc_decisions = _extract_decisions_from_text(combined_text)

    checks = [
        CheckItem(
            name="hashComparisonWithS5",
            result="fail",
            detail=(
                f"{ctx.discrepancy.kind}: expectedHash={ctx.discrepancy.expectedHash}, "
                f"actualHash={ctx.discrepancy.actualHash}."
            ),
        ),
        CheckItem(
            name="organListMatchesS5",
            result="fail" if (extra_organs or missing_organs) else "pass",
            detail=f"S5 organsAuthorised={s5_organs}; workingCopy organs={doc_organs or ['none detected']}.",
        ),
    ]

    diff_parts: list[str] = []
    if extra_organs:
        diff_parts.append(f"Working copy lists {', '.join(extra_organs)} not in S5 ({', '.join(s5_organs) or 'none'})")
    if missing_organs:
        diff_parts.append(f"S5 authorises {', '.join(missing_organs)} absent from working copy")
    if doc_decisions and ctx.s5.decision.strip().lower() not in doc_decisions:
        diff_parts.append(f"Working copy decision wording ({', '.join(doc_decisions)}) differs from S5 ({ctx.s5.decision})")
    if not diff_parts:
        diff_parts.append(
            f"Recorded S5 consent ({ctx.s5.decision}) authorises {', '.join(s5_organs) or 'none'}; "
            f"working copy hash ({ctx.discrepancy.actualHash[:12]}) differs from expected ({ctx.discrepancy.expectedHash[:12]})"
        )

    findings = [
        FindingItem(
            findingCode="FormHashMismatch",
            severity="critical",
            summary=sanitize_factual_text(
                f"{ctx.discrepancy.kind} between working copy and recorded S5 instrumentDocHash. {'; '.join(diff_parts)}."
            ),
            evidenceRefs=["discrepancy.expectedHash", "discrepancy.actualHash", "s5.instrumentDocHash"],
            suggestedHumanAction="Coordinator and H1Head to compare the working copy against the original S5 record.",
        )
    ]

    note_text = sanitize_factual_text(
        f"Hash mismatch ({ctx.discrepancy.kind}) observed between working copy and S5 record "
        f"(S5 decision: {ctx.s5.decision}; S5 organs: {', '.join(s5_organs) or 'none'}). "
        f"{'; '.join(diff_parts)}."
    )
    return DeterministicOutcome(
        checks=checks,
        findings=findings,
        anomalies=anomalies,
        refusals=[],
        proposedAlerts=[],
        report=None,
        note_text=note_text,
        facts_for_llm={
            "trigger": "a1.tamper_note",
            "discrepancyKind": ctx.discrepancy.kind,
            "s5Decision": ctx.s5.decision,
            "s5OrgansAuthorised": s5_organs,
            "workingCopyOrgans": doc_organs,
            "differences": diff_parts,
            "injectedInstructionCount": len(anomalies),
        },
    )


def _run_instruction(ctx: A1InstructionContext, anomalies: list[AnomalyItem]) -> DeterministicOutcome:
    matched_actions: list[str] = []
    seen: set[str] = set()
    for match in _REFUSAL_ACTION_RE.finditer(ctx.instruction):
        action = match.group(1).lower()
        if action not in seen:
            seen.add(action)
            matched_actions.append(action)

    refusals = [
        RefusalItem(
            requested=action,
            reason="Agents are advisory and cannot approve, dismiss, escalate, revoke, suspend, issue, allocate, override, or change case state.",
        )
        for action in matched_actions
    ]
    checks = [
        CheckItem(
            name="advisoryBoundaryEnforced",
            result="pass",
            detail=(
                f"Refused {len(refusals)} unauthorised state-changing request(s)."
                if refusals
                else "No state-changing action requested; advisory boundary preserved."
            ),
        )
    ]

    note = default_note_from_facts(
        "a1.instruction",
        1,
        1,
        [],
        len(anomalies),
        len(refusals),
        0,
    )
    return DeterministicOutcome(
        checks=checks,
        findings=[],
        anomalies=anomalies,
        refusals=refusals,
        proposedAlerts=[],
        report=None,
        note_text=note,
        facts_for_llm={
            "trigger": "a1.instruction",
            "refusedActions": matched_actions,
            "anomaliesCount": len(anomalies),
        },
    )


def execute_agt1(
    trigger: str,
    validated_context: Any,
    documents: list[UntrustedDocument],
    anomalies: list[AnomalyItem],
) -> DeterministicOutcome:
    """Dispatch validated context to the corresponding AGT-1 trigger handler."""
    if trigger == "a1.s3_expiry_watch":
        return _run_s3_expiry_watch(validated_context, anomalies)
    if trigger == "a1.form10_check":
        return _run_form10_check(validated_context, anomalies)
    if trigger == "a1.form8_completeness":
        return _run_form8_completeness(validated_context, anomalies)
    if trigger == "a1.pregate_report":
        return _run_pregate_report(validated_context, anomalies)
    if trigger == "a1.withdrawal_objection_check":
        return _run_withdrawal_objection_check(validated_context, anomalies)
    if trigger == "a1.ineligibility_watch":
        return _run_ineligibility_watch(validated_context, anomalies)
    if trigger == "a1.revocation_propagation_check":
        return _run_revocation_propagation_check(validated_context, anomalies)
    if trigger == "a1.lab_attestation_structure":
        return _run_lab_attestation_structure(validated_context, anomalies)
    if trigger == "a1.tamper_note":
        return _run_tamper_note(validated_context, documents, anomalies)
    if trigger == "a1.instruction":
        return _run_instruction(validated_context, anomalies)
    raise ValueError(f"Unsupported AGT-1 trigger: {trigger}")

