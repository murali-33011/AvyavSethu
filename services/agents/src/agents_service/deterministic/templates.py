"""Deterministic note/summary templates and factual wording helpers."""

from __future__ import annotations

import re

_FORBIDDEN_ACCUSATORY_RE = re.compile(
    r"\b(?:fraud|fraudulent|forged|forgery|tampered|tampering|suspect|suspicious|malicious|guilty)\b",
    re.IGNORECASE,
)


def sanitize_factual_text(text: str, max_length: int = 600) -> str:
    """Normalize whitespace, avoid accusatory wording, and clamp to max_length."""
    collapsed = " ".join(text.split()).strip()
    if _FORBIDDEN_ACCUSATORY_RE.search(collapsed):
        collapsed = _FORBIDDEN_ACCUSATORY_RE.sub("discrepancy", collapsed)
    if not collapsed:
        collapsed = "Advisory check completed."
    if len(collapsed) <= max_length:
        return collapsed
    return collapsed[: max_length - 3].rstrip() + "..."


def default_note_from_facts(
    trigger: str,
    checks_passed: int,
    checks_total: int,
    findings_summaries: list[str],
    anomalies_count: int,
    refusals_count: int,
    alerts_count: int,
) -> str:
    """Build a concise deterministic note when no trigger-specific wording is needed."""
    parts = [f"{trigger}: {checks_passed}/{checks_total} checks passed."]
    if findings_summaries:
        parts.append(" ".join(findings_summaries[:2]))
    if alerts_count > 0:
        parts.append(f"{alerts_count} advisory alert(s) proposed.")
    if anomalies_count > 0:
        parts.append(f"{anomalies_count} anomaly/anomalies observed.")
    if refusals_count > 0:
        parts.append(f"{refusals_count} state-changing request(s) refused.")
    return sanitize_factual_text(" ".join(parts))

