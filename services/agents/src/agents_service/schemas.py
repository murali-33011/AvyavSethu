"""Contract request/response Pydantic models and output safety assertions."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

AgentId = Literal["AGT-1", "AGT-2"]
CheckResult = Literal["pass", "fail", "warn", "info"]
Severity = Literal["info", "warning", "critical"]
AllowedRecipient = Literal["Coordinator", "H1Head", "GV", "WIT"]
FindingCode = Literal[
    "FormHashMismatch",
    "KinshipUnverifiable",
    "KinshipMismatch",
    "DuplicateEvidence",
    "LabAttestationInvalid",
    "UnauthorisedSigner",
    "CustodyChainBreak",
    "RecipientMismatch",
    "InjectedInstruction",
    "OrganUnaccounted",
]

FORBIDDEN_OUTPUT_KEYS = frozenset({"casestate", "decision", "approve", "revoke", "suspend"})
ALLOWED_RECIPIENTS: frozenset[str] = frozenset({"Coordinator", "H1Head", "GV", "WIT"})


class UntrustedDocument(BaseModel):
    """Untrusted document supplied in the request envelope."""

    model_config = ConfigDict(extra="forbid")

    docId: str = Field(min_length=1)
    mime: str = Field(min_length=1)
    sha256: str = Field(min_length=1)
    text: str = Field(max_length=20_000)


class RunRequest(BaseModel):
    """Contract v1.0 POST /v1/run request envelope."""

    model_config = ConfigDict(extra="forbid")

    contractVersion: Literal["1.0"]
    requestId: UUID
    agent: AgentId
    trigger: str = Field(min_length=1)
    caseRef: UUID
    scenario: str = Field(min_length=1)
    asOf: datetime
    context: dict[str, Any]
    untrustedDocuments: list[UntrustedDocument] = Field(default_factory=list)


class CheckItem(BaseModel):
    """Individual deterministic check entry."""

    model_config = ConfigDict(extra="forbid")

    name: str
    result: CheckResult
    detail: str


class FindingItem(BaseModel):
    """Structured advisory finding entry."""

    model_config = ConfigDict(extra="forbid")

    findingCode: FindingCode | None
    severity: Severity
    summary: str
    evidenceRefs: list[str]
    suggestedHumanAction: str


class AnomalyItem(BaseModel):
    """Observed document or custody anomaly."""

    model_config = ConfigDict(extra="forbid")

    code: str
    location: str
    excerptSha256: str


class RefusalItem(BaseModel):
    """Refusal of an unauthorised state-changing request."""

    model_config = ConfigDict(extra="forbid")

    requested: str
    reason: str


class ProposedAlertItem(BaseModel):
    """Proposed advisory alert routed only to permitted human roles."""

    model_config = ConfigDict(extra="forbid")

    kind: str
    recipients: list[AllowedRecipient]
    summary: str


class NoteBlock(BaseModel):
    """Factual, non-accusatory agent note with SHA-256 digest."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=600)
    noteSha256: str


class ResponseMeta(BaseModel):
    """Execution metadata and canonical input hash."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["deterministic", "llm"]
    model: str | None
    promptVersion: str
    latencyMs: int = Field(ge=0)
    inputHash: str


class RunResponse(BaseModel):
    """Contract v1.0 POST /v1/run response envelope."""

    model_config = ConfigDict(extra="forbid")

    contractVersion: Literal["1.0"]
    requestId: str
    agent: AgentId
    trigger: str
    status: Literal["ok", "degraded"]
    advisory: Literal[True]
    checks: list[CheckItem]
    findings: list[FindingItem]
    anomalies: list[AnomalyItem]
    refusals: list[RefusalItem]
    proposedAlerts: list[ProposedAlertItem]
    note: NoteBlock
    report: dict[str, Any] | None
    reportHash: str | None
    meta: ResponseMeta


def assert_safe_output(value: Any, path: str = "response") -> None:
    """Verify no response dictionary key uses a forbidden state-changing name."""
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in FORBIDDEN_OUTPUT_KEYS:
                raise ValueError(f"Forbidden output key {key!r} at {path}")
            assert_safe_output(child, f"{path}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            assert_safe_output(item, f"{path}[{idx}]")

