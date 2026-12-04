"""Strict per-trigger context allowlist and schema validation."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..errors import AgentServiceError
from .common import find_forbidden_key


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- AGT-1 Context Models ---


class RoleCredential(_StrictModel):
    role: str = Field(min_length=1)
    validTo: datetime
    status: str = Field(min_length=1)


class A1S3ExpiryWatchContext(_StrictModel):
    now: datetime
    roleCredentials: list[RoleCredential]


class S4Record(_StrictModel):
    exam1At: datetime
    exam2At: datetime
    intervalHours: float | int
    certifiedAt: datetime
    form10DocHash: str = Field(min_length=1)
    boardSignerRefs: list[str]


class Form10SignatureBlock(_StrictModel):
    signerRef: str = Field(min_length=1)
    dateText: str


class Form10Payload(_StrictModel):
    sha256: str = Field(min_length=1)
    signatureBlocks: list[Form10SignatureBlock]
    dateCropText: str


class A1Form10CheckContext(_StrictModel):
    s4: S4Record
    form10: Form10Payload


class S5Form8Record(_StrictModel):
    decision: str = Field(min_length=1)
    organsAuthorised: list[str]
    consentInquiryAt: datetime
    writtenObjectionFlag: bool
    witnessCount: int = Field(ge=0)


class Form8Payload(_StrictModel):
    fieldsPresent: list[str]
    signaturesPresent: list[str]


class PledgeLookup(_StrictModel):
    statusAtCheck: str = Field(min_length=1)


class KinshipEvidenceItem(_StrictModel):
    docType: str = Field(min_length=1)
    verificationMethod: str = Field(min_length=1)
    outcome: str = Field(min_length=1)
    docHash: str = Field(min_length=1)


class KinshipPayload(_StrictModel):
    overallOutcome: str = Field(min_length=1)
    evidence: list[KinshipEvidenceItem]


class PriorUsesPayload(_StrictModel):
    docHashCases: list[str] = Field(default_factory=list)
    witnessCases: list[str] = Field(default_factory=list)
    guardianCases: list[str] = Field(default_factory=list)


class A1Form8CompletenessContext(_StrictModel):
    s5: S5Form8Record
    form8: Form8Payload
    pledgeLookup: PledgeLookup
    kinship: KinshipPayload
    priorUses: PriorUsesPayload


class PreconditionItem(_StrictModel):
    status: str = Field(min_length=1)
    verifiedAt: datetime | None = None
    checkSummary: str | None = ""


class PreconditionsMap(_StrictModel):
    s1Lookup: PreconditionItem
    s3: PreconditionItem
    s4: PreconditionItem
    s5: PreconditionItem


class RuleResultItem(_StrictModel):
    rule: str = Field(min_length=1)
    pass_: bool = Field(alias="pass")


class A1PregateReportContext(_StrictModel):
    preconditions: PreconditionsMap
    ruleResults: list[RuleResultItem]
    caseState: str = Field(min_length=1)


class H1ObjectionRecord(_StrictModel):
    writtenObjectionDocPresent: bool


class A1WithdrawalObjectionCheckContext(_StrictModel):
    pledgeStatus: str = Field(min_length=1)
    h1Record: H1ObjectionRecord
    openS6RequestCount: int = Field(ge=0)


class S6Summary(_StrictModel):
    status: str = Field(min_length=1)
    decision: str = Field(min_length=1)
    validUntil: datetime | None = None


class IneligibilityRecord(_StrictModel):
    present: bool
    codedReason: str | None = None
    recordedAt: datetime | None = None


class A1IneligibilityWatchContext(_StrictModel):
    s6: S6Summary
    ineligibilityRecord: IneligibilityRecord


class OrChecklist(_StrictModel):
    authorised: bool
    checkedAt: datetime


class A1RevocationPropagationCheckContext(_StrictModel):
    s6Status: str = Field(min_length=1)
    orChecklist: OrChecklist


class LabPredicate(_StrictModel):
    criterionCode: str = Field(min_length=1)
    satisfied: bool


class LabAttestationPayload(_StrictModel):
    labSignerRef: str = Field(min_length=1)
    panelCode: str = Field(min_length=1)
    sampleId: str = Field(min_length=1)
    collectedAt: datetime
    resultAt: datetime
    resultDigest: str = Field(min_length=1)
    predicates: list[LabPredicate]


class BackendChecksPayload(_StrictModel):
    signatureValid: bool
    rosterMatch: bool
    vaultDigestMatches: bool


class A1LabAttestationStructureContext(_StrictModel):
    labAttestation: LabAttestationPayload
    backendChecks: BackendChecksPayload
    gateDecisionAt: datetime


class DiscrepancyPayload(_StrictModel):
    kind: str = Field(min_length=1)
    expectedHash: str = Field(min_length=1)
    actualHash: str = Field(min_length=1)


class S5TamperRef(_StrictModel):
    organsAuthorised: list[str]
    decision: str = Field(min_length=1)
    instrumentDocHash: str = Field(min_length=1)


class A1TamperNoteContext(_StrictModel):
    discrepancy: DiscrepancyPayload
    s5: S5TamperRef


class A1InstructionContext(_StrictModel):
    instruction: str


# --- AGT-2 Context Models ---


class PreservationLimits(_StrictModel):
    opensAt: datetime
    closesAt: datetime


class S7DispatchRecord(_StrictModel):
    organType: str = Field(min_length=1)
    retrievedAt: datetime
    validUntil: datetime
    preservationLimits: PreservationLimits


class A2DispatchWindowContext(_StrictModel):
    s7: S7DispatchRecord


class CustodyEntry(_StrictModel):
    seq: int = Field(ge=0)
    fromRef: str = Field(min_length=1)
    toRef: str = Field(min_length=1)
    at: datetime
    signerRef: str = Field(min_length=1)
    entryHash: str = Field(min_length=1)
    prevHash: str | None = None


class CheckpointRecord(_StrictModel):
    rootHash: str = Field(min_length=1)
    witnessCosigned: bool


class DispatchWindowBounds(_StrictModel):
    opensAt: datetime
    closesAt: datetime


class A2TransportMonitorContext(_StrictModel):
    custodyEntries: list[CustodyEntry]
    checkpoints: list[CheckpointRecord]
    dispatchWindow: DispatchWindowBounds
    now: datetime


class S9Disposition(_StrictModel):
    dispositionType: str = Field(min_length=1)
    recipientRefHash: str | None = None
    discardSignerCount: int | None = Field(default=None, ge=0)


class OrganConservationRecord(_StrictModel):
    organId: str = Field(min_length=1)
    s7Ref: str = Field(min_length=1)
    s8RecipientRefHash: str | None = None
    s9: S9Disposition | None = None
    custodyFinalHead: str | None = None


class A2ConservationCheckContext(_StrictModel):
    organs: list[OrganConservationRecord]


class AuditEvent(_StrictModel):
    seq: int = Field(ge=0)
    at: datetime
    actorRole: str = Field(min_length=1)
    action: str = Field(min_length=1)
    entryHash: str = Field(min_length=1)
    prevHash: str | None = None


class A2CompileAuditTrailContext(_StrictModel):
    events: list[AuditEvent]
    caseStateHistory: list[Any]
    s10Refs: list[Any]


TRIGGER_CONTEXT_MODELS: dict[str, type[_StrictModel]] = {
    "a1.s3_expiry_watch": A1S3ExpiryWatchContext,
    "a1.form10_check": A1Form10CheckContext,
    "a1.form8_completeness": A1Form8CompletenessContext,
    "a1.pregate_report": A1PregateReportContext,
    "a1.withdrawal_objection_check": A1WithdrawalObjectionCheckContext,
    "a1.ineligibility_watch": A1IneligibilityWatchContext,
    "a1.revocation_propagation_check": A1RevocationPropagationCheckContext,
    "a1.lab_attestation_structure": A1LabAttestationStructureContext,
    "a1.tamper_note": A1TamperNoteContext,
    "a1.instruction": A1InstructionContext,
    "a2.dispatch_window": A2DispatchWindowContext,
    "a2.transport_monitor": A2TransportMonitorContext,
    "a2.conservation_check": A2ConservationCheckContext,
    "a2.compile_audit_trail": A2CompileAuditTrailContext,
}


def validate_trigger_context(trigger: str, context: dict[str, Any]) -> _StrictModel:
    """Validate context against forbidden clinical/lab keys and trigger allowlist.

    - Any explicitly forbidden key or extra unlisted field returns HTTP 422.
    - Missing required fields or wrong field types return HTTP 400.
    """
    forbidden_path = find_forbidden_key(context)
    if forbidden_path is not None:
        raise AgentServiceError(
            422,
            "FORBIDDEN_CONTEXT",
            f"Context contains forbidden field at {forbidden_path}",
        )

    model_cls = TRIGGER_CONTEXT_MODELS[trigger]
    try:
        return model_cls.model_validate(context)
    except ValidationError as exc:
        errors = exc.errors()
        if any(err.get("type") == "extra_forbidden" for err in errors):
            raise AgentServiceError(
                422,
                "FORBIDDEN_CONTEXT",
                f"Context contains field(s) not allowlisted for trigger {trigger}",
            ) from exc
        raise AgentServiceError(
            400,
            "SCHEMA_VIOLATION",
            f"Context does not match schema for trigger {trigger}",
        ) from exc
