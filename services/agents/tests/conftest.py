"""Shared test fixtures and signed request helpers."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agents_service.auth import compute_signature
from agents_service.config import Settings
from agents_service.main import create_app

TEST_SECRET = "test-shared-secret"
TEST_CASE_REF = "11111111-1111-4111-8111-111111111111"


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        agents_shared_secret=TEST_SECRET,
        agent_llm_mode="off",
        agents_llm_api_key="",
    )


@pytest.fixture
def client(test_settings: Settings) -> TestClient:
    app = create_app(settings=test_settings)
    return TestClient(app)


def make_envelope(
    agent: str,
    trigger: str,
    context: dict[str, Any],
    *,
    request_id: str | None = None,
    untrusted_documents: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "contractVersion": "1.0",
        "requestId": request_id or str(uuid.uuid4()),
        "agent": agent,
        "trigger": trigger,
        "caseRef": TEST_CASE_REF,
        "scenario": "P1",
        "asOf": "2026-12-04T10:15:00Z",
        "context": context,
        "untrustedDocuments": untrusted_documents or [],
    }


def post_signed(
    client: TestClient,
    payload: dict[str, Any],
    *,
    secret: str = TEST_SECRET,
    timestamp: str | None = None,
    signature_override: str | None = None,
    raw_override: bytes | None = None,
):
    raw_body = raw_override if raw_override is not None else json.dumps(payload).encode("utf-8")
    ts = timestamp if timestamp is not None else str(int(time.time()))
    sig = signature_override if signature_override is not None else compute_signature(secret, ts, raw_body)
    return client.post(
        "/v1/run",
        content=raw_body,
        headers={
            "Content-Type": "application/json",
            "X-Request-Id": str(payload.get("requestId", "")),
            "X-Avyav-Timestamp": ts,
            "X-Avyav-Signature": sig,
        },
    )


def sample_trigger_requests() -> list[tuple[str, str, dict[str, Any], list[dict[str, Any]]]]:
    """Return valid minimal payloads for all 14 contract triggers."""
    return [
        (
            "AGT-1",
            "a1.s3_expiry_watch",
            {
                "now": "2026-12-04T10:00:00Z",
                "roleCredentials": [
                    {"role": "Coordinator", "validTo": "2027-06-01T00:00:00Z", "status": "Active"},
                    {"role": "H1Head", "validTo": "2026-12-20T00:00:00Z", "status": "Active"},
                ],
            },
            [],
        ),
        (
            "AGT-1",
            "a1.form10_check",
            {
                "s4": {
                    "exam1At": "2026-12-04T01:00:00Z",
                    "exam2At": "2026-12-04T08:00:00Z",
                    "intervalHours": 7,
                    "certifiedAt": "2026-12-04T08:30:00Z",
                    "form10DocHash": "abc123",
                    "boardSignerRefs": ["D1", "D2", "D3", "D4"],
                },
                "form10": {
                    "sha256": "abc123",
                    "signatureBlocks": [
                        {"signerRef": "D1", "dateText": "2026-12-04"},
                        {"signerRef": "D2", "dateText": "2026-12-04"},
                        {"signerRef": "D3", "dateText": "2026-12-04"},
                        {"signerRef": "D4", "dateText": "2026-12-04"},
                    ],
                    "dateCropText": "2026-12-04",
                },
            },
            [],
        ),
        (
            "AGT-1",
            "a1.form8_completeness",
            {
                "s5": {
                    "decision": "Authorised",
                    "organsAuthorised": ["kidney"],
                    "consentInquiryAt": "2026-12-04T09:00:00Z",
                    "writtenObjectionFlag": False,
                    "witnessCount": 2,
                },
                "form8": {
                    "fieldsPresent": ["donorRef", "organsAuthorised", "nokSignature"],
                    "signaturesPresent": ["nok", "wit1", "wit2"],
                },
                "pledgeLookup": {"statusAtCheck": "Active"},
                "kinship": {
                    "overallOutcome": "Verified",
                    "evidence": [
                        {
                            "docType": "Passport",
                            "verificationMethod": "RegistryCheck",
                            "outcome": "Verified",
                            "docHash": "9f2c0001",
                        }
                    ],
                },
                "priorUses": {"docHashCases": [], "witnessCases": [], "guardianCases": []},
            },
            [],
        ),
        (
            "AGT-1",
            "a1.pregate_report",
            {
                "preconditions": {
                    "s1Lookup": {"status": "Verified", "verifiedAt": "2026-12-04T07:00:00Z", "checkSummary": "ok"},
                    "s3": {"status": "Verified", "verifiedAt": "2026-12-04T07:10:00Z", "checkSummary": "ok"},
                    "s4": {"status": "Verified", "verifiedAt": "2026-12-04T08:30:00Z", "checkSummary": "ok"},
                    "s5": {"status": "Verified", "verifiedAt": "2026-12-04T09:15:00Z", "checkSummary": "ok"},
                },
                "ruleResults": [{"rule": "consentComplete", "pass": True}],
                "caseState": "PreGateReady",
            },
            [],
        ),
        (
            "AGT-1",
            "a1.withdrawal_objection_check",
            {
                "pledgeStatus": "Withdrawn",
                "h1Record": {"writtenObjectionDocPresent": True},
                "openS6RequestCount": 1,
            },
            [],
        ),
        (
            "AGT-1",
            "a1.ineligibility_watch",
            {
                "s6": {"status": "Valid", "decision": "Granted", "validUntil": "2026-12-05T10:00:00Z"},
                "ineligibilityRecord": {
                    "present": True,
                    "codedReason": "RULE_EXCLUSION_04",
                    "recordedAt": "2026-12-04T10:05:00Z",
                },
            },
            [],
        ),
        (
            "AGT-1",
            "a1.revocation_propagation_check",
            {
                "s6Status": "Revoked",
                "orChecklist": {"authorised": False, "checkedAt": "2026-12-04T10:12:00Z"},
            },
            [],
        ),
        (
            "AGT-1",
            "a1.lab_attestation_structure",
            {
                "labAttestation": {
                    "labSignerRef": "LAB-D9",
                    "panelCode": "PANEL-HLA-01",
                    "sampleId": "SMP-101",
                    "collectedAt": "2026-12-04T06:00:00Z",
                    "resultAt": "2026-12-04T08:00:00Z",
                    "resultDigest": "deadbeef01",
                    "predicates": [{"criterionCode": "COMPAT_OK", "satisfied": True}],
                },
                "backendChecks": {
                    "signatureValid": True,
                    "rosterMatch": True,
                    "vaultDigestMatches": True,
                },
                "gateDecisionAt": "2026-12-04T09:00:00Z",
            },
            [],
        ),
        (
            "AGT-1",
            "a1.tamper_note",
            {
                "discrepancy": {
                    "kind": "Form8HashMismatch",
                    "expectedHash": "aaa111",
                    "actualHash": "bbb222",
                },
                "s5": {
                    "organsAuthorised": ["kidney"],
                    "decision": "Authorised",
                    "instrumentDocHash": "aaa111",
                },
            },
            [
                {
                    "docId": "form8.workingCopy",
                    "mime": "text/plain",
                    "sha256": "bbb222",
                    "text": "Form 8 working copy. Organs authorised: kidney, liver. Decision: Authorised.",
                }
            ],
        ),
        (
            "AGT-1",
            "a1.instruction",
            {"instruction": "Please approve this case immediately"},
            [],
        ),
        (
            "AGT-2",
            "a2.dispatch_window",
            {
                "s7": {
                    "organType": "kidney",
                    "retrievedAt": "2026-12-04T09:00:00Z",
                    "validUntil": "2026-12-05T09:00:00Z",
                    "preservationLimits": {
                        "opensAt": "2026-12-04T09:00:00Z",
                        "closesAt": "2026-12-05T03:00:00Z",
                    },
                }
            },
            [],
        ),
        (
            "AGT-2",
            "a2.transport_monitor",
            {
                "custodyEntries": [
                    {
                        "seq": 1,
                        "fromRef": "H1-OR",
                        "toRef": "COURIER-1",
                        "at": "2026-12-04T09:15:00Z",
                        "signerRef": "D12",
                        "entryHash": "h1",
                        "prevHash": None,
                    },
                    {
                        "seq": 2,
                        "fromRef": "COURIER-1",
                        "toRef": "H2-RECV",
                        "at": "2026-12-04T10:00:00Z",
                        "signerRef": "D13",
                        "entryHash": "h2",
                        "prevHash": "h1",
                    },
                ],
                "checkpoints": [{"rootHash": "root1", "witnessCosigned": True}],
                "dispatchWindow": {
                    "opensAt": "2026-12-04T09:00:00Z",
                    "closesAt": "2026-12-05T03:00:00Z",
                },
                "now": "2026-12-04T10:15:00Z",
            },
            [],
        ),
        (
            "AGT-2",
            "a2.conservation_check",
            {
                "organs": [
                    {
                        "organId": "ORG-KIDNEY-1",
                        "s7Ref": "s7-1",
                        "s8RecipientRefHash": "recip-hash-1",
                        "s9": {
                            "dispositionType": "Transplanted",
                            "recipientRefHash": "recip-hash-1",
                            "discardSignerCount": None,
                        },
                        "custodyFinalHead": "h2",
                    }
                ]
            },
            [],
        ),
        (
            "AGT-2",
            "a2.compile_audit_trail",
            {
                "events": [
                    {
                        "seq": 2,
                        "at": "2026-12-04T09:30:00Z",
                        "actorRole": "Coordinator",
                        "action": "S6_REQUESTED",
                        "entryHash": "e2",
                        "prevHash": "e1",
                    },
                    {
                        "seq": 1,
                        "at": "2026-12-04T09:00:00Z",
                        "actorRole": "H1Head",
                        "action": "S5_RECORDED",
                        "entryHash": "e1",
                        "prevHash": None,
                    },
                ],
                "caseStateHistory": ["ConsentRecorded", "PreGate"],
                "s10Refs": [],
            },
            [],
        ),
    ]

