"""Tests for schema validation, agent-trigger pairing, 422 forbidden fields, and log privacy."""

from __future__ import annotations

import logging
import time

from fastapi.testclient import TestClient

from agents_service.auth import compute_signature
from conftest import TEST_SECRET, make_envelope, post_signed


def test_malformed_json_returns_400(client: TestClient) -> None:
    raw = b"{not valid json"
    ts = str(int(time.time()))
    sig = compute_signature(TEST_SECRET, ts, raw)
    resp = client.post(
        "/v1/run",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-Request-Id": "22222222-2222-4222-8222-222222222222",
            "X-Avyav-Timestamp": ts,
            "X-Avyav-Signature": sig,
        },
    )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "SCHEMA_VIOLATION"


def test_wrong_agent_trigger_pair_returns_409(client: TestClient) -> None:
    payload = make_envelope(
        "AGT-2",
        "a1.instruction",
        {"instruction": "Summarise"},
    )
    resp = post_signed(client, payload)
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "UNKNOWN_TRIGGER"


def test_unknown_trigger_returns_409(client: TestClient) -> None:
    payload = make_envelope("AGT-1", "a1.nonexistent", {})
    resp = post_signed(client, payload)
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "UNKNOWN_TRIGGER"


def test_forbidden_clinical_fields_return_422(client: TestClient) -> None:
    payload = make_envelope(
        "AGT-1",
        "a1.lab_attestation_structure",
        {
            "labAttestation": {
                "labSignerRef": "LAB-1",
                "panelCode": "HLA",
                "sampleId": "S1",
                "collectedAt": "2026-12-04T06:00:00Z",
                "resultAt": "2026-12-04T08:00:00Z",
                "resultDigest": "abcd",
                "predicates": [{"criterionCode": "C1", "satisfied": True}],
                "labValue": 1.4,
            },
            "backendChecks": {"signatureValid": True, "rosterMatch": True, "vaultDigestMatches": True},
            "gateDecisionAt": "2026-12-04T09:00:00Z",
        },
    )
    resp = post_signed(client, payload)
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "FORBIDDEN_CONTEXT"


def test_unlisted_extra_context_field_returns_422(client: TestClient) -> None:
    payload = make_envelope(
        "AGT-1",
        "a1.instruction",
        {"instruction": "Check status", "unexpectedExtra": "not-allowlisted"},
    )
    resp = post_signed(client, payload)
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "FORBIDDEN_CONTEXT"


def test_logs_never_contain_request_body(client: TestClient, caplog) -> None:
    sentinel_text = "SENSITIVE_SYNTHETIC_MARKER_XYZ_998877"
    payload = make_envelope("AGT-1", "a1.instruction", {"instruction": sentinel_text})
    with caplog.at_level(logging.INFO, logger="agents_service"):
        resp = post_signed(client, payload)
    assert resp.status_code == 200
    assert sentinel_text not in caplog.text
    assert payload["requestId"] in caplog.text
    assert "a1.instruction" in caplog.text

