"""Unit tests for all 4 AGT-2 triggers (positive, negative, and boundary cases)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from conftest import make_envelope, post_signed


def test_a2_dispatch_window_copies_limits(client: TestClient) -> None:
    payload = make_envelope(
        "AGT-2",
        "a2.dispatch_window",
        {
            "s7": {
                "organType": "kidney",
                "retrievedAt": "2026-12-04T09:00:00Z",
                "validUntil": "2026-12-05T09:00:00Z",
                "preservationLimits": {
                    "opensAt": "2026-12-04T09:10:00Z",
                    "closesAt": "2026-12-05T03:10:00Z",
                },
            }
        },
    )
    body = post_signed(client, payload).json()
    assert body["report"] == {
        "opensAt": "2026-12-04T09:10:00Z",
        "closesAt": "2026-12-05T03:10:00Z",
    }
    assert body["reportHash"] is not None


def test_a2_transport_monitor_detects_gaps_missing_cosign_and_window_exceeded(client: TestClient) -> None:
    payload = make_envelope(
        "AGT-2",
        "a2.transport_monitor",
        {
            "custodyEntries": [
                {
                    "seq": 1,
                    "fromRef": "H1",
                    "toRef": "C1",
                    "at": "2026-12-04T09:15:00Z",
                    "signerRef": "D12",
                    "entryHash": "h1",
                    "prevHash": None,
                },
                {
                    "seq": 3,
                    "fromRef": "C1",
                    "toRef": "H2",
                    "at": "2026-12-04T12:00:00Z",
                    "signerRef": "D13",
                    "entryHash": "h3",
                    "prevHash": "wrong-hash",
                },
            ],
            "checkpoints": [{"rootHash": "r1", "witnessCosigned": False}],
            "dispatchWindow": {
                "opensAt": "2026-12-04T09:00:00Z",
                "closesAt": "2026-12-04T11:00:00Z",
            },
            "now": "2026-12-04T11:30:00Z",
        },
    )
    body = post_signed(client, payload).json()
    codes = {a["code"] for a in body["anomalies"]}
    assert {
        "CustodySequenceGap",
        "HashChainDiscontinuity",
        "MissingWitnessCosign",
        "DispatchWindowExceeded",
    }.issubset(codes)


def test_a2_conservation_check_variants(client: TestClient) -> None:
    payload = make_envelope(
        "AGT-2",
        "a2.conservation_check",
        {
            "organs": [
                {
                    "organId": "ORG-1",
                    "s7Ref": "s7-1",
                    "s8RecipientRefHash": "recip-a",
                    "s9": None,
                    "custodyFinalHead": "h1",
                },
                {
                    "organId": "ORG-2",
                    "s7Ref": "s7-2",
                    "s8RecipientRefHash": "recip-a",
                    "s9": {
                        "dispositionType": "Transplanted",
                        "recipientRefHash": "recip-b",
                        "discardSignerCount": None,
                    },
                    "custodyFinalHead": "h2",
                },
                {
                    "organId": "ORG-3",
                    "s7Ref": "s7-3",
                    "s8RecipientRefHash": None,
                    "s9": {
                        "dispositionType": "AuthorisedDiscard",
                        "recipientRefHash": None,
                        "discardSignerCount": 1,
                    },
                    "custodyFinalHead": "h3",
                },
                {
                    "organId": "ORG-4",
                    "s7Ref": "s7-4",
                    "s8RecipientRefHash": None,
                    "s9": {
                        "dispositionType": "AuthorisedDiscard",
                        "recipientRefHash": None,
                        "discardSignerCount": 2,
                    },
                    "custodyFinalHead": "h4",
                },
            ]
        },
    )
    body = post_signed(client, payload).json()
    codes = [f["findingCode"] for f in body["findings"]]
    assert "OrganUnaccounted" in codes
    assert "RecipientMismatch" in codes
    assert None in codes  # AuthorisedDiscard with < 2 signers
    checks = {c["name"]: c["result"] for c in body["checks"]}
    assert checks["organ.ORG-4.discardSigners>=2"] == "pass"


def test_a2_compile_audit_trail_orders_events_and_observes_discontinuity(client: TestClient) -> None:
    payload = make_envelope(
        "AGT-2",
        "a2.compile_audit_trail",
        {
            "events": [
                {
                    "seq": 2,
                    "at": "2026-12-04T10:00:00Z",
                    "actorRole": "Coordinator",
                    "action": "STEP_2",
                    "entryHash": "e2",
                    "prevHash": "bad-prev",
                },
                {
                    "seq": 1,
                    "at": "2026-12-04T09:00:00Z",
                    "actorRole": "H1Head",
                    "action": "STEP_1",
                    "entryHash": "e1",
                    "prevHash": None,
                },
            ],
            "caseStateHistory": ["S5", "S6"],
            "s10Refs": ["s10-1"],
        },
    )
    body = post_signed(client, payload).json()
    seqs = [item["seq"] for item in body["report"]["timeline"]]
    assert seqs == [1, 2]
    assert body["report"]["discontinuityCount"] == 1
    assert [a["code"] for a in body["anomalies"]] == ["HashChainDiscontinuity"]

