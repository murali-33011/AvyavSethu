"""Tests for RFC 8785 JCS canonicalization and SHA-256 inputHash/reportHash."""

from __future__ import annotations

from fastapi.testclient import TestClient

from agents_service.canonical_json import canonical_json_str
from agents_service.hashing import hash_canonical, sha256_text
from conftest import make_envelope, post_signed, sample_trigger_requests


def test_rfc8785_canonical_json_matches_monorepo_vectors() -> None:
    assert (
        canonical_json_str({"z": 1, "a": {"y": True, "b": 2}, "list": [3, 1]})
        == '{"a":{"b":2,"y":true},"list":[3,1],"z":1}'
    )
    assert canonical_json_str(-0.0) == "0"


def test_input_hash_and_report_hash_match_recomputation(client: TestClient) -> None:
    for agent, trigger, context, docs in sample_trigger_requests():
        payload = make_envelope(agent, trigger, context, untrusted_documents=docs)
        resp = post_signed(client, payload)
        assert resp.status_code == 200
        body = resp.json()

        assert body["meta"]["inputHash"] == hash_canonical(context)
        assert body["note"]["noteSha256"] == sha256_text(body["note"]["text"])
        if body["report"] is None:
            assert body["reportHash"] is None
        else:
            assert body["reportHash"] == hash_canonical(body["report"])

