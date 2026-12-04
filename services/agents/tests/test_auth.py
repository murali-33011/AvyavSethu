"""Authentication tests for HMAC-SHA256 and timestamp window."""

from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient

from agents_service.auth import compute_signature
from agents_service.config import Settings
from agents_service.main import create_app
from conftest import TEST_SECRET, make_envelope, post_signed


def test_valid_hmac_succeeds(client: TestClient) -> None:
    payload = make_envelope("AGT-1", "a1.instruction", {"instruction": "Summarise status"})
    resp = post_signed(client, payload)
    assert resp.status_code == 200


def test_wrong_signature_returns_401(client: TestClient) -> None:
    payload = make_envelope("AGT-1", "a1.instruction", {"instruction": "Summarise status"})
    resp = post_signed(client, payload, signature_override="0" * 64)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "UNAUTHENTICATED"


def test_missing_headers_returns_401(client: TestClient) -> None:
    payload = make_envelope("AGT-1", "a1.instruction", {"instruction": "Summarise status"})
    resp = client.post("/v1/run", json=payload)
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "UNAUTHENTICATED"


def test_stale_and_future_timestamps_return_401(client: TestClient) -> None:
    payload = make_envelope("AGT-1", "a1.instruction", {"instruction": "Summarise status"})
    stale_ts = str(int(time.time()) - 125)
    future_ts = str(int(time.time()) + 125)
    assert post_signed(client, payload, timestamp=stale_ts).status_code == 401
    assert post_signed(client, payload, timestamp=future_ts).status_code == 401


def test_raw_body_signature_is_exact() -> None:
    app = create_app(Settings(agents_shared_secret=TEST_SECRET, agent_llm_mode="off"))
    client = TestClient(app)
    payload = make_envelope("AGT-1", "a1.instruction", {"instruction": "Hello"})

    raw_spaced = json.dumps(payload, indent=2).encode("utf-8")
    raw_compact = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ts = str(int(time.time()))
    sig_compact = compute_signature(TEST_SECRET, ts, raw_compact)

    # Sending spaced raw body with signature computed over compact body must fail 401.
    resp = post_signed(client, payload, timestamp=ts, signature_override=sig_compact, raw_override=raw_spaced)
    assert resp.status_code == 401

    # Sending exact compact raw body with compact signature succeeds.
    resp_ok = post_signed(client, payload, timestamp=ts, signature_override=sig_compact, raw_override=raw_compact)
    assert resp_ok.status_code == 200


def test_empty_shared_secret_fails_closed() -> None:
    app = create_app(Settings(agents_shared_secret="", agent_llm_mode="off"))
    client = TestClient(app)
    payload = make_envelope("AGT-1", "a1.instruction", {"instruction": "Hello"})
    resp = post_signed(client, payload, secret="")
    assert resp.status_code == 401

