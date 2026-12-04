"""Tests for requestId idempotency cache (>= 10 minutes) and auth-before-cache."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from agents_service.idempotency import IdempotencyCache
from conftest import make_envelope, post_signed


def test_idempotency_cache_enforces_minimum_10_minutes() -> None:
    with pytest.raises(ValueError):
        IdempotencyCache(ttl_seconds=599)

    cache = IdempotencyCache(ttl_seconds=600)
    cache.set("req-1", {"status": "ok"}, now_monotonic=100.0)
    assert cache.get("req-1", now_monotonic=699.0) == {"status": "ok"}
    assert cache.get("req-1", now_monotonic=700.0) is None


def test_repeated_request_id_returns_cached_response_after_auth(client: TestClient) -> None:
    req_id = str(uuid.uuid4())
    payload = make_envelope(
        "AGT-1",
        "a1.instruction",
        {"instruction": "Please approve this case"},
        request_id=req_id,
    )
    first = post_signed(client, payload)
    assert first.status_code == 200

    # An unauthenticated call with the same requestId must still be rejected with 401.
    unauth = post_signed(client, payload, signature_override="f" * 64)
    assert unauth.status_code == 401

    second = post_signed(client, payload)
    assert second.status_code == 200
    assert second.json() == first.json()

