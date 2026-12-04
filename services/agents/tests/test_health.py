"""Smoke tests for GET /healthz."""

from fastapi.testclient import TestClient


def test_healthz_returns_ok_and_advisory(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["advisory"] is True
    assert body["mode"] == "deterministic"

