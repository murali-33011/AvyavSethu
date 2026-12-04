"""Tests for GET /v1/manifest."""

from fastapi.testclient import TestClient


def test_manifest_lists_both_agents_and_all_14_triggers(client: TestClient) -> None:
    response = client.get("/v1/manifest")
    assert response.status_code == 200
    body = response.json()
    assert body["contractVersion"] == "1.0"
    assert body["advisory"] is True
    assert body["mode"] == "deterministic"

    agents = {a["id"]: a for a in body["agents"]}
    assert set(agents.keys()) == {"AGT-1", "AGT-2"}
    assert len(agents["AGT-1"]["triggers"]) == 10
    assert len(agents["AGT-2"]["triggers"]) == 4
    assert len(body["triggers"]) == 14

