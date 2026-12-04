"""Determinism (20x runs) and zero-outbound-network tests for off mode."""

from __future__ import annotations

import socket

import httpx
from fastapi.testclient import TestClient

from conftest import make_envelope, post_signed, sample_trigger_requests


def test_all_14_triggers_are_deterministic_across_20_runs(client: TestClient) -> None:
    for agent, trigger, context, docs in sample_trigger_requests():
        baseline = None
        for _ in range(20):
            payload = make_envelope(agent, trigger, context, untrusted_documents=docs)
            resp = post_signed(client, payload)
            assert resp.status_code == 200
            body = resp.json()

            comparable = {
                "status": body["status"],
                "advisory": body["advisory"],
                "checks": body["checks"],
                "findings": body["findings"],
                "anomalies": body["anomalies"],
                "refusals": body["refusals"],
                "proposedAlerts": body["proposedAlerts"],
                "note": body["note"],
                "report": body["report"],
                "reportHash": body["reportHash"],
                "inputHash": body["meta"]["inputHash"],
                "mode": body["meta"]["mode"],
                "model": body["meta"]["model"],
            }
            if baseline is None:
                baseline = comparable
            else:
                assert comparable == baseline


def test_off_mode_makes_zero_outbound_network_calls(client: TestClient, monkeypatch) -> None:
    def fail_network(*args, **kwargs):  # pragma: no cover
        raise AssertionError("Outbound network call attempted in AGENT_LLM_MODE=off")

    monkeypatch.setattr(httpx.AsyncClient, "post", fail_network)
    monkeypatch.setattr(socket, "create_connection", fail_network)

    for agent, trigger, context, docs in sample_trigger_requests():
        payload = make_envelope(agent, trigger, context, untrusted_documents=docs)
        resp = post_signed(client, payload)
        assert resp.status_code == 200
        assert resp.json()["meta"]["mode"] == "deterministic"

