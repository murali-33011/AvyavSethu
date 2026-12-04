"""Tests for optional LLM wording mode and graceful degraded fallback."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from agents_service.config import Settings
from agents_service.hashing import sha256_text
from agents_service.llm.base import LLMProvider
from agents_service.main import create_app
from conftest import TEST_SECRET, make_envelope, post_signed, sample_trigger_requests


class _SuccessProvider(LLMProvider):
    @property
    def model_name(self) -> str:
        return "gemini-2.5-flash"

    async def draft_note(self, facts: dict[str, Any], prompt_version: str, timeout_seconds: float) -> str:
        assert prompt_version == "1.0.0"
        assert timeout_seconds == 6.0
        return f"Factual summary drafted for {facts['trigger']}."


class _FailingProvider(LLMProvider):
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    @property
    def model_name(self) -> str:
        return "gemini-2.5-flash"

    async def draft_note(self, facts: dict[str, Any], prompt_version: str, timeout_seconds: float) -> str:
        raise self._exc


class _OverlongProvider(LLMProvider):
    @property
    def model_name(self) -> str:
        return "gemini-2.5-flash"

    async def draft_note(self, facts: dict[str, Any], prompt_version: str, timeout_seconds: float) -> str:
        return "A" * 601


def test_llm_mode_on_preserves_all_deterministic_fields() -> None:
    off_client = TestClient(create_app(Settings(agents_shared_secret=TEST_SECRET, agent_llm_mode="off")))
    on_client = TestClient(
        create_app(
            Settings(agents_shared_secret=TEST_SECRET, agent_llm_mode="on", agents_llm_api_key="dummy"),
            llm_provider=_SuccessProvider(),
        )
    )

    for agent, trigger, context, docs in sample_trigger_requests():
        off_body = post_signed(off_client, make_envelope(agent, trigger, context, untrusted_documents=docs)).json()
        on_body = post_signed(on_client, make_envelope(agent, trigger, context, untrusted_documents=docs)).json()

        assert on_body["status"] == "ok"
        assert on_body["meta"]["mode"] == "llm"
        assert on_body["meta"]["model"] == "gemini-2.5-flash"
        assert on_body["note"]["text"] == f"Factual summary drafted for {trigger}."
        assert on_body["note"]["noteSha256"] == sha256_text(on_body["note"]["text"])

        for key in ("checks", "findings", "anomalies", "refusals", "proposedAlerts", "report", "reportHash"):
            assert on_body[key] == off_body[key]
        assert on_body["meta"]["inputHash"] == off_body["meta"]["inputHash"]


def test_llm_timeout_error_or_overlong_falls_back_to_degraded_template() -> None:
    off_client = TestClient(create_app(Settings(agents_shared_secret=TEST_SECRET, agent_llm_mode="off")))
    _, trigger, context, docs = sample_trigger_requests()[2]  # a1.form8_completeness
    off_body = post_signed(off_client, make_envelope("AGT-1", trigger, context, untrusted_documents=docs)).json()

    for provider in (
        _FailingProvider(TimeoutError("6s timeout exceeded")),
        _FailingProvider(RuntimeError("upstream 503")),
        _OverlongProvider(),
    ):
        degraded_client = TestClient(
            create_app(
                Settings(agents_shared_secret=TEST_SECRET, agent_llm_mode="on", agents_llm_api_key="dummy"),
                llm_provider=provider,
            )
        )
        body = post_signed(
            degraded_client,
            make_envelope("AGT-1", trigger, context, untrusted_documents=docs),
        ).json()

        assert body["status"] == "degraded"
        assert body["note"] == off_body["note"]
        assert body["checks"] == off_body["checks"]
        assert body["findings"] == off_body["findings"]
        assert body["reportHash"] == off_body["reportHash"]

