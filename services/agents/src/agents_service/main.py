"""FastAPI entrypoint and HTTP endpoint wiring for the Agents Service."""

from __future__ import annotations

import logging
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .auth import verify_request_auth
from .config import Settings, load_settings
from .dispatcher import dispatch_deterministic
from .errors import AgentServiceError, agent_service_error_handler, unhandled_error_handler
from .hashing import hash_canonical, sha256_text
from .idempotency import IdempotencyCache
from .llm.base import LLMProvider
from .llm.gemini import GeminiProvider
from .llm.wording import resolve_note_wording
from .manifest import load_manifest
from .schemas import NoteBlock, ResponseMeta, RunResponse, assert_safe_output
from .validation.common import parse_and_validate_envelope, validate_agent_trigger
from .validation.trigger_fields import validate_trigger_context

logger = logging.getLogger("agents_service")


def create_app(
    settings: Settings | None = None,
    llm_provider: LLMProvider | None = None,
) -> FastAPI:
    """Build and configure the FastAPI advisory agents application."""
    cfg = settings if settings is not None else load_settings()
    cache = IdempotencyCache(ttl_seconds=cfg.idempotency_ttl_seconds)

    resolved_provider: LLMProvider | None = llm_provider
    if resolved_provider is None and cfg.agent_llm_mode == "on" and cfg.agents_llm_api_key:
        resolved_provider = GeminiProvider(api_key=cfg.agents_llm_api_key, model=cfg.gemini_model)

    app = FastAPI(title="AVYAV SETHU Agents Service", version=cfg.contract_version, telemetry={"logs": False})
    app.add_exception_handler(AgentServiceError, agent_service_error_handler)
    app.add_exception_handler(Exception, unhandled_error_handler)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "advisory": True,
            "mode": "llm" if cfg.agent_llm_mode == "on" else "deterministic",
        }

    @app.get("/v1/manifest")
    async def manifest() -> dict[str, Any]:
        return load_manifest(cfg.manifest_path, cfg.agent_llm_mode)

    @app.post("/v1/run")
    async def run_agent(request: Request) -> JSONResponse:
        started_ns = time.monotonic_ns()
        raw_body = await request.body()

        header_request_id = verify_request_auth(
            raw_body=raw_body,
            headers=request.headers,
            shared_secret=cfg.agents_shared_secret,
            window_seconds=cfg.timestamp_window_seconds,
        )

        parsed = parse_and_validate_envelope(raw_body, header_request_id)
        validate_agent_trigger(parsed.agent, parsed.trigger)
        validated_context = validate_trigger_context(parsed.trigger, parsed.context)

        request_id_str = str(parsed.requestId)
        cached = cache.get(request_id_str)
        if cached is not None:
            latency_ms = max(0, (time.monotonic_ns() - started_ns) // 1_000_000)
            logger.info(
                "requestId=%s trigger=%s status=%s latencyMs=%d cached=true",
                request_id_str,
                parsed.trigger,
                cached.get("status", "ok"),
                latency_ms,
            )
            return JSONResponse(status_code=200, content=cached)

        input_hash = hash_canonical(parsed.context)
        outcome = dispatch_deterministic(parsed, validated_context)
        report_hash = hash_canonical(outcome.report) if outcome.report is not None else None

        wording = await resolve_note_wording(
            llm_mode=cfg.agent_llm_mode,
            provider=resolved_provider,
            facts_for_llm=outcome.facts_for_llm,
            fallback_note=outcome.note_text,
            prompt_version=cfg.prompt_version,
            timeout_seconds=cfg.llm_timeout_seconds,
        )

        note_sha256 = sha256_text(wording.text)
        latency_ms = max(0, (time.monotonic_ns() - started_ns) // 1_000_000)

        response_model = RunResponse(
            contractVersion=cfg.contract_version,
            requestId=request_id_str,
            agent=parsed.agent,
            trigger=parsed.trigger,
            status=wording.status,
            advisory=True,
            checks=outcome.checks,
            findings=outcome.findings,
            anomalies=outcome.anomalies,
            refusals=outcome.refusals,
            proposedAlerts=outcome.proposedAlerts,
            note=NoteBlock(text=wording.text, noteSha256=note_sha256),
            report=outcome.report,
            reportHash=report_hash,
            meta=ResponseMeta(
                mode=wording.mode,
                model=wording.model,
                promptVersion=cfg.prompt_version,
                latencyMs=latency_ms,
                inputHash=input_hash,
            ),
        )
        payload = response_model.model_dump()
        assert_safe_output(payload)

        cache.set(request_id_str, payload)
        logger.info(
            "requestId=%s trigger=%s status=%s latencyMs=%d cached=false",
            request_id_str,
            parsed.trigger,
            wording.status,
            latency_ms,
        )
        return JSONResponse(status_code=200, content=payload)

    return app


app = create_app()

