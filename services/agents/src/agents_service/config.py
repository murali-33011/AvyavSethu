"""Configuration loading and validation for the AVYAV SETHU Agents Service."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """Validated runtime settings for the agents HTTP service."""

    agents_shared_secret: str
    agent_llm_mode: str = "off"
    agents_llm_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    llm_timeout_seconds: float = 6.0
    port: int = 8100
    timestamp_window_seconds: int = 120
    idempotency_ttl_seconds: int = 900
    contract_version: str = "1.0"
    prompt_version: str = "1.0.0"
    manifest_path: Path = Path(__file__).resolve().parents[2] / "agent-manifest.json"


def load_settings() -> Settings:
    """Load and validate service settings from environment variables."""
    llm_mode = os.getenv("AGENT_LLM_MODE", "off").strip().lower() or "off"
    if llm_mode not in {"off", "on"}:
        raise ValueError(f"AGENT_LLM_MODE must be 'off' or 'on', got {llm_mode!r}")

    port_raw = os.getenv("PORT", "8100").strip() or "8100"
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise ValueError(f"PORT must be an integer, got {port_raw!r}") from exc

    return Settings(
        agents_shared_secret=os.getenv("AGENTS_SHARED_SECRET", ""),
        agent_llm_mode=llm_mode,
        agents_llm_api_key=os.getenv("AGENTS_LLM_API_KEY", "").strip(),
        gemini_model=os.getenv("AGENTS_LLM_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
        port=port,
    )

