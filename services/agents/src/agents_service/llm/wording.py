"""Safe note wording orchestration with deterministic fallback."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from ..deterministic.templates import sanitize_factual_text
from .base import LLMProvider

_ACCUSATORY_RE = re.compile(
    r"\b(?:fraud|fraudulent|forged|forgery|tampered|tampering|suspect|suspicious|malicious|guilty)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class WordingResult:
    """Resolved note wording and execution metadata."""

    text: str
    status: Literal["ok", "degraded"]
    mode: Literal["deterministic", "llm"]
    model: str | None


async def resolve_note_wording(
    llm_mode: str,
    provider: LLMProvider | None,
    facts_for_llm: dict[str, Any],
    fallback_note: str,
    prompt_version: str,
    timeout_seconds: float,
) -> WordingResult:
    """Return deterministic template text in off mode, or safely query LLM in on mode."""
    safe_fallback = sanitize_factual_text(fallback_note)
    if llm_mode != "on":
        return WordingResult(
            text=safe_fallback,
            status="ok",
            mode="deterministic",
            model=None,
        )

    if provider is None:
        return WordingResult(
            text=safe_fallback,
            status="degraded",
            mode="deterministic",
            model=None,
        )

    try:
        candidate = await provider.draft_note(
            facts=facts_for_llm,
            prompt_version=prompt_version,
            timeout_seconds=timeout_seconds,
        )
        normalized = " ".join(candidate.split()).strip()
        if not normalized or len(normalized) > 600 or _ACCUSATORY_RE.search(normalized):
            return WordingResult(
                text=safe_fallback,
                status="degraded",
                mode="deterministic",
                model=None,
            )
        return WordingResult(
            text=normalized,
            status="ok",
            mode="llm",
            model=provider.model_name,
        )
    except Exception:
        return WordingResult(
            text=safe_fallback,
            status="degraded",
            mode="deterministic",
            model=None,
        )

