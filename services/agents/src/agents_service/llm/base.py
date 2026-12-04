"""Replaceable LLM provider interface for optional wording generation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class LLMProvider(ABC):
    """Language-only provider interface; must never compute checks or findings."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Identifier of the configured model."""

    @abstractmethod
    async def draft_note(
        self,
        facts: dict[str, Any],
        prompt_version: str,
        timeout_seconds: float,
    ) -> str:
        """Draft a factual, non-accusatory English note from deterministic facts."""

