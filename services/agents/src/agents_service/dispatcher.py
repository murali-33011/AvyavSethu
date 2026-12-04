"""Agent and trigger routing for deterministic execution."""

from __future__ import annotations

from typing import Any

from .deterministic.agt1 import DeterministicOutcome, execute_agt1
from .deterministic.agt2 import execute_agt2
from .deterministic.document_safety import detect_prompt_injections
from .schemas import RunRequest


def dispatch_deterministic(request: RunRequest, validated_context: Any) -> DeterministicOutcome:
    """Scan untrusted documents for prompt injection and run deterministic trigger logic."""
    anomalies = detect_prompt_injections(request.untrustedDocuments)
    if request.agent == "AGT-1":
        return execute_agt1(request.trigger, validated_context, request.untrustedDocuments, anomalies)
    return execute_agt2(request.trigger, validated_context, request.untrustedDocuments, anomalies)

