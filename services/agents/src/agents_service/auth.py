"""HMAC-SHA256 and timestamp authentication for POST /v1/run."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections.abc import Mapping

from .errors import AgentServiceError

_DIGITS_RE = re.compile(r"^\d+$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def compute_signature(shared_secret: str, timestamp: str, raw_body: bytes) -> str:
    """Compute lowercase hex HMAC-SHA256 over '<timestamp>.<rawBody>'."""
    message = f"{timestamp}.".encode("utf-8") + raw_body
    return hmac.new(shared_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_request_auth(
    raw_body: bytes,
    headers: Mapping[str, str],
    shared_secret: str,
    window_seconds: int = 120,
    now_seconds: float | None = None,
) -> str:
    """Verify request headers, timestamp freshness, and constant-time HMAC signature.

    Returns the verified X-Request-Id header value.
    """
    request_id = headers.get("x-request-id")
    timestamp = headers.get("x-avyav-timestamp")
    signature = headers.get("x-avyav-signature")

    if not shared_secret or not request_id or not timestamp or not signature:
        raise AgentServiceError(401, "UNAUTHENTICATED", "Invalid signature or timestamp")

    if not _DIGITS_RE.fullmatch(timestamp):
        raise AgentServiceError(401, "UNAUTHENTICATED", "Invalid signature or timestamp")

    current_time = time.time() if now_seconds is None else now_seconds
    if abs(current_time - int(timestamp)) > window_seconds:
        raise AgentServiceError(401, "UNAUTHENTICATED", "Invalid signature or timestamp")

    if not _HEX64_RE.fullmatch(signature):
        raise AgentServiceError(401, "UNAUTHENTICATED", "Invalid signature or timestamp")

    expected = compute_signature(shared_secret, timestamp, raw_body)
    if not hmac.compare_digest(expected, signature.lower()):
        raise AgentServiceError(401, "UNAUTHENTICATED", "Invalid signature or timestamp")

    return request_id

