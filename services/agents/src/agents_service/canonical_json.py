"""RFC 8785 (JCS) canonical JSON serialization."""

from __future__ import annotations

from typing import Any

import rfc8785


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize a JSON-compatible Python value to RFC 8785 canonical JSON UTF-8 bytes."""
    return rfc8785.dumps(value)


def canonical_json_str(value: Any) -> str:
    """Serialize a JSON-compatible Python value to an RFC 8785 canonical JSON string."""
    return canonical_json_bytes(value).decode("utf-8")

