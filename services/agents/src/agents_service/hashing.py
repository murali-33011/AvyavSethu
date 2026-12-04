"""SHA-256 hashing utilities aligned with RFC 8785 canonical JSON."""

from __future__ import annotations

import hashlib
from typing import Any

from .canonical_json import canonical_json_bytes


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of UTF-8 encoded text."""
    return sha256_bytes(text.encode("utf-8"))


def hash_canonical(value: Any) -> str:
    """Return lowercase hexadecimal SHA-256 digest of RFC 8785 JCS(value)."""
    return sha256_bytes(canonical_json_bytes(value))

