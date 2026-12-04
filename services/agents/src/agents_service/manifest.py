"""Agent manifest loader for GET /v1/manifest."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_manifest(manifest_path: Path, llm_mode: str) -> dict[str, Any]:
    """Load the static agent manifest and attach active runtime mode."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["mode"] = "llm" if llm_mode == "on" else "deterministic"
    return data

