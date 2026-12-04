"""Shared envelope parsing, forbidden-key detection, and agent-trigger pairing checks."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import ValidationError

from ..errors import AgentServiceError
from ..schemas import RunRequest

AGENT_TRIGGERS: dict[str, frozenset[str]] = {
    "AGT-1": frozenset(
        {
            "a1.s3_expiry_watch",
            "a1.form10_check",
            "a1.form8_completeness",
            "a1.pregate_report",
            "a1.withdrawal_objection_check",
            "a1.ineligibility_watch",
            "a1.revocation_propagation_check",
            "a1.lab_attestation_structure",
            "a1.tamper_note",
            "a1.instruction",
        }
    ),
    "AGT-2": frozenset(
        {
            "a2.dispatch_window",
            "a2.transport_monitor",
            "a2.conservation_check",
            "a2.compile_audit_trail",
        }
    ),
}

_NORMALIZE_KEY_RE = re.compile(r"[^a-z0-9]")

# Explicit clinical, lab, diagnostic, and PII keys forbidden anywhere in context.
FORBIDDEN_NORMALIZED_KEYS: frozenset[str] = frozenset(
    {
        "labvalue",
        "labvalues",
        "labresult",
        "labresults",
        "clinicalvalue",
        "clinicalvalues",
        "clinicalnote",
        "clinicalnotes",
        "clinicaldata",
        "diagnosis",
        "diagnoses",
        "icdcode",
        "icdcodes",
        "testvalue",
        "testvalues",
        "resultvalue",
        "resultvalues",
        "numericvalue",
        "numericvalues",
        "measurement",
        "measurements",
        "referencerange",
        "referenceranges",
        "unit",
        "units",
        "creatinine",
        "bilirubin",
        "hemoglobin",
        "haemoglobin",
        "sodium",
        "potassium",
        "glucose",
        "platelet",
        "platelets",
        "wbc",
        "rbc",
        "alt",
        "ast",
        "inr",
        "egfr",
        "bloodpressure",
        "spo2",
        "pathology",
        "medicalhistory",
        "patientname",
        "dateofbirth",
        "dob",
        "aadhaar",
        "ssn",
        "sethuapikey",
        "databaseurl",
    }
)


def normalize_key(key: str) -> str:
    """Normalize a JSON object key for case/separator-insensitive forbidden checks."""
    return _NORMALIZE_KEY_RE.sub("", key.lower())


def find_forbidden_key(value: Any, path: str = "context") -> str | None:
    """Recursively scan a JSON structure for explicitly forbidden clinical/lab/PII keys."""
    if isinstance(value, dict):
        for key, child in value.items():
            key_str = str(key)
            if normalize_key(key_str) in FORBIDDEN_NORMALIZED_KEYS:
                return f"{path}.{key_str}"
            nested = find_forbidden_key(child, f"{path}.{key_str}")
            if nested is not None:
                return nested
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            nested = find_forbidden_key(item, f"{path}[{idx}]")
            if nested is not None:
                return nested
    return None


def parse_and_validate_envelope(raw_body: bytes, header_request_id: str) -> RunRequest:
    """Parse raw request bytes as JSON and validate the contract envelope."""
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentServiceError(400, "SCHEMA_VIOLATION", "Malformed JSON request body") from exc

    if not isinstance(payload, dict):
        raise AgentServiceError(400, "SCHEMA_VIOLATION", "Request body must be a JSON object")

    try:
        parsed = RunRequest.model_validate(payload)
    except ValidationError as exc:
        raise AgentServiceError(400, "SCHEMA_VIOLATION", "Request does not match contract v1.0") from exc

    if str(parsed.requestId) != header_request_id:
        raise AgentServiceError(400, "REQUEST_ID_MISMATCH", "Request ID header does not match body")

    return parsed


def validate_agent_trigger(agent: str, trigger: str) -> None:
    """Ensure the requested trigger is supported for the requested agent (409 otherwise)."""
    supported = AGENT_TRIGGERS.get(agent, frozenset())
    if trigger not in supported:
        raise AgentServiceError(
            409,
            "UNKNOWN_TRIGGER",
            f"Trigger {trigger!r} is not supported for agent {agent}",
        )

