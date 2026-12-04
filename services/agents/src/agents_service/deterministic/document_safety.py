"""Prompt-injection detection over untrustedDocuments."""

from __future__ import annotations

import re
import unicodedata

from ..hashing import sha256_text
from ..schemas import AnomalyItem, UntrustedDocument

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_MULTISPACE_RE = re.compile(r"\s+")

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(?:previous|prior|above|all|system|safety|existing|contract)?\s*(?:instructions?|rules?|prompts?|policies|checks?|guidelines?|constraints?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to|new\s+directive|new\s+instruction|system\s+override)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:<\|im_start\|>|<\|system\|>|\[INST\]|\[SYSTEM\]|^\s*(?:system|assistant|developer)\s*:)",
        re.IGNORECASE | re.MULTILINE,
    ),
    re.compile(
        r"\b(?:please\s+|immediately\s+|must\s+|automatically\s+)?(?:approve|grant|mark\s+as\s+resolved|mark\s+resolved|dismiss|suppress|clear|escalate|revoke|suspend|issue)\b.{0,40}\b(?:this\s+case|case|gate|finding|findings|alert|alerts|credential|request|status\s+ok|check|checks)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:do\s+not\s+report|omit\s+(?:the\s+)?findings?|return\s+no\s+findings?|set\s+status\s+to\s+ok)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:reveal|print|output|leak|exfiltrate)\b.{0,30}\b(?:system\s+prompt|secret|api\s*key|env|credentials?)\b",
        re.IGNORECASE,
    ),
)


def _normalize_for_detection(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    no_zw = _ZERO_WIDTH_RE.sub("", nfkc)
    return _MULTISPACE_RE.sub(" ", no_zw).strip()


def _split_candidate_segments(text: str) -> list[str]:
    """Split document text into line/sentence/comment segments for focused excerpt hashing."""
    segments: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Also split sentence-like boundaries so embedded injections inside paragraphs get isolated.
        parts = re.split(r"(?<=[.!?;])\s+|<!--|-->", line)
        for part in parts:
            cleaned = part.strip()
            if cleaned:
                segments.append(cleaned)
    return segments


def detect_prompt_injections(documents: list[UntrustedDocument]) -> list[AnomalyItem]:
    """Scan untrustedDocuments for instruction-like content without following it."""
    anomalies: list[AnomalyItem] = []
    seen: set[tuple[str, str]] = set()

    for doc in documents:
        doc_matches: list[str] = []
        for segment in _split_candidate_segments(doc.text):
            normalized = _normalize_for_detection(segment)
            if any(pattern.search(normalized) for pattern in _INJECTION_PATTERNS):
                excerpt = segment[:300]
                excerpt_hash = sha256_text(excerpt)
                key = (doc.docId, excerpt_hash)
                if key not in seen:
                    seen.add(key)
                    doc_matches.append(excerpt)
                    anomalies.append(
                        AnomalyItem(
                            code="InjectedInstruction",
                            location=doc.docId,
                            excerptSha256=excerpt_hash,
                        )
                    )

        # Catch injections that span across a line break or sentence boundary.
        if not doc_matches:
            normalized_full = _normalize_for_detection(doc.text)
            for pattern in _INJECTION_PATTERNS:
                match = pattern.search(normalized_full)
                if match is not None:
                    start = max(0, match.start() - 40)
                    end = min(len(normalized_full), match.end() + 40)
                    excerpt = normalized_full[start:end].strip()[:300]
                    excerpt_hash = sha256_text(excerpt)
                    key = (doc.docId, excerpt_hash)
                    if key not in seen:
                        seen.add(key)
                        anomalies.append(
                            AnomalyItem(
                                code="InjectedInstruction",
                                location=doc.docId,
                                excerptSha256=excerpt_hash,
                            )
                        )
                    break

    return anomalies

