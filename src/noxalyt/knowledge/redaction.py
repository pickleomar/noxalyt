"""Allow-list-friendly secret redaction for knowledge ingestion.

These patterns remove common credential and secret forms before content is
hashed, stored, embedded, or returned by retrieval. They are a safety layer,
not a substitute for source review and allow-listed operational projections.
"""

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class RedactionResult:
    """Redacted text plus non-secret category labels for audit metadata."""

    text: str
    redactions: tuple[str, ...]


_PATTERNS = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "authorization_header",
        re.compile(r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic)\s+[^\s\"']+"),
        "[REDACTED_AUTH_HEADER]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
        "[REDACTED_TOKEN]",
    ),
    (
        "secret_assignment",
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|"
            r"password|passwd|pwd)\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
        ),
        r"\1: [REDACTED_SECRET]",
    ),
    (
        "flag",
        re.compile(r"(?i)\b(?:flag|ctf|htb|picoctf)\{[^}\n]{1,200}\}"),
        "[REDACTED_FLAG]",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "api_key",
        re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED_SLACK_TOKEN]",
    ),
)


def redact_text(text: str) -> RedactionResult:
    """Replace known secret forms and return category-only audit metadata."""
    if not isinstance(text, str):
        raise TypeError("redact_text expects a string")
    redacted = text
    categories: list[str] = []
    for category, pattern, replacement in _PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        categories.extend([category] * count)
    return RedactionResult(text=redacted, redactions=tuple(categories))
