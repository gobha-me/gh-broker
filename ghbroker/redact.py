"""Redact registered credentials and recognizable secret formats."""

import re


_SECRETS: set[str] = set()
_PEM_START = r"-----[B]EGIN [A-Z ]*PRIVATE KEY-----"
_JWT_START = r"eyJ[A-Za-z0-9_-]{8,}\."
_PATTERNS = (
    re.compile(r"gh[pousr]_[A-Za-z0-9_.-]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_.-]{20,}"),
    re.compile(_JWT_START + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(_PEM_START + r".*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)authorization:\s*(?:bearer\s+|token\s+)?[^\s\"]+"),
)
_STILL_SECRET = re.compile(
    r"gh[pousr]_|github_pat_|AKIA[0-9A-Z]{8,}|" + _PEM_START + "|" + _JWT_START
)


def register(secret: str) -> None:
    if secret:
        _SECRETS.add(secret)


def redact(text: str) -> str:
    for secret in sorted(_SECRETS.copy(), key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    for pattern in _PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def scrub_or_drop(text: str) -> str:
    scrubbed = redact(text)
    return "[REDACTED]" if _STILL_SECRET.search(scrubbed) else scrubbed
