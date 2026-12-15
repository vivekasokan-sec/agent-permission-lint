"""Credential shapes found in config values.

This is intentionally narrower than a secret scanner. Known token prefixes
and secret-like key names are high-signal in an agent config. A general
entropy pass is not: config files are full of long opaque ids that are not
credentials. Placeholders and client variable references are skipped.
"""

import re
from dataclasses import dataclass

from agent_permission_lint.models import Severity

_PLACEHOLDER = re.compile(r"(?i)replace[-_ ]?me|place[-_ ]?holder|changeme|redacted")
# A short stand-in such as "not-a-real-token" has no digit, so the generic
# check already skips it. A longer labeled example that includes a digit
# (EXAMPLE-NOT-A-REAL-KEY-0000) is still a literal and is reported.
_NOT_A_REAL = re.compile(r"(?i)not[-_ ]?a[-_ ]?real")
_PLACEHOLDER_EXACT = re.compile(
    r"(?i)^(your[-_ ]\w+|example|dummy|fake|todo|xxx+|test|sample|password|secret|token|none|null|changeme)$"
)
_SECRET_KEY = re.compile(
    r"(?i)(?:^|[._-])(?:"
    r"api[_-]?key|apikey|secret|token|password|passwd|credential|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|refresh[_-]?token"
    r")(?:$|[._-])"
)
_INTERPOLATION = re.compile(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*")

# Anthropic's prefix is listed before the broader sk- pattern so a single
# value is reported once.
_PATTERNS: tuple[tuple[str, str, Severity], ...] = (
    ("private-key", r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----", Severity.CRITICAL),
    ("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b", Severity.HIGH),
    ("github-token", r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", Severity.HIGH),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", Severity.HIGH),
    ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", Severity.HIGH),
    ("google-api-key", r"\bAIza[0-9A-Za-z\-_]{35}\b", Severity.HIGH),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{16,}\b", Severity.HIGH),
    ("api-key", r"\bsk-[A-Za-z0-9]{20,}\b", Severity.HIGH),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", Severity.HIGH),
)
_USERINFO = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s:@]+):([^/\s@]+)@")
_BEARER = re.compile(r"(?i)bearer\s+([A-Za-z0-9._\-]{16,})")


@dataclass(frozen=True)
class CredentialHit:
    severity: Severity
    kind: str
    secret: str


def is_placeholder(value: str) -> bool:
    text = value.strip()
    if _PLACEHOLDER.search(text) or _PLACEHOLDER_EXACT.fullmatch(text):
        return True
    if text.startswith("AKIA") and "EXAMPLE" in text:
        return True
    return _NOT_A_REAL.search(text) is not None and re.search(r"\d", text) is None


def _without_interpolation(value: str) -> str:
    return _INTERPOLATION.sub("", value)


def _generic_secret(value: str) -> bool:
    text = value.strip()
    if not 12 <= len(text) <= 512:
        return False
    if any(char.isspace() for char in text):
        return False
    if is_placeholder(text) or "${" in text or text.startswith("$"):
        return False
    if "://" in text or text.startswith(("/", "./", "../", "~")):
        return False
    if re.fullmatch(r"[A-Za-z]+", text):
        return False
    return re.search(r"\d", text) is not None and re.search(r"[A-Za-z]", text) is not None


def _overlaps(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(start < span_end and end > span_start for span_start, span_end in spans)


def detect_credentials(key: str, value: str) -> list[CredentialHit]:
    if not value or not value.strip():
        return []
    haystack = _without_interpolation(value)
    hits: list[CredentialHit] = []
    spans: list[tuple[int, int]] = []
    for kind, pattern, severity in _PATTERNS:
        for match in re.finditer(pattern, haystack):
            if is_placeholder(match.group(0)) or _overlaps(spans, match.start(), match.end()):
                continue
            spans.append((match.start(), match.end()))
            hits.append(CredentialHit(severity, kind, match.group(0)))
    for match in _USERINFO.finditer(value):
        password = match.group(2)
        if len(password) < 8 or is_placeholder(password) or password.startswith("$"):
            continue
        hits.append(CredentialHit(Severity.HIGH, "url-userinfo", password))
    for match in _BEARER.finditer(haystack):
        token = match.group(1)
        if is_placeholder(token) or _overlaps(spans, match.start(1), match.end(1)):
            continue
        spans.append((match.start(1), match.end(1)))
        hits.append(CredentialHit(Severity.HIGH, "bearer", token))
    if not hits and _SECRET_KEY.search(key) and _generic_secret(value):
        hits.append(CredentialHit(Severity.HIGH, "generic", value.strip()))
    return hits


_KIND_TEXT = {
    "private-key": "private key",
    "aws-access-key": "AWS-shaped access key id",
    "github-token": "GitHub-shaped token",
    "slack-token": "Slack-shaped token",
    "google-api-key": "Google-shaped API key",
    "anthropic-key": "model-API-shaped key",
    "api-key": "model-API-shaped key",
    "jwt": "JWT-shaped token",
    "url-userinfo": "password embedded in a URL",
    "bearer": "bearer token",
    "generic": "plaintext value for a secret-like key",
}


def credential_phrase(kind: str) -> str:
    return _KIND_TEXT.get(kind, "credential")
