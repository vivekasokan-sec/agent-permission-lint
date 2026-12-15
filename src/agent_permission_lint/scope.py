"""Lexical filesystem-scope checks.

Paths are judged as written. Nothing is resolved on disk, and nothing is
expanded against the account running the linter. A symlink, or a home
directory the host expands later, can still make a scoped-looking path broad.
"""

import re
from dataclasses import dataclass

from agent_permission_lint.models import Severity

_WORKSPACE = "${workspaceFolder}"
_HOME_EXACT = {
    "~",
    "${userhome}",
    "${home}",
    "$home",
    "${env:home}",
    "${env:userprofile}",
    "${userprofile}",
    "%userprofile%",
    "%homepath%",
}
_MEDIUM_DIRS = {
    "/tmp",
    "/var",
    "/var/tmp",
    "/private/tmp",
    "/private",
    "/etc",
    "/usr",
    "/opt",
}
_SENSITIVE_SEGMENTS = {".ssh", ".aws", ".gnupg", ".kube", ".azure"}
_SENSITIVE_BASENAMES = {
    ".netrc",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials",
    "credentials.json",
}


@dataclass(frozen=True)
class ScopeGrant:
    severity: Severity
    reason: str


def _collapse(path: str) -> str:
    absolute = path.startswith("/")
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    collapsed = "/".join(parts)
    if absolute:
        return "/" + collapsed if collapsed else "/"
    return collapsed


def _strip_wrapping_quotes(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1].strip()
    return text


def classify_filesystem_scope(raw: str) -> ScopeGrant | None:
    text = _strip_wrapping_quotes(raw)
    if not text or text in {".", "./"}:
        return None
    if "://" in text:
        return None
    norm = text.replace("\\", "/")
    lower = norm.lower()
    token = _WORKSPACE.lower()
    if lower.startswith(token) and (len(norm) == len(_WORKSPACE) or norm[len(_WORKSPACE)] in "/\\"):
        rest = norm[len(_WORKSPACE) :]
        collapsed = _collapse("/workspace" + rest)
        if collapsed == "/workspace" or collapsed.startswith("/workspace/"):
            return None
        return ScopeGrant(Severity.MEDIUM, "path escapes ${workspaceFolder}")

    globbed = False
    trimmed = norm
    if trimmed.endswith("/**"):
        globbed = True
        trimmed = trimmed[:-3]
    elif trimmed.endswith("/*"):
        globbed = True
        trimmed = trimmed[:-2]
    trimmed = trimmed.rstrip("/") or ("/" if norm.startswith("/") else trimmed)
    low = trimmed.lower()

    if low in _HOME_EXACT:
        return ScopeGrant(Severity.HIGH, "path is the home directory")
    if re.fullmatch(r"[A-Za-z]:", trimmed):
        return ScopeGrant(Severity.CRITICAL, "path is a drive root")
    if trimmed in {"/", "*"} or (globbed and trimmed in {"", "/"}):
        if trimmed == "*":
            return ScopeGrant(Severity.HIGH, "path is an unbounded glob")
        return ScopeGrant(Severity.CRITICAL, "path is the filesystem root")

    collapsed = _collapse(trimmed)
    posix = collapsed
    drive = re.match(r"^([A-Za-z]:)(/.*)?$", collapsed)
    if drive:
        posix = drive.group(2) or "/"
        if posix == "/":
            return ScopeGrant(Severity.CRITICAL, "path is a drive root")

    if posix == "/":
        return ScopeGrant(Severity.CRITICAL, "path resolves to the filesystem root")
    if posix.lower() in {"/users", "/home"}:
        return ScopeGrant(Severity.CRITICAL, "path covers every home directory on the machine")
    if re.fullmatch(r"/(Users|home)/[^/]+", posix, re.IGNORECASE):
        return ScopeGrant(Severity.HIGH, "path is a home directory")
    if posix.lower() in _MEDIUM_DIRS:
        return ScopeGrant(Severity.MEDIUM, f"path is the broad system directory {posix}")
    return None


def is_sensitive_path(raw: str) -> bool:
    text = _strip_wrapping_quotes(raw).replace("\\", "/")
    if text.endswith("/**"):
        text = text[:-3]
    elif text.endswith("/*"):
        text = text[:-2]
    base_preview = text.rstrip("/").split("/")[-1].lower()
    if "example" in base_preview or "sample" in base_preview or "template" in base_preview:
        return False
    parts = [part for part in text.split("/") if part not in {"", ".", ".."}]
    if any(part.lower() in _SENSITIVE_SEGMENTS for part in parts):
        return True
    if not parts:
        return False
    base = parts[-1].lower()
    if base.startswith(".env"):
        return True
    return base in _SENSITIVE_BASENAMES
