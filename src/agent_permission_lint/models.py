"""Shared types. Findings point at a file location; rule text lives in the catalog."""

from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    NOTE = "note"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


RANK: dict[Severity, int] = {
    Severity.NOTE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Location:
    path: str
    line: int
    column: int


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    location: Location
    snippet: str
    suppressed_by: str | None = None


@dataclass(frozen=True)
class Leaf:
    """A scalar in the config tree, with the key path that reached it."""

    path: tuple[str, ...]
    value: str
    line: int
    column: int

    @property
    def key(self) -> str:
        return self.path[-1] if self.path else ""

    def dotted(self) -> str:
        return ".".join(self.path)


@dataclass(frozen=True)
class Server:
    name: str
    family: str
    enabled: bool
    command: Leaf | None
    args: tuple[Leaf, ...]
    url: Leaf | None
    cwd: Leaf | None
    tools: tuple[Leaf, ...]
    auto_approve: tuple[Leaf, ...]
    start_line: int
    end_line: int


@dataclass(frozen=True)
class Directive:
    """An in-source suppression. ``error`` set means it does not suppress."""

    kind: str
    rules: tuple[str, ...]
    reason: str | None
    line: int
    start: int
    end: int
    target: int | None
    error: str | None


@dataclass(frozen=True)
class Document:
    path: str
    text: str
    leaves: tuple[Leaf, ...]
    servers: tuple[Server, ...]
    directives: tuple[Directive, ...]
    parse_error: str | None = None
    parse_line: int = 1
    parse_column: int = 1


@dataclass(frozen=True)
class Node:
    kind: str
    value: object
    line: int
    column: int
    end_line: int
    end_column: int


def line_snippet(text: str, line: int, redact: str | None = None) -> str:
    rows = text.splitlines()
    if not 1 <= line <= len(rows):
        return ""
    raw = rows[line - 1].strip()
    if redact:
        raw = raw.replace(redact, "<redacted>")
    if len(raw) > 200:
        return raw[:197] + "..."
    return raw
