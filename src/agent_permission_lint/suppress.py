"""In-source suppressions.

A suppression is a review note, not a mute button. It is ignored unless it
names a known rule and gives a reason that is long enough to be a phrase.

Comments (JSONC ``//`` and ``/* */``, and ``#`` in YAML and TOML)::

    # apl-disable-next-line APL001: scratch volume in CI
    # apl-disable-line APL001: scratch volume in CI
    # apl-disable-file APL001: fixture checked in on purpose

Strict JSON, which has no comments, uses a key on the object that should be
covered, including nested values::

    "x-apl-suppress": [{"rule": "APL001", "reason": "scratch volume in CI"}]
"""

import re
from dataclasses import replace

from agent_permission_lint.models import Directive, Document, Finding
from agent_permission_lint.rules.catalog import BY_ID, make_finding

MIN_REASON = 8

_DIRECTIVE = re.compile(
    r"apl-disable-(next-line|line|file)\s+"
    r"([A-Za-z][A-Za-z0-9]+(?:\s*,\s*[A-Za-z][A-Za-z0-9]+)*)"
    r"\s*(?::\s*(.*?))?\s*$",
    re.IGNORECASE,
)


def valid_reason(text: str | None) -> str | None:
    if text is None:
        return None
    cleaned = " ".join(text.split())
    if len(cleaned) < MIN_REASON or " " not in cleaned:
        return None
    return cleaned


def _hash_comment(line: str) -> str | None:
    in_string = False
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if in_string:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                in_string = False
            index += 1
            continue
        if char in {'"', "'"}:
            in_string = True
            quote = char
            index += 1
            continue
        if char == "#":
            return line[index + 1 :]
        index += 1
    return None


def _next_code_line(lines: list[str], comment_line: int) -> int | None:
    for index in range(comment_line, len(lines)):
        stripped = lines[index].strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue
        return index + 1
    return None


def block_directives_from_comments(
    text: str,
    json_comments: list[tuple[int, str]] | None,
) -> list[Directive]:
    lines = text.splitlines()
    raw: list[tuple[int, str]] = []
    if json_comments is not None:
        raw.extend(json_comments)
    else:
        for index, line in enumerate(lines, 1):
            comment = _hash_comment(line)
            if comment is not None:
                raw.append((index, comment))
    directives: list[Directive] = []
    for line_no, body in raw:
        match = _DIRECTIVE.search(body)
        if match is None:
            if re.search(r"apl-disable", body, re.IGNORECASE):
                directives.append(_broken(line_no, "unrecognized suppression directive"))
            continue
        kind = match.group(1).lower()
        rules = tuple(part.strip().upper() for part in match.group(2).split(",") if part.strip())
        reason = valid_reason(match.group(3))
        error: str | None = None
        target: int | None = None
        start = line_no
        end = line_no
        if reason is None:
            error = f"suppression reason must be a phrase of at least {MIN_REASON} characters"
        elif kind == "file":
            start, end = 1, max(len(lines), 1)
        elif kind == "line":
            target = line_no
        else:
            target = _next_code_line(lines, line_no)
            if target is None:
                error = "suppression has no following line"
            else:
                start = end = target
        directives.append(
            Directive(
                kind=kind,
                rules=rules,
                reason=reason,
                line=line_no,
                start=start,
                end=end,
                target=target,
                error=error,
            )
        )
    return directives


def _broken(line: int, error: str) -> Directive:
    return Directive(
        kind="line",
        rules=(),
        reason=None,
        line=line,
        start=line,
        end=line,
        target=line,
        error=error,
    )


def _invalid(doc: Document, directive: Directive, message: str) -> Finding:
    return make_finding(
        "APL900",
        message=message,
        file=doc.path,
        line=directive.line,
        column=1,
        text=doc.text,
    )


def apply_suppressions(
    doc: Document,
    findings: list[Finding],
) -> tuple[list[Finding], list[Finding]]:
    usable: list[Directive] = []
    extras: list[Finding] = []
    for directive in doc.directives:
        if directive.error:
            extras.append(_invalid(doc, directive, directive.error))
            continue
        unknown = [rule_id for rule_id in directive.rules if rule_id not in BY_ID]
        known = [rule_id for rule_id in directive.rules if rule_id in BY_ID]
        for rule_id in unknown:
            extras.append(_invalid(doc, directive, f"unknown rule {rule_id}"))
        if known and directive.reason:
            usable.append(replace(directive, rules=tuple(known)))
    active: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in findings:
        reason = _match(finding, usable)
        if reason is None:
            active.append(finding)
        else:
            suppressed.append(replace(finding, suppressed_by=reason))
    active.extend(extras)
    return active, suppressed


def _match(finding: Finding, directives: list[Directive]) -> str | None:
    line = finding.location.line
    for directive in directives:
        if finding.rule_id not in directive.rules or directive.reason is None:
            continue
        if directive.start <= line <= directive.end:
            return directive.reason
    return None
