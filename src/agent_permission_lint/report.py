"""Text, JSON, and SARIF 2.1.0 renderers."""

import json

from agent_permission_lint import __version__
from agent_permission_lint.engine import LintResult
from agent_permission_lint.models import RANK, Finding, Severity
from agent_permission_lint.rules.catalog import BY_ID, RULES, Rule

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SCORE = {
    Severity.NOTE: "1.0",
    Severity.LOW: "3.0",
    Severity.MEDIUM: "5.0",
    Severity.HIGH: "7.5",
    Severity.CRITICAL: "9.1",
}


def render(result: LintResult, fmt: str, *, include_suppressed: bool, fail_on: Severity) -> str:
    if fmt == "json":
        return _json(result, include_suppressed, fail_on)
    if fmt == "sarif":
        return _sarif(result, include_suppressed)
    return _text(result, include_suppressed, fail_on)


def render_rules() -> str:
    lines: list[str] = []
    for rule in RULES:
        lines.append(f"{rule.id}  {rule.severity.value:<8}  {rule.title}")
        lines.extend(_owasp_detail(rule))
        lines.append(f"  {rule.rationale}")
        lines.append(f"  Fix: {rule.fix}")
        lines.append("")
    return "\n".join(lines)


def _owasp_detail(rule: Rule) -> list[str]:
    lines: list[str] = []
    if rule.owasp_llm:
        lines.append(f"  OWASP LLM Top 10 2025: {', '.join(rule.owasp_llm)}")
    if rule.owasp_agentic:
        lines.append(f"  OWASP Agentic Top 10 2026: {', '.join(rule.owasp_agentic)}")
    if rule.owasp_mcp:
        lines.append(f"  OWASP MCP Top 10 (draft): {', '.join(rule.owasp_mcp)}")
    return lines


def _owasp_brief(rule: Rule) -> str:
    """Short ids for the text report. Full names are in `rules` and JSON."""
    parts: list[str] = []
    for item in rule.owasp_llm:
        parts.append(item.split(" ", 1)[0])
    for item in rule.owasp_agentic:
        parts.append(item.split(" ", 1)[0])
    for item in rule.owasp_mcp:
        token = item.split(" ", 1)[0]
        parts.append(f"{token} (draft)")
    return "; ".join(parts)


def _text(result: LintResult, include_suppressed: bool, fail_on: Severity) -> str:
    if result.files_scanned == 0:
        return "No agent or MCP config files found.\n"
    shown = list(result.findings)
    if include_suppressed:
        shown.extend(result.suppressed)
    lines: list[str] = []
    for finding in sorted(
        shown, key=lambda item: (item.location.path, item.location.line, item.rule_id)
    ):
        rule = BY_ID[finding.rule_id]
        where = f"{finding.location.path}:{finding.location.line}:{finding.location.column}"
        marker = " [suppressed]" if finding.suppressed_by else ""
        lines.append(
            f"{where}: {finding.rule_id} ({finding.severity.value}){marker}: {finding.message}"
        )
        if finding.snippet:
            lines.append(f"  {finding.snippet}")
        lines.append(f"  Fix: {rule.fix}")
        brief = _owasp_brief(rule)
        if brief:
            lines.append(f"  OWASP: {brief}")
        if finding.suppressed_by:
            lines.append(f"  Suppression: {finding.suppressed_by}")
        lines.append("")
    lines.append(_summary(result, fail_on, include_suppressed))
    return "\n".join(lines).rstrip() + "\n"


def _summary(result: LintResult, fail_on: Severity, include_suppressed: bool) -> str:
    head = "No findings." if not result.findings else f"{_count_phrase(result.findings)}."
    hidden = ""
    if result.suppressed and not include_suppressed:
        hidden = f" {len(result.suppressed)} suppressed."
    files = "1 file" if result.files_scanned == 1 else f"{result.files_scanned} files"
    return f"{head}{hidden} {files} scanned. Exit threshold is {fail_on.value}."


def _count_phrase(findings: tuple[Finding, ...] | list[Finding]) -> str:
    counts = {severity: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity] += 1
    parts = [
        f"{counts[severity]} {severity.value}"
        for severity in reversed(list(Severity))
        if counts[severity]
    ]
    noun = "finding" if len(findings) == 1 else "findings"
    return f"{len(findings)} {noun} ({', '.join(parts)})"


def _json(result: LintResult, include_suppressed: bool, fail_on: Severity) -> str:
    findings = [_finding_json(finding) for finding in result.findings]
    if include_suppressed:
        findings.extend(_finding_json(finding) for finding in result.suppressed)
    counts = {severity.value: 0 for severity in Severity}
    for finding in result.findings:
        counts[finding.severity.value] += 1
    payload = {
        "tool": "agent-permission-lint",
        "version": __version__,
        "failOn": fail_on.value,
        "filesScanned": result.files_scanned,
        "summary": counts,
        "suppressed": len(result.suppressed),
        "findings": findings,
    }
    return json.dumps(payload, indent=2) + "\n"


def _finding_json(finding: Finding) -> dict[str, object]:
    rule = BY_ID[finding.rule_id]
    payload: dict[str, object] = {
        "ruleId": finding.rule_id,
        "severity": finding.severity.value,
        "message": finding.message,
        "file": finding.location.path,
        "line": finding.location.line,
        "column": finding.location.column,
        "snippet": finding.snippet,
        "rationale": rule.rationale,
        "fix": rule.fix,
        "owasp": {
            "llm2025": list(rule.owasp_llm),
            "agentic": list(rule.owasp_agentic),
            "mcp2025Draft": list(rule.owasp_mcp),
        },
    }
    if finding.suppressed_by:
        payload["suppressed"] = True
        payload["suppression"] = finding.suppressed_by
    return payload


def _sarif(result: LintResult, include_suppressed: bool) -> str:
    findings = list(result.findings)
    if include_suppressed:
        findings.extend(result.suppressed)
    index = {rule.id: position for position, rule in enumerate(RULES)}
    results = []
    for finding in findings:
        region: dict[str, object] = {
            "startLine": max(finding.location.line, 1),
            "startColumn": max(finding.location.column, 1),
        }
        if finding.snippet:
            region["snippet"] = {"text": finding.snippet}
        item: dict[str, object] = {
            "ruleId": finding.rule_id,
            "ruleIndex": index[finding.rule_id],
            "level": _level(finding.severity),
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.location.path},
                        "region": region,
                    }
                }
            ],
            "properties": {
                "severity": finding.severity.value,
                "security-severity": _SCORE[finding.severity],
            },
        }
        if finding.suppressed_by:
            item["suppressions"] = [
                {"kind": "inSource", "status": "accepted", "justification": finding.suppressed_by}
            ]
        results.append(item)
    document = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{"tool": {"driver": _driver()}, "results": results}],
    }
    return json.dumps(document, indent=2) + "\n"


def _driver() -> dict[str, object]:
    return {
        "name": "agent-permission-lint",
        "version": __version__,
        "semanticVersion": __version__,
        "rules": [_descriptor(rule_id) for rule_id in (rule.id for rule in RULES)],
    }


def _descriptor(rule_id: str) -> dict[str, object]:
    rule = BY_ID[rule_id]
    properties: dict[str, object] = {
        "precision": rule.precision,
        "security-severity": _SCORE[rule.severity],
        "tags": ["security"],
    }
    if rule.owasp_llm:
        properties["owasp-llm-2025"] = list(rule.owasp_llm)
    if rule.owasp_agentic:
        properties["owasp-agentic"] = list(rule.owasp_agentic)
    if rule.owasp_mcp:
        properties["owasp-mcp-2025-draft"] = list(rule.owasp_mcp)
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.rationale},
        "help": {"text": f"{rule.rationale}\n\nFix: {rule.fix}"},
        "defaultConfiguration": {"level": _level(rule.severity)},
        "properties": properties,
    }


def _level(severity: Severity) -> str:
    if RANK[severity] >= RANK[Severity.HIGH]:
        return "error"
    if severity is Severity.MEDIUM:
        return "warning"
    return "note"
