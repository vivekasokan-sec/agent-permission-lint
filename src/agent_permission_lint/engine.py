"""Run discovery, parse, rules, and suppression."""

from dataclasses import dataclass
from pathlib import Path

from agent_permission_lint.discover import iter_files
from agent_permission_lint.models import Finding
from agent_permission_lint.parse import load_document
from agent_permission_lint.rules import CHECKS
from agent_permission_lint.rules.catalog import make_finding
from agent_permission_lint.suppress import apply_suppressions


@dataclass(frozen=True)
class LintResult:
    findings: tuple[Finding, ...]
    suppressed: tuple[Finding, ...]
    files_scanned: int


def lint_paths(paths: list[Path]) -> LintResult:
    files = iter_files(paths)
    active: list[Finding] = []
    suppressed: list[Finding] = []
    for path in files:
        document = load_document(path)
        if document.parse_error:
            active.append(
                make_finding(
                    "APL000",
                    message=document.parse_error,
                    file=document.path,
                    line=document.parse_line,
                    column=document.parse_column,
                    text=document.text,
                )
            )
            continue
        raw: list[Finding] = []
        for check in CHECKS:
            raw.extend(check(document))
        kept, hidden = apply_suppressions(document, _dedupe(raw))
        active.extend(kept)
        suppressed.extend(hidden)
    return LintResult(
        findings=tuple(sorted(active, key=_order)),
        suppressed=tuple(sorted(suppressed, key=_order)),
        files_scanned=len(files),
    )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    kept: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.location.path, finding.location.line, finding.message)
        if key in seen:
            continue
        seen.add(key)
        kept.append(finding)
    return kept


def _order(finding: Finding) -> tuple[str, int, int, str]:
    return (finding.location.path, finding.location.line, finding.location.column, finding.rule_id)
