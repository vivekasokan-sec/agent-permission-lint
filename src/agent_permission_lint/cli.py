"""Command-line entry point."""

import argparse
import sys
from pathlib import Path

from agent_permission_lint import __version__
from agent_permission_lint.discover import UsageError
from agent_permission_lint.engine import LintResult, lint_paths
from agent_permission_lint.models import RANK, Finding, Severity
from agent_permission_lint.report import render, render_rules


def main(argv: list[str] | None = None) -> None:
    raise SystemExit(run(argv))


def run(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "rules":
        sys.stdout.write(render_rules())
        return 0
    parser = argparse.ArgumentParser(
        prog="agent-permission-lint",
        description="Lint AI agent and MCP configs for risky permission grants.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Config files or directories to scan. Defaults to the current directory.",
    )
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=[item.value for item in Severity],
        help="Exit 1 when a finding at or above this severity remains (default: high).",
    )
    parser.add_argument(
        "--min-severity",
        default="low",
        choices=[item.value for item in Severity],
        help="Omit findings below this severity (default: low).",
    )
    parser.add_argument(
        "--output", type=Path, help="Write the report to this path instead of stdout."
    )
    parser.add_argument(
        "--include-suppressed",
        action="store_true",
        help="Include suppressed findings. They still do not affect the exit code.",
    )
    parser.add_argument(
        "--version", action="version", version=f"agent-permission-lint {__version__}"
    )
    namespace = parser.parse_args(args_list)
    paths = [Path(item) for item in namespace.paths] or [Path(".")]
    try:
        result = lint_paths(paths)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    floor = Severity(namespace.min_severity)
    shown = LintResult(
        findings=tuple(_at_least(result.findings, floor)),
        suppressed=tuple(_at_least(result.suppressed, floor)),
        files_scanned=result.files_scanned,
    )
    fail_on = Severity(namespace.fail_on)
    rendered = render(
        shown, namespace.format, include_suppressed=namespace.include_suppressed, fail_on=fail_on
    )
    if namespace.output is not None:
        namespace.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    if any(RANK[finding.severity] >= RANK[fail_on] for finding in shown.findings):
        return 1
    return 0


def _at_least(findings: tuple[Finding, ...], floor: Severity) -> list[Finding]:
    return [finding for finding in findings if RANK[finding.severity] >= RANK[floor]]
