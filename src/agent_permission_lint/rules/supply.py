"""APL006 unpinned packages, APL007 unpinned images, APL008 pipe-to-shell."""

from agent_permission_lint.command import (
    iter_image_issues,
    iter_package_issues,
    iter_pipe_shell,
    server_label,
)
from agent_permission_lint.models import Document, Finding
from agent_permission_lint.rules.catalog import make_finding


def check_supply(doc: Document) -> list[Finding]:
    findings: list[Finding] = []
    for server in doc.servers:
        if not server.enabled:
            continue
        label = server_label(server)
        for leaf, severity, message in iter_package_issues(server):
            findings.append(
                make_finding(
                    "APL006",
                    severity=severity,
                    message=f"{label}: {message}",
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                )
            )
        for leaf, severity, message in iter_image_issues(server):
            findings.append(
                make_finding(
                    "APL007",
                    severity=severity,
                    message=f"{label}: {message}",
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                )
            )
        for leaf in iter_pipe_shell(server):
            findings.append(
                make_finding(
                    "APL008",
                    message=f"{label} pipes a remote script into a shell",
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                )
            )
    return findings
