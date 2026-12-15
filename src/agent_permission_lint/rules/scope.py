"""APL001 filesystem scope and APL005 sensitive paths."""

import re

from agent_permission_lint.command import server_label
from agent_permission_lint.models import Document, Finding, Leaf
from agent_permission_lint.rules.catalog import make_finding
from agent_permission_lint.scope import classify_filesystem_scope, is_sensitive_path

_PERM = re.compile(r"^(?P<tool>[A-Za-z][A-Za-z0-9_]*)(?:\((?P<spec>[\s\S]*)\))?$")
_FILE_TOOLS = {"read", "edit", "write", "notebookedit", "multiedit", "glob", "grep"}


def _under_permissions(doc: Document, name: str) -> list[Leaf]:
    found: list[Leaf] = []
    for leaf in doc.leaves:
        if "permissions" not in leaf.path:
            continue
        index = leaf.path.index("permissions")
        if index + 1 < len(leaf.path) and leaf.path[index + 1] == name:
            found.append(leaf)
    return found


def _on_path(doc: Document, leaf: Leaf, where: str) -> list[Finding]:
    if is_sensitive_path(leaf.value):
        return [
            make_finding(
                "APL005",
                message=f"{where} grants a credential path `{leaf.value}`",
                file=doc.path,
                line=leaf.line,
                column=leaf.column,
                text=doc.text,
            )
        ]
    grant = classify_filesystem_scope(leaf.value)
    if grant is None:
        return []
    return [
        make_finding(
            "APL001",
            severity=grant.severity,
            message=f"{where}: {grant.reason} (`{leaf.value}`)",
            file=doc.path,
            line=leaf.line,
            column=leaf.column,
            text=doc.text,
        )
    ]


def check_scope(doc: Document) -> list[Finding]:
    findings: list[Finding] = []
    for leaf in _under_permissions(doc, "allow"):
        match = _PERM.fullmatch(leaf.value.strip())
        if match is None or match.group("tool").lower() not in _FILE_TOOLS:
            continue
        spec = match.group("spec")
        if spec is None or spec.strip() in {"", "*"}:
            findings.append(
                make_finding(
                    "APL001",
                    message=f"allow rule `{leaf.value}` grants {match.group('tool')} with no path limit",
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                )
            )
            continue
        probe = Leaf(leaf.path, spec.strip(), leaf.line, leaf.column)
        findings.extend(_on_path(doc, probe, f"allow rule `{leaf.value}`"))
    for leaf in _under_permissions(doc, "additionalDirectories"):
        findings.extend(_on_path(doc, leaf, "additionalDirectories entry"))
    for server in doc.servers:
        if not server.enabled:
            continue
        label = server_label(server)
        targets = list(server.args)
        if server.cwd is not None:
            targets.append(server.cwd)
        for leaf in targets:
            findings.extend(_on_path(doc, leaf, label))
    return findings
