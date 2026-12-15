"""APL002 shell, APL003 open-ended network, APL010 wildcard tools, APL013 docker.sock."""

import re

from agent_permission_lint.command import (
    docker_socket_leaf,
    network_server_leaf,
    server_label,
    shell_server_leaf,
)
from agent_permission_lint.models import Document, Finding, Leaf
from agent_permission_lint.rules.catalog import make_finding

_PERM = re.compile(r"^(?P<tool>[A-Za-z][A-Za-z0-9_]*)(?:\((?P<spec>[\s\S]*)\))?$")
_SHELL_TOOLS = {"bash", "powershell", "pwsh", "cmd", "shell"}


def _allow(doc: Document) -> list[Leaf]:
    found: list[Leaf] = []
    for leaf in doc.leaves:
        if "permissions" not in leaf.path:
            continue
        index = leaf.path.index("permissions")
        if index + 1 < len(leaf.path) and leaf.path[index + 1] == "allow":
            found.append(leaf)
    return found


def check_execution(doc: Document) -> list[Finding]:
    findings: list[Finding] = []
    for leaf in _allow(doc):
        match = _PERM.fullmatch(leaf.value.strip())
        if match is None:
            continue
        tool = match.group("tool").lower()
        spec = match.group("spec")
        open_spec = spec is None or spec.strip() in {"", "*"}
        if tool in _SHELL_TOOLS and open_spec:
            findings.append(
                make_finding(
                    "APL002",
                    message=f"allow rule `{leaf.value}` permits every shell command",
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                )
            )
        if tool == "webfetch" and open_spec:
            findings.append(
                make_finding(
                    "APL003",
                    message=f"allow rule `{leaf.value}` permits fetch to any host",
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                )
            )
    for server in doc.servers:
        if not server.enabled:
            continue
        label = server_label(server)
        shell = shell_server_leaf(server)
        if shell is not None:
            findings.append(
                make_finding(
                    "APL002",
                    message=f"{label} is an unrestricted shell or command server",
                    file=doc.path,
                    line=shell.line,
                    column=shell.column,
                    text=doc.text,
                )
            )
        network = network_server_leaf(server)
        if network is not None:
            findings.append(
                make_finding(
                    "APL003",
                    message=f"{label} is an open-ended fetch or browser server",
                    file=doc.path,
                    line=network.line,
                    column=network.column,
                    text=doc.text,
                )
            )
        for tool in server.tools:
            if tool.value.strip().lower() in {"*", "all"}:
                findings.append(
                    make_finding(
                        "APL010",
                        message=f"{label} exposes every tool the server advertises",
                        file=doc.path,
                        line=tool.line,
                        column=tool.column,
                        text=doc.text,
                    )
                )
        socket = docker_socket_leaf(server)
        if socket is not None:
            findings.append(
                make_finding(
                    "APL013",
                    message=f"{label} mounts the Docker daemon socket",
                    file=doc.path,
                    line=socket.line,
                    column=socket.column,
                    text=doc.text,
                )
            )
    return findings
