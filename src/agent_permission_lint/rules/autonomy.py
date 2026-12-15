"""APL011 approval bypass.

``auto`` is deliberately not a finding. In current Claude Code it sends
actions to a classifier instead of skipping review, and this linter cannot
see that classifier. ``dontAsk`` denies calls that would have prompted, so
it is a restriction, not a bypass.
"""

from agent_permission_lint.command import server_label
from agent_permission_lint.models import Document, Finding
from agent_permission_lint.rules.catalog import make_finding

_MODE_KEYS = {"defaultMode", "initialPermissionMode", "permissionMode"}


def check_autonomy(doc: Document) -> list[Finding]:
    findings: list[Finding] = []
    for leaf in doc.leaves:
        if leaf.key in _MODE_KEYS and leaf.value.strip() == "bypassPermissions":
            findings.append(
                make_finding(
                    "APL011",
                    message=(
                        "`bypassPermissions` skips permission prompts. Current Claude Code "
                        "ignores this value in project and local settings and honors it in "
                        "user and managed settings; older versions honored it more widely"
                    ),
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                )
            )
        if leaf.key == "skipDangerousModePermissionPrompt" and leaf.value.strip().lower() == "true":
            findings.append(
                make_finding(
                    "APL011",
                    message="`skipDangerousModePermissionPrompt` removes the bypass-mode warning",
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
        for item in server.auto_approve:
            if item.value.strip().lower() in {"*", "all"}:
                findings.append(
                    make_finding(
                        "APL011",
                        message=f"{label} auto-approves every tool",
                        file=doc.path,
                        line=item.line,
                        column=item.column,
                        text=doc.text,
                    )
                )
    return findings
