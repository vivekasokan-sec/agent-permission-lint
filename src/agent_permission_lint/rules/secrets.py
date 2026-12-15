"""APL004 plaintext credentials."""

from agent_permission_lint.credentials import credential_phrase, detect_credentials
from agent_permission_lint.models import Document, Finding
from agent_permission_lint.rules.catalog import make_finding


def check_secrets(doc: Document) -> list[Finding]:
    findings: list[Finding] = []
    for leaf in doc.leaves:
        for hit in detect_credentials(leaf.key, leaf.value):
            findings.append(
                make_finding(
                    "APL004",
                    severity=hit.severity,
                    message=f"{credential_phrase(hit.kind)} in `{leaf.dotted()}`",
                    file=doc.path,
                    line=leaf.line,
                    column=leaf.column,
                    text=doc.text,
                    redact=hit.secret,
                )
            )
    return findings
