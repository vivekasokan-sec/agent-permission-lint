"""APL009 cleartext endpoints and APL012 TLS verification disabled."""

from urllib.parse import urlparse

from agent_permission_lint.command import insecure_curl_leaf, server_label
from agent_permission_lint.models import Document, Finding, Leaf
from agent_permission_lint.rules.catalog import make_finding

_TLS_OFF = {
    "NODE_TLS_REJECT_UNAUTHORIZED": {"0", "false", "no"},
    "PYTHONHTTPSVERIFY": {"0", "false"},
    "GIT_SSL_NO_VERIFY": {"1", "true", "yes"},
    "CURL_INSECURE": {"1", "true"},
}
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def is_cleartext_remote(url: str) -> bool:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "ws"}:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    return host not in _LOOPBACK and not host.endswith(".localhost")


def _urls(server_url: Leaf | None, args: tuple[Leaf, ...]) -> list[Leaf]:
    found: list[Leaf] = []
    if server_url is not None:
        found.append(server_url)
    for arg in args:
        if arg.value.startswith(("http://", "https://", "ws://", "wss://")):
            found.append(arg)
    return found


def check_transport(doc: Document) -> list[Finding]:
    findings: list[Finding] = []
    for leaf in doc.leaves:
        allowed = _TLS_OFF.get(leaf.key)
        if allowed is not None and leaf.value.strip().lower() in allowed:
            findings.append(
                make_finding(
                    "APL012",
                    message=f"`{leaf.key}` disables TLS certificate verification",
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
        for leaf in _urls(server.url, server.args):
            if is_cleartext_remote(leaf.value):
                findings.append(
                    make_finding(
                        "APL009",
                        message=f"{label} uses a cleartext endpoint `{leaf.value}`",
                        file=doc.path,
                        line=leaf.line,
                        column=leaf.column,
                        text=doc.text,
                    )
                )
        insecure = insecure_curl_leaf(server)
        if insecure is not None:
            findings.append(
                make_finding(
                    "APL012",
                    message=f"{label} passes --insecure / -k to curl or wget",
                    file=doc.path,
                    line=insecure.line,
                    column=insecure.column,
                    text=doc.text,
                )
            )
    return findings
