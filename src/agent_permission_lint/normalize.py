"""Recognize the MCP and agent config shapes clients actually read.

Covered containers, by the key the client documents:

- ``mcpServers`` object: Claude Desktop, Claude Code ``.mcp.json``,
  ``.cursor/mcp.json``, Windsurf, Gemini CLI, Copilot portable config
- ``mcpServers`` array of ``{name, command, args}``: Continue
- ``servers`` object: VS Code ``.vscode/mcp.json``
- ``extensions`` object, with ``cmd`` / ``envs`` / ``uri``: Goose
- ``mcp_servers`` tables: Codex CLI ``config.toml``
- ``context_servers`` object, command as ``{path, args}``: Zed
- ``mcp`` object of servers: OpenCode
- ``permissions`` on Claude Code settings files, read from the scalar leaves
  rather than from a server entry

A disabled server (``disabled: true`` or ``enabled: false``) is still parsed.
Capability rules skip it. Secret rules do not, because the secret is in the file.
"""

from agent_permission_lint.models import Directive, Document, Leaf, Node, Server
from agent_permission_lint.suppress import MIN_REASON, block_directives_from_comments, valid_reason

_CONTAINERS = {
    "mcpServers",
    "servers",
    "extensions",
    "mcp_servers",
    "context_servers",
    "mcp",
}
_SERVER_HINTS = {
    "command",
    "cmd",
    "args",
    "url",
    "uri",
    "serverUrl",
    "tools",
    "cwd",
    "type",
    "env",
    "envs",
    "environment",
    "headers",
    "http_headers",
    "autoApprove",
    "alwaysAllow",
    "auto_approve",
}


def as_map(node: Node | None) -> dict[str, Node] | None:
    if node is None or node.kind != "object" or not isinstance(node.value, dict):
        return None
    return node.value


def _stringify(node: Node) -> str:
    if node.kind == "bool":
        return "true" if node.value else "false"
    if node.value is None:
        return ""
    return str(node.value)


def _string_list(node: Node | None) -> list[Node]:
    if node is None or node.kind != "array" or not isinstance(node.value, list):
        return []
    return [item for item in node.value if item.kind == "string" and isinstance(item.value, str)]


def _looks_like_server(node: Node) -> bool:
    mapping = as_map(node)
    if mapping is None:
        return False
    return any(key in mapping for key in _SERVER_HINTS)


def _enabled(spec: dict[str, Node]) -> bool:
    enabled = spec.get("enabled")
    disabled = spec.get("disabled")
    if enabled is not None and _stringify(enabled).lower() == "false":
        return False
    return not (disabled is not None and _stringify(disabled).lower() == "true")


def _leaf_from(node: Node, path: tuple[str, ...]) -> Leaf | None:
    if node.kind not in {"string", "bool", "number"}:
        return None
    return Leaf(path, _stringify(node), node.line, node.column)


def _command_and_args(
    spec: dict[str, Node], prefix: tuple[str, ...]
) -> tuple[Leaf | None, list[Leaf]]:
    command_node = spec.get("command") if spec.get("command") is not None else spec.get("cmd")
    args = _as_leaves(_string_list(spec.get("args")), prefix + ("args",))
    if command_node is None:
        return None, args
    if command_node.kind == "string":
        leaf = _leaf_from(command_node, prefix + ("command",))
        return leaf, args
    if command_node.kind == "array":
        parts = _as_leaves(_string_list(command_node), prefix + ("command",))
        if not parts:
            return None, args
        if args:
            return parts[0], args
        return parts[0], parts[1:]
    mapping = as_map(command_node)
    if mapping is None:
        return None, args
    path_node = mapping.get("path") if mapping.get("path") is not None else mapping.get("command")
    command = _leaf_from(path_node, prefix + ("command", "path")) if path_node is not None else None
    nested = _as_leaves(_string_list(mapping.get("args")), prefix + ("command", "args"))
    if args:
        return command, args
    return command, nested


def _as_leaves(nodes: list[Node], prefix: tuple[str, ...]) -> list[Leaf]:
    leaves: list[Leaf] = []
    for index, node in enumerate(nodes):
        leaf = _leaf_from(node, prefix + (str(index),))
        if leaf is not None:
            leaves.append(leaf)
    return leaves


def _first_string(
    spec: dict[str, Node], keys: tuple[str, ...], prefix: tuple[str, ...]
) -> Leaf | None:
    for key in keys:
        node = spec.get(key)
        if node is None:
            continue
        leaf = _leaf_from(node, prefix + (key,))
        if leaf is not None and node.kind == "string":
            return leaf
    return None


def _build_server(name: str, family: str, spec: Node) -> Server | None:
    mapping = as_map(spec)
    if mapping is None:
        return None
    prefix = (family, name)
    command, args = _command_and_args(mapping, prefix)
    tools = tuple(_as_leaves(_string_list(mapping.get("tools")), prefix + ("tools",)))
    approve_nodes: list[Node] = []
    for key in ("autoApprove", "alwaysAllow", "auto_approve"):
        approve_nodes.extend(_string_list(mapping.get(key)))
    return Server(
        name=name,
        family=family,
        enabled=_enabled(mapping),
        command=command,
        args=tuple(args),
        url=_first_string(mapping, ("url", "uri", "serverUrl"), prefix),
        cwd=_first_string(mapping, ("cwd",), prefix),
        tools=tools,
        auto_approve=tuple(_as_leaves(approve_nodes, prefix + ("autoApprove",))),
        start_line=spec.line,
        end_line=spec.end_line,
    )


def _take_container(family: str, node: Node, found: list[Server]) -> None:
    mapping = as_map(node)
    if mapping is not None:
        for name, spec in mapping.items():
            if name in _CONTAINERS and spec.kind == "object" and not _looks_like_server(spec):
                _take_container(name, spec, found)
            elif spec.kind == "object" and _looks_like_server(spec):
                server = _build_server(name, family, spec)
                if server is not None:
                    found.append(server)
            else:
                _walk(spec, found)
        return
    if node.kind == "array" and isinstance(node.value, list):
        for spec in node.value:
            if spec.kind != "object":
                _walk(spec, found)
                continue
            if not _looks_like_server(spec):
                _walk(spec, found)
                continue
            child = as_map(spec) or {}
            name_node = child.get("name")
            name = (
                str(name_node.value)
                if name_node is not None and name_node.kind == "string"
                else "unnamed"
            )
            server = _build_server(name, family, spec)
            if server is not None:
                found.append(server)


def _walk(node: Node, found: list[Server]) -> None:
    mapping = as_map(node)
    if mapping is not None:
        for key, child in mapping.items():
            if key in _CONTAINERS:
                _take_container(key, child, found)
            else:
                _walk(child, found)
        return
    if node.kind == "array" and isinstance(node.value, list):
        for child in node.value:
            _walk(child, found)


def _collect_leaves(node: Node, path: tuple[str, ...], out: list[Leaf]) -> None:
    mapping = as_map(node)
    if mapping is not None:
        for key, child in mapping.items():
            _collect_leaves(child, path + (key,), out)
        return
    if node.kind == "array" and isinstance(node.value, list):
        for index, child in enumerate(node.value):
            _collect_leaves(child, path + (str(index),), out)
        return
    if node.kind in {"string", "bool", "number"}:
        out.append(Leaf(path, _stringify(node), node.line, node.column))


def _suppress_entries(node: Node) -> list[Node]:
    if node.kind == "array" and isinstance(node.value, list):
        return list(node.value)
    if node.kind == "object":
        return [node]
    return []


def _directives_from_tree(node: Node, out: list[Directive]) -> None:
    mapping = as_map(node)
    if mapping is None:
        if node.kind == "array" and isinstance(node.value, list):
            for child in node.value:
                _directives_from_tree(child, out)
        return
    marker = mapping.get("x-apl-suppress")
    if marker is not None:
        out.extend(_parse_suppress(marker, node.line, node.end_line))
    for key, child in mapping.items():
        if key != "x-apl-suppress":
            _directives_from_tree(child, out)


def _parse_suppress(node: Node, start: int, end: int) -> list[Directive]:
    if node.kind not in {"array", "object"}:
        return [
            Directive(
                kind="block",
                rules=(),
                reason=None,
                line=node.line,
                start=start,
                end=end,
                target=None,
                error="x-apl-suppress must be an object or a list of objects",
            )
        ]
    entries = _suppress_entries(node)
    directives: list[Directive] = []
    for entry in entries:
        mapping = as_map(entry)
        if mapping is None:
            directives.append(
                Directive(
                    kind="block",
                    rules=(),
                    reason=None,
                    line=entry.line,
                    start=start,
                    end=end,
                    target=None,
                    error="x-apl-suppress entry must be an object with rule and reason",
                )
            )
            continue
        rule_node = mapping.get("rule") if mapping.get("rule") is not None else mapping.get("rules")
        reason_node = mapping.get("reason")
        if rule_node is None or rule_node.kind != "string":
            directives.append(
                Directive(
                    kind="block",
                    rules=(),
                    reason=None,
                    line=entry.line,
                    start=start,
                    end=end,
                    target=None,
                    error="suppression entry needs a rule id",
                )
            )
            continue
        rules = tuple(
            part.strip().upper() for part in str(rule_node.value).split(",") if part.strip()
        )
        raw_reason = (
            str(reason_node.value)
            if reason_node is not None and reason_node.kind == "string"
            else None
        )
        reason = valid_reason(raw_reason)
        error = (
            None
            if reason is not None
            else f"suppression reason must be a phrase of at least {MIN_REASON} characters"
        )
        directives.append(
            Directive(
                kind="block",
                rules=rules,
                reason=reason,
                line=entry.line,
                start=start,
                end=end,
                target=None,
                error=error,
            )
        )
    return directives


def document_from_node(
    path: str,
    text: str,
    node: Node,
    json_comments: list[tuple[int, str]] | None,
) -> Document:
    leaves: list[Leaf] = []
    servers: list[Server] = []
    directives: list[Directive] = []
    _collect_leaves(node, (), leaves)
    _walk(node, servers)
    _directives_from_tree(node, directives)
    directives.extend(block_directives_from_comments(text, json_comments))
    return Document(
        path=path,
        text=text,
        leaves=tuple(leaves),
        servers=tuple(servers),
        directives=tuple(directives),
    )
