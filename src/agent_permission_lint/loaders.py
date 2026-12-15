"""Turn JSONC, YAML, and TOML into one node tree.

YAML and TOML line numbers come from the parser marks or from a scan of
table headers. They are good enough to point at a key. They are not a
source map.
"""

import tomllib
from typing import Any, cast

import yaml

from agent_permission_lint.jsonc import JsoncError, parse_jsonc
from agent_permission_lint.models import Node


class ParseFailure(Exception):
    def __init__(self, message: str, line: int = 1, column: int = 1) -> None:
        self.line = line
        self.column = column
        super().__init__(message)


def load_json(text: str) -> tuple[Node, list[tuple[int, str]]]:
    try:
        return parse_jsonc(text)
    except JsoncError as exc:
        raise ParseFailure(str(exc), exc.line, exc.column) from exc


def load_yaml(text: str) -> Node:
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        message = str(exc).splitlines()[0][:300] if str(exc) else "invalid YAML"
        raise ParseFailure(message) from exc
    if root is None:
        return Node("null", None, 1, 1, 1, 1)
    return _from_yaml(root)


def _marks(node: Any) -> tuple[int, int, int, int]:
    return (
        int(node.start_mark.line) + 1,
        int(node.start_mark.column) + 1,
        int(node.end_mark.line) + 1,
        int(node.end_mark.column) + 1,
    )


def _from_yaml(node: Any) -> Node:
    line, column, end_line, end_column = _marks(node)
    tag = str(node.tag)
    value = node.value
    if tag.endswith(":map"):
        children: dict[str, Node] = {}
        for pair in cast(list[Any], value):
            key_node, val_node = cast(tuple[Any, Any], pair)
            children[str(key_node.value)] = _from_yaml(val_node)
        end = max((child.end_line for child in children.values()), default=end_line)
        return Node("object", children, line, column, end, end_column)
    if tag.endswith(":seq"):
        items = [_from_yaml(item) for item in cast(list[Any], value)]
        end = max((item.end_line for item in items), default=end_line)
        return Node("array", items, line, column, end, end_column)
    if tag.endswith(":bool"):
        return Node(
            "bool",
            str(value).lower() in {"true", "yes", "on", "y"},
            line,
            column,
            end_line,
            end_column,
        )
    if tag.endswith(":null"):
        return Node("null", None, line, column, end_line, end_column)
    if tag.endswith(":int") or tag.endswith(":float"):
        return Node("number", str(value), line, column, end_line, end_column)
    return Node("string", str(value), line, column, end_line, end_column)


def load_toml(text: str) -> Node:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        line = int(getattr(exc, "lineno", 1) or 1)
        raise ParseFailure(str(exc).splitlines()[0][:300], line, 1) from exc
    if not isinstance(data, dict):
        return Node("null", None, 1, 1, 1, 1)
    return _from_toml(data, (), _toml_lines(text), 1, text)


def _strip_hash_comment(line: str) -> str:
    in_string = False
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if in_string:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                in_string = False
            index += 1
            continue
        if char in {'"', "'"}:
            in_string = True
            quote = char
            index += 1
            continue
        if char == "#":
            return line[:index]
        index += 1
    return line


def _toml_lines(text: str) -> dict[tuple[str, ...], int]:
    found: dict[tuple[str, ...], int] = {}
    table: tuple[str, ...] = ()
    for lineno, line in enumerate(text.splitlines(), 1):
        code = _strip_hash_comment(line).strip()
        if not code:
            continue
        if code.startswith("[[") and code.endswith("]]"):
            table = tuple(part.strip().strip('"').strip("'") for part in code[2:-2].split("."))
            found[table] = lineno
            continue
        if code.startswith("[") and code.endswith("]"):
            table = tuple(part.strip().strip('"').strip("'") for part in code[1:-1].split("."))
            found[table] = lineno
            continue
        if "=" in code:
            key = code.split("=", 1)[0].strip().strip('"').strip("'")
            found[(*table, key)] = lineno
    return found


def _line_for(text: str, key_line: int, value: str) -> int:
    rows = text.splitlines()
    start = max(key_line - 1, 0)
    for index in range(start, min(len(rows), start + 40)):
        if value and value in rows[index]:
            return index + 1
    return key_line


def _from_toml(
    value: object,
    path: tuple[str, ...],
    lines: dict[tuple[str, ...], int],
    fallback: int,
    text: str,
) -> Node:
    line = lines.get(path, fallback)
    if isinstance(value, dict):
        children: dict[str, Node] = {}
        for key, child in value.items():
            children[str(key)] = _from_toml(child, (*path, str(key)), lines, line, text)
        end = max((child.end_line for child in children.values()), default=line)
        return Node("object", children, line, 1, end, 1)
    if isinstance(value, list):
        items: list[Node] = []
        for child in value:
            if isinstance(child, str):
                item_line = _line_for(text, line, child)
                items.append(Node("string", child, item_line, 1, item_line, 1))
            else:
                items.append(_from_toml(child, path, lines, line, text))
        end = max((item.end_line for item in items), default=line)
        return Node("array", items, line, 1, end, 1)
    if isinstance(value, bool):
        return Node("bool", value, line, 1, line, 1)
    if isinstance(value, (int, float)):
        return Node("number", str(value), line, 1, line, 1)
    if value is None:
        return Node("null", None, line, 1, line, 1)
    rendered = str(value)
    item_line = _line_for(text, line, rendered)
    return Node("string", rendered, item_line, 1, item_line, 1)
