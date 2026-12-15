"""Load one config file into a Document."""

from pathlib import Path

from agent_permission_lint.loaders import ParseFailure, load_json, load_toml, load_yaml
from agent_permission_lint.models import Document, Node
from agent_permission_lint.normalize import document_from_node

MAX_BYTES = 1_048_576


def display_path(path: Path) -> str:
    try:
        relative = path.resolve().relative_to(Path.cwd().resolve())
    except ValueError:
        relative = path
    return relative.as_posix()


def load_document(path: Path) -> Document:
    shown = display_path(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        return _failed(shown, "", str(exc))
    if size > MAX_BYTES:
        return _failed(shown, "", f"file is larger than {MAX_BYTES} bytes")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return _failed(shown, "", "file is not valid UTF-8")
    except OSError as exc:
        return _failed(shown, "", str(exc))
    if "\0" in text:
        return _failed(shown, "", "file looks binary")
    try:
        node, comments = _parse(path.suffix.lower(), text)
    except ParseFailure as exc:
        return _failed(shown, text, str(exc), exc.line, exc.column)
    return document_from_node(shown, text, node, comments)


def _parse(suffix: str, text: str) -> tuple[Node, list[tuple[int, str]] | None]:
    if suffix in {".json", ".jsonc"}:
        return load_json(text)
    if suffix in {".yaml", ".yml"}:
        return load_yaml(text), None
    if suffix == ".toml":
        return load_toml(text), None
    return _sniff(text)


def _sniff(text: str) -> tuple[Node, list[tuple[int, str]] | None]:
    stripped = text.lstrip()
    errors: list[ParseFailure] = []
    if stripped.startswith(("{", "[")):
        try:
            return load_json(text)
        except ParseFailure as exc:
            errors.append(exc)
    try:
        return load_yaml(text), None
    except ParseFailure as exc:
        errors.append(exc)
    try:
        return load_toml(text), None
    except ParseFailure as exc:
        errors.append(exc)
    if errors:
        raise errors[0]
    raise ParseFailure("could not parse file as JSON, YAML, or TOML")


def _failed(
    path: str,
    text: str,
    message: str,
    line: int = 1,
    column: int = 1,
) -> Document:
    return Document(
        path=path,
        text=text,
        leaves=(),
        servers=(),
        directives=(),
        parse_error=message,
        parse_line=line,
        parse_column=column,
    )
