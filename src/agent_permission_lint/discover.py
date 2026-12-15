"""Find the config files agent hosts actually read.

Passing a file lints that file. Passing a directory only opens names that
belong to an agent host, so a repository scan does not grade every
``config.yaml`` in the tree.
"""

import os
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "venv",
}

_BASENAMES = {
    ".mcp.json",
    "claude_desktop_config.json",
    "mcp-config.json",
    "mcp.json",
    "mcp_config.json",
}


class UsageError(Exception):
    pass


def is_candidate(path: Path) -> bool:
    name = path.name
    parts = set(path.parts)
    if name in _BASENAMES:
        return True
    if ".claude" in parts and name.startswith("settings") and name.endswith(".json"):
        return True
    if ".codex" in parts and name == "config.toml":
        return True
    if "goose" in parts and name in {"config.yaml", "config.yml"}:
        return True
    if ".continue" in parts and name in {"config.yaml", "config.yml", "config.json"}:
        return True
    return (
        ".continue" in parts and "mcpServers" in parts and name.endswith((".yaml", ".yml", ".json"))
    )


def iter_files(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if not path.exists():
            raise UsageError(f"path does not exist: {path}")
        if path.is_file():
            found.append(path)
        elif path.is_dir():
            found.extend(_walk(path))
        else:
            raise UsageError(f"not a file or directory: {path}")
    unique = {item.resolve(): item for item in found}
    return [unique[key] for key in sorted(unique)]


def _walk(root: Path) -> list[Path]:
    matches: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            name for name in dirnames if name not in SKIP_DIRS and not name.endswith(".egg-info")
        ]
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            if is_candidate(path):
                matches.append(path)
    return matches
