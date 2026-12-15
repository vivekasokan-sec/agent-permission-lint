"""Command-line shapes: package pins, images, pipes, and known open-ended servers.

Package and image names are a maintained list of servers whose published
behavior is open-ended (arbitrary shell, arbitrary URL, arbitrary browser).
An unknown package is not treated as safe. It is simply not named by those rules.
"""

import re
from collections.abc import Iterator

from agent_permission_lint.models import Leaf, Server, Severity

_RUNNERS = {"npx", "npx.cmd", "uvx", "bunx"}
_DLX = {"pnpm", "yarn"}
_BOOL_FLAGS = {
    "-y",
    "--yes",
    "-q",
    "--quiet",
    "--no-install",
    "--offline",
    "--prefer-offline",
    "--ignore-existing",
    "--rm",
}
_PACKAGE_VALUE_FLAGS = {"-p", "--package", "--from", "-c", "--call"}
_SKIP_VALUE_FLAGS = {
    "--shell",
    "--registry",
    "--userconfig",
    "--cache",
    "--prefix",
    "--node-options",
}
_DOCKER_VALUE_FLAGS = {
    "-v",
    "--volume",
    "-e",
    "--env",
    "-p",
    "--publish",
    "-w",
    "--workdir",
    "--name",
    "--network",
    "--entrypoint",
    "-u",
    "--user",
    "--label",
    "-l",
    "--mount",
    "--memory",
    "--cpus",
    "--env-file",
    "--add-host",
    "-h",
    "--hostname",
    "--restart",
    "--pull",
    "--platform",
}
_FLOATING = {
    "latest",
    "next",
    "canary",
    "rc",
    "stable",
    "main",
    "master",
    "trunk",
    "edge",
    "nightly",
    "current",
    "*",
    "dev",
    "beta",
    "alpha",
}
_FLOATING_TAGS = {"latest", "stable", "main", "master", "trunk", "edge", "nightly", "current"}
_SEMVER = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:[-+][0-9A-Za-z.-]+)?$")
_DIGEST = re.compile(r"@sha256:[A-Fa-f0-9]{64}\b")
_PIPE = re.compile(r"(?i)\b(?:curl|wget|fetch)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
_IRM = re.compile(r"(?i)\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*iex\b")
_PROCESS = re.compile(r"(?i)\b(?:ba|z)?sh\s+<\s*\(\s*(?:curl|wget)\b")
_SHELLS = {"bash", "sh", "zsh", "fish", "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe"}
_SHELL_PACKAGES = (
    "mcp-server-shell",
    "mcp-shell",
    "shell-mcp",
    "desktop-commander",
    "mcp-server-commands",
    "server-shell",
)
_NETWORK_PACKAGES = (
    "@modelcontextprotocol/server-fetch",
    "mcp-server-fetch",
    "@modelcontextprotocol/server-puppeteer",
    "server-puppeteer",
    "@playwright/mcp",
    "playwright-mcp",
    "mcp-server-browser",
)
_SCRIPT_WORD = re.compile(r"\b(?:npx|uvx|bunx|docker|podman|pnpm|yarn|curl|wget)\b", re.IGNORECASE)


def basename(value: str) -> str:
    name = value.replace("\\", "/").rstrip("/")
    return name.split("/")[-1].lower()


def server_label(server: Server) -> str:
    if server.family == "extensions":
        kind = "extension"
    elif server.family == "context_servers":
        kind = "context server"
    else:
        kind = "MCP server"
    return f"{kind} `{server.name}`"


def argv(server: Server) -> list[Leaf]:
    leaves: list[Leaf] = []
    if server.command is not None:
        leaves.append(server.command)
    leaves.extend(server.args)
    return leaves


def _words(leaf: Leaf) -> list[Leaf]:
    return [Leaf(leaf.path, word, leaf.line, leaf.column) for word in leaf.value.split()]


def _arg_sets(server: Server) -> list[list[Leaf]]:
    primary = argv(server)
    sets = [primary]
    for leaf in primary:
        if _SCRIPT_WORD.search(leaf.value):
            sets.append(_words(leaf))
    return sets


def _looks_like_package(value: str) -> bool:
    if not value or value.startswith("-") or "://" in value:
        return False
    if value.startswith(("/", "./", "../", "~", "$", "%")):
        return False
    if re.match(r"^[A-Za-z]:[\\/]", value):
        return False
    if value.endswith((".js", ".mjs", ".cjs", ".py", ".sh", ".ts")):
        return False
    return re.search(r"[A-Za-z]", value) is not None


def _package_specs(leaves: list[Leaf]) -> list[Leaf]:
    specs: list[Leaf] = []
    index = 0
    while index < len(leaves):
        base = basename(leaves[index].value)
        start = None
        if base in _RUNNERS:
            start = index + 1
        elif base in _DLX and index + 1 < len(leaves) and leaves[index + 1].value == "dlx":
            start = index + 2
        if start is None:
            index += 1
            continue
        specs.extend(_positionals(leaves[start:]))
        index += 1
    return specs


def _positionals(leaves: list[Leaf]) -> list[Leaf]:
    specs: list[Leaf] = []
    index = 0
    took = False
    while index < len(leaves):
        value = leaves[index].value
        if value == "--":
            break
        if value in _PACKAGE_VALUE_FLAGS and index + 1 < len(leaves):
            specs.append(leaves[index + 1])
            index += 2
            continue
        if value in _SKIP_VALUE_FLAGS or value in _BOOL_FLAGS:
            index += 2 if value in _SKIP_VALUE_FLAGS else 1
            continue
        if value.startswith("-"):
            index += 1
            continue
        if not took and _looks_like_package(value):
            specs.append(leaves[index])
            took = True
        index += 1
    return specs


def _split_version(spec: str) -> str | None:
    if "==" in spec:
        return spec.split("==", 1)[1] or None
    if spec.startswith("@"):
        rest = spec[1:]
        if "@" not in rest:
            return None
        return rest.split("@", 1)[1] or None
    if "@" in spec:
        return spec.split("@", 1)[1] or None
    return None


def version_issue(spec: str) -> tuple[Severity, str] | None:
    version = _split_version(spec)
    if version is None:
        return (
            Severity.MEDIUM,
            f"package `{spec}` has no version pin",
        )
    if version.lower() in _FLOATING or "*" in version or version[0] in "^~":
        return (
            Severity.HIGH,
            f"package `{spec}` uses a floating version",
        )
    if _SEMVER.fullmatch(version):
        return None
    return (Severity.MEDIUM, f"package `{spec}` version is not a full three-part semver pin")


def iter_package_issues(server: Server) -> Iterator[tuple[Leaf, Severity, str]]:
    seen: set[tuple[int, str]] = set()
    for leaves in _arg_sets(server):
        for spec in _package_specs(leaves):
            issue = version_issue(spec.value)
            if issue is None:
                continue
            key = (spec.line, spec.value)
            if key in seen:
                continue
            seen.add(key)
            severity, message = issue
            yield spec, severity, message


def _image_ref_issue(ref: str) -> tuple[Severity, str] | None:
    if _DIGEST.search(ref):
        return None
    name = ref.split("@", 1)[0]
    slash = name.rfind("/")
    colon = name.rfind(":")
    tag = name[colon + 1 :] if colon > slash else None
    if tag is None:
        return (Severity.MEDIUM, f"image `{ref}` has no tag or digest")
    if tag.lower() in _FLOATING_TAGS:
        return (Severity.HIGH, f"image `{ref}` uses floating tag `{tag}`")
    return None


def _first_positional(leaves: list[Leaf]) -> Leaf | None:
    index = 0
    while index < len(leaves):
        value = leaves[index].value
        if value == "--":
            return None
        if value in _DOCKER_VALUE_FLAGS and index + 1 < len(leaves):
            index += 2
            continue
        if value.startswith("-"):
            index += 1
            continue
        return leaves[index]
    return None


def iter_image_issues(server: Server) -> Iterator[tuple[Leaf, Severity, str]]:
    seen: set[tuple[int, str]] = set()
    for leaves in _arg_sets(server):
        index = 0
        while index < len(leaves):
            if basename(leaves[index].value) not in {
                "docker",
                "podman",
                "docker.exe",
                "podman.exe",
            }:
                index += 1
                continue
            if index + 1 >= len(leaves) or leaves[index + 1].value not in {"run", "create", "pull"}:
                index += 1
                continue
            sub = leaves[index + 1].value
            image = _first_positional(leaves[index + 2 :])
            index += 1
            if image is None:
                continue
            issue = _image_ref_issue(image.value)
            if issue is None or sub not in {"run", "create", "pull"}:
                continue
            key = (image.line, image.value)
            if key in seen:
                continue
            seen.add(key)
            severity, message = issue
            yield image, severity, message


def iter_pipe_shell(server: Server) -> Iterator[Leaf]:
    yielded: set[int] = set()
    leaves = argv(server)
    for leaf in leaves:
        matched = _PIPE.search(leaf.value) or _IRM.search(leaf.value) or _PROCESS.search(leaf.value)
        if matched and leaf.line not in yielded:
            yielded.add(leaf.line)
            yield leaf
    if yielded:
        return
    joined = " ".join(leaf.value for leaf in leaves)
    if leaves and (_PIPE.search(joined) or _IRM.search(joined) or _PROCESS.search(joined)):
        yield leaves[-1]


def shell_server_leaf(server: Server) -> Leaf | None:
    for leaf in argv(server):
        lowered = leaf.value.lower()
        if any(name in lowered for name in _SHELL_PACKAGES):
            return leaf
    command = server.command
    if command is None or basename(command.value) not in _SHELLS:
        return None
    if not server.args:
        return command
    if server.args[0].value in {"-i", "--interactive", "-il", "-li"}:
        return command
    return None


def network_server_leaf(server: Server) -> Leaf | None:
    for leaf in argv(server):
        lowered = leaf.value.lower()
        if any(name in lowered for name in _NETWORK_PACKAGES):
            return leaf
    return None


def docker_socket_leaf(server: Server) -> Leaf | None:
    for leaf in argv(server):
        if "docker.sock" in leaf.value:
            return leaf
    return None


def insecure_curl_leaf(server: Server) -> Leaf | None:
    leaves = argv(server)
    tokens = [leaf.value for leaf in leaves]
    # Also split a single script argument so `curl --insecure` inside bash -c counts.
    flat: list[str] = []
    owners: list[Leaf] = []
    for leaf in leaves:
        for word in leaf.value.split():
            flat.append(word)
            owners.append(leaf)
    has_curl = any(basename(token) in {"curl", "wget"} for token in tokens + flat)
    if not has_curl:
        return None
    for token, owner in zip(flat, owners, strict=True):
        if token in {"--insecure", "-k"}:
            return owner
    return None
