# How the linter works

## Beginner explanation

The linter reads a config file and compares it with a list of rules. It does not start the program named in `command`. A finding means one rule matched some text. No findings means none of the rules matched.

1. You pass a file or a directory.
2. A directory scan opens only names agent hosts use, such as `mcp.json`, `.mcp.json`, `.claude/settings.json`, and `.codex/config.toml`. Other files are left alone.
3. The file is parsed as JSON (comments allowed), YAML, or TOML. Nothing in it is executed.
4. Each rule looks at one shape: a path, a package argument, an environment value, a URL, an allow rule.
5. A [suppression](suppression.md) with a real reason is removed from the [exit code](exit-code.md).
6. The report is text, JSON, or [SARIF](sarif.md).

## A simple example

`examples/scoped.json` names one project folder, a pinned package, and `https`. The command prints `No findings.` `examples/risky.json` grants `/`, uses `@latest`, and stores a fake token. The command prints six findings and exits 1.

## Why it matters

The check is cheap enough to run before a commit. It cannot see a bug inside the server program. CVE-2025-53109 and CVE-2025-53110 are bugs in the filesystem server's own path checks. A config that names one project directory does not show those bugs, so this tool stays quiet. That is the right answer for a config check and the wrong tool if you wanted a patch scanner.

It also does not:

- open a network connection of its own, except the separate verify script that downloads the public corpus
- run `command`
- decide the file is safe
- read tool descriptions, so it cannot see tool poisoning (draft MCP03)
- prove a pinned version is the one you mirrored

Back to the [README](../../README.md).
