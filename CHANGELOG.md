# Changelog

## 0.1.2 - 2026-12-30

- Updated PyYAML from 6.0.4 to 6.0.5, mypy from 2.4.1 to 2.5.0, and ruff from 0.17.7 to 0.17.8.
- Refreshed `requirements/dev.lock` to match these versions.
- The release workflow generates the CycloneDX SBOM as a workflow artifact without attempting to attach it to a GitHub Release.
- README is the short problem, findings, and quick-start page. Depth stays in `docs/`.
- `NOTICE` and `THIRD_PARTY.md` credit PyYAML (MIT) and the OWASP identifiers. Both ship with the package.
- Draft MCP Top 10 citations are the id plus `(draft)` only. Titles from that list are not copied.

## 0.1.1 - 2026-12-15

- Citations use only LLM Top 10 2025, Agentic Top 10 ids ASI01–ASI10, and the draft MCP Top 10 (`MCP:2025`, labeled draft). `LLM:2026` ids are not used.
- Dev install allows pytest 9.0.3 or newer. The lock file pins pytest 9.2.0, which is the fix for PYSEC-2026-1845. Build requires setuptools 84.2.1.
- `make verify` reruns lint, types, tests, the three-container lab, and the public corpus count.
- The lab machines are named for the role they actually run: VIVEKA-WEB (HTTP server), VIVEKA-FTS (file server), and VIVEKA-CL1 (client).
- GitHub Actions are pinned to full commit SHAs. CodeQL, OpenSSF Scorecard, Dependabot, and a tag-only release workflow (CycloneDX SBOM and build provenance) are included.

## 0.1.0 - 2026-12-14

Initial release.

- Parses MCP client configs (`mcpServers`, VS Code `servers`, Goose `extensions`, Continue's server list, Codex `mcp_servers`, Zed `context_servers`, OpenCode `mcp`) and Claude Code permission settings.
- Rules APL000–APL013 and APL900 for filesystem scope, shell and network tools, plaintext secrets, sensitive paths, unpinned packages and images, pipe-to-shell, cleartext endpoints, wildcard tool lists, approval bypasses, disabled TLS verification, Docker socket mounts, and invalid suppressions.
- Text, JSON, and SARIF 2.1.0 output. Non-zero exit at or above a configurable severity. In-source suppression requires a reason.
- `pip` installable console script and a `.pre-commit-hooks.yaml` hook.
