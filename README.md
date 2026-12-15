# agent-permission-lint

[![CI](https://github.com/vivekasokan-sec/agent-permission-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/agent-permission-lint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A static linter for risky grants in an [MCP](docs/explained/mcp.md) or other AI-agent config file.

It is for people who review their own agent configs, or a client's configs under an engagement that covers that system. It is a defensive check. Do not point it at systems you are not allowed to read.

## The problem

On 30 April 2025, Trail of Bits showed that MCP host configs often keep long-lived API keys in plaintext, including in a world-readable `claude_desktop_config.json` ([their write-up](https://blog.trailofbits.com/2025/04/30/insecure-credential-storage-plagues-mcp/)). The same class of bug showed up in the filesystem server's allowed-directory checks. NVD published [CVE-2025-53109](https://nvd.nist.gov/vuln/detail/CVE-2025-53109) on 2 July 2025. The matching advisory for the prefix bug, [GHSA-hc55-p739-j48w](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hc55-p739-j48w) ([CVE-2025-53110](https://nvd.nist.gov/vuln/detail/CVE-2025-53110)), was published on 1 July 2025. A [wide directory argument](docs/explained/excessive-agency.md) makes that bug the whole machine. This tool reads the config file and reports those grants before the file is committed. It does not start the servers, and it does not scan the server's source for the path bug ([what it skips](docs/explained/how-it-works.md)).

## Why it matters now

The [Model Context Protocol specification](https://modelcontextprotocol.io/specification/2025-11-25) was revised on 25 November 2025, and host configs are where the grants are written down. On 1 May 2026, CISA and international partners published [Careful Adoption of Agentic AI Services](https://www.cisa.gov/news-events/news/cisa-us-and-international-partners-release-guide-secure-adoption-agentic-ai), revised [11 December 2026](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services). One recommendation is to avoid broad or unrestricted access to sensitive data or critical systems. NIST opened a preliminary draft of [IR 8596](https://csrc.nist.gov/pubs/ir/8596/iprd), a Cybersecurity Framework profile for AI, on 16 December 2025.

## The gap

Server and runtime checks look at a tool after it has started. The config file is a different record: it is where the filesystem path, the token, and the package version are written down, often before anyone reviews the server.

## Where this fits

This linter reads that file and reports wide filesystem scopes, plaintext secrets, unpinned packages, and cleartext endpoints, with a short [OWASP id](docs/explained/owasp-ids.md) on each [finding](docs/explained/reading-a-finding.md). It complements a review of the server. It does not start the server, and it does not read the server's source.

## Findings

Checked on 15 December 2026. Full tables are in [VALIDATION.md](VALIDATION.md).

| Check | Result |
| --- | --- |
| Public corpus | 11 config files, downloaded at verify time and not stored. 45 findings: APL006 38, APL003 5, APL004 1, APL001 1. Two files had none. |
| Review of those 45 | 44 match the rule text. One is the template path `/Users/yourname`, counted as a [false positive](docs/explained/false-positive.md). Rate: 1/45, about 2.2%. |
| Lab | Vivek A built a 3-machine lab: VIVEKA-WEB, VIVEKA-FTS, and VIVEKA-CL1, on DNS `viveka.lab`. All 6 planted files matched. Rebuild: [docs/lab-setup.md](docs/lab-setup.md). |

A count is not a claim that an upstream project is vulnerable.

The synthetic risky example ends with:

```text
6 findings (1 critical, 3 high, 2 medium). 1 file scanned. Exit threshold is high.
```

![Demo on the synthetic examples. The prompt is viveka@viveka-lab](docs/demo/lint.svg)

The cast is [docs/demo/lint.cast](docs/demo/lint.cast). The text report is [docs/sample-output/risky.txt](docs/sample-output/risky.txt).

## Quick start

You need Python 3.11 or newer. Questions: [docs/faq.md](docs/faq.md). If a command fails: [docs/troubleshooting.md](docs/troubleshooting.md).

1. From a checkout of this repo, run:

```bash
python3 -m pip install .
```

Expected output ends with:

```text
Successfully installed agent-permission-lint-0.1.1
```

If that version is already installed, pip prints `Requirement already satisfied` and exits 0.

2. Check the command exists:

```bash
agent-permission-lint --version
```

Expected output:

```text
agent-permission-lint 0.1.1
```

3. Lint the clean example:

```bash
agent-permission-lint examples/scoped.json
```

Expected output:

```text
No findings. 1 file scanned. Exit threshold is high.
```

The [exit code](docs/explained/exit-code.md) is 0.

4. Lint the synthetic risky example. The token in that file is fake. The report replaces it with `<redacted>`.

```bash
agent-permission-lint examples/risky.json
```

### Expected output

```text
examples/risky.json:7:9: APL006 (high): MCP server `filesystem`: package `@modelcontextprotocol/server-filesystem@latest` uses a floating version
  "@modelcontextprotocol/server-filesystem@latest",
  Fix: Pin an exact version: package@1.2.3 for npx, or package==1.2.3 for uvx. Commit a lockfile for anything you install yourself instead of fetching it at agent startup.
  OWASP: LLM03:2025; ASI04; MCP04:2025 (draft)

examples/risky.json:8:9: APL001 (critical): MCP server `filesystem`: path is the filesystem root (`/`)
  "/"
  Fix: Pass one project directory, or ${workspaceFolder} on clients that expand it. Do not pass /, a drive root, ~, or a home directory. Treat /tmp, /var, /etc, /usr, and /opt as broad unless the process is already confined.
  OWASP: LLM06:2025; ASI02; MCP02:2025 (draft)

examples/risky.json:11:22: APL004 (high): plaintext value for a secret-like key in `mcpServers.filesystem.env.API_TOKEN`
  "API_TOKEN": "<redacted>"
  Fix: Replace the literal with a reference the client expands, such as ${env:API_TOKEN} or ${input:api-token}. Rotate any token that was committed. This linter redacts matched values in its own output.
  OWASP: LLM02:2025; MCP01:2025 (draft)

examples/risky.json:16:22: APL003 (high): MCP server `fetch` is an open-ended fetch or browser server
  "args": ["-y", "@modelcontextprotocol/server-fetch@0.6.2"],
  Fix: Drop the server, or scope the client rule to a host (WebFetch(domain:viveka.lab)). If the workflow needs a general browser, suppress the finding and write down why.
  OWASP: LLM06:2025; LLM01:2025; ASI01; ASI02; MCP06:2025 (draft)

examples/risky.json:17:17: APL010 (medium): MCP server `fetch` exposes every tool the server advertises
  "tools": ["*"]
  Fix: List the tool names this workflow actually calls.
  OWASP: LLM06:2025; ASI02; MCP02:2025 (draft)

examples/risky.json:20:14: APL009 (medium): MCP server `remote` uses a cleartext endpoint `http://viveka-web.viveka.lab/mcp`
  "url": "http://viveka-web.viveka.lab/mcp"
  Fix: Use https or wss for any host that is not loopback. A server on the same machine can stay on http://127.0.0.1.
  OWASP: LLM02:2025; MCP07:2025 (draft)

6 findings (1 critical, 3 high, 2 medium). 1 file scanned. Exit threshold is high.
```

The [exit code](docs/explained/exit-code.md) is 1 because a finding is at or above `high`. JSON for the same run is [docs/sample-output/risky.json](docs/sample-output/risky.json).

5. Write a [SARIF](docs/explained/sarif.md) file:

```bash
agent-permission-lint --format sarif --output results.sarif examples/risky.json
```

Expected: exit code 1, and the start of `results.sarif` is:

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
```

6. Print every rule:

```bash
agent-permission-lint rules
```

Expected: the first line is `APL000  high      Config file could not be parsed`. The index is [docs/explained/rules.md](docs/explained/rules.md).

7. Re-run the checks from this repo:

```bash
make verify
```

Expected output ends with:

```text
corpus ok: 11 files, 45 findings, false positives recorded as 1
lab ok: viveka-web, viveka-fts, viveka-cl1; 6 planted files matched
readme sample matches
```

A developer install, which is what [CI](.github/workflows/ci.yml) uses, is in [CONTRIBUTING.md](CONTRIBUTING.md). To hide a finding you have reviewed, add a [suppression](docs/explained/suppression.md) with a reason. A short reason such as `nope` does not hide it.

## Problem background

- Trail of Bits, "Insecure credential storage plagues MCP", 30 Apr 2025. https://blog.trailofbits.com/2025/04/30/insecure-credential-storage-plagues-mcp/
- CVE-2025-53109 and CVE-2025-53110, filesystem MCP server allowed-directory bypass. https://nvd.nist.gov/vuln/detail/CVE-2025-53109 and https://nvd.nist.gov/vuln/detail/CVE-2025-53110
- GitHub advisory GHSA-hc55-p739-j48w (modelcontextprotocol/servers). https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hc55-p739-j48w
- OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency. https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
- Model Context Protocol specification, revision 2025-11-25. https://modelcontextprotocol.io/specification/2025-11-25

## Our approach

Reads an AI-agent or MCP host configuration file that you point it at and reports risky grants (wildcard or root filesystem scope, plaintext keys, unpinned fetch packages, passwords in URLs) before the agent runs. The rules are original.

## Third-party components and data

- PyYAML, MIT (runtime dependency). Details in [THIRD_PARTY.md](THIRD_PARTY.md).
- OWASP LLM, Agentic and MCP Top 10 identifiers, credited in [NOTICE](NOTICE).

## Related open-source tools

[cfgaudit](https://github.com/cfgaudit/cfgaudit), Apache-2.0.

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limits

- On 11 public config files (15 December 2026), 45 findings. A person reviewed them: 44 match the rule text. One is the template path `/Users/yourname`, counted as a false positive. Rate: 1/45, about 2.2%.
- The linter does not see the symlink or prefix bug inside the filesystem server. It only sees the directory you wrote down.
- A Bash allow rule with a prefix, such as `Bash(npm run *)`, is not flagged. That prefix is not a sandbox.
- A custom token under a key that does not look like a secret is missed. `lab/planted/miss-custom-token.json` is that case, and it produces no finding.
- A package tag that is not `latest`, `stable`, `main`, `edge`, or `nightly` is accepted even though a registry can still move it.
- [How it works, and what it skips](docs/explained/how-it-works.md).

## Credit and project notes

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

- [CHANGELOG.md](CHANGELOG.md)
- [CITATION.cff](CITATION.cff)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [ROADMAP.md](ROADMAP.md)
- [SECURITY.md](SECURITY.md)

MIT. Copyright 2026 Vivek Asokan. See [LICENSE](LICENSE).
