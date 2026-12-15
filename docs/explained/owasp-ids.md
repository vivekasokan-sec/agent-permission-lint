# Which OWASP ids are cited

## Beginner explanation

OWASP publishes named lists of common risks. This tool prints a short id from those lists on each finding, so a review can use the same name as the write-up. Checked on 15 December 2026 against the pages named here. Ids that are not on those pages are not used.

## A simple example

A root filesystem grant prints `OWASP: LLM06:2025; ASI02; MCP02:2025 (draft)`. `LLM06:2025` is Excessive Agency. `ASI02` is Tool Misuse & Exploitation. `MCP02:2025` is the draft id this tool uses when a grant is wider than the task. `(draft)` means that list is still in beta.

## Why it matters

A made-up id looks official and cannot be looked up. This tool uses three lists only: LLM Top 10 2025, Agentic ids ASI01–ASI10, and the draft MCP Top 10. There is no `LLM:2026` id in this tool.

## LLM Top 10, 2025

Source: the OWASP GenAI project, including the v2025 PDF and the Excessive Agency page.

| Id | Name | Used for |
| --- | --- | --- |
| LLM01:2025 | Prompt Injection | Open-ended fetch, which pulls page text into the model |
| LLM02:2025 | Sensitive Information Disclosure | Plaintext tokens, credential paths, cleartext URLs, TLS verification off |
| LLM03:2025 | Supply Chain | Unpinned packages, unpinned images, pipe-to-shell |
| LLM06:2025 | Excessive Agency | Wide filesystem, shell, fetch, wildcard tools, approval bypass, Docker socket |

There is no `LLM:2026` id in this tool.

## Agentic Top 10, 2026 list

Source: OWASP Top 10 for Agentic Applications 2026 (published December 2025). Only ASI01–ASI10 exist.

| Id | Name |
| --- | --- |
| ASI01 | Agent Goal Hijack |
| ASI02 | Tool Misuse & Exploitation |
| ASI03 | Identity & Privilege Abuse |
| ASI04 | Agentic Supply Chain Vulnerabilities |
| ASI05 | Unexpected Code Execution (RCE) |

ASI06–ASI10 are real and are not mapped, because these rules do not see memory, inter-agent messages, cascades, human trust, or rogue-agent behavior.

## MCP Top 10, draft

Source: https://owasp.org/projects/mcp-top-10. The project says it is in beta ("Phase 3"). This tool prints the id and `(draft)` only. The wording in the second column is ours, not the list's titles. See [NOTICE](../../NOTICE).

| Id | What a finding with this id means here |
| --- | --- |
| MCP01:2025 | A secret is written into the config |
| MCP02:2025 | A grant is wider than the task |
| MCP04:2025 | A package or image is not pinned |
| MCP05:2025 | The config allows a shell or another command |
| MCP06:2025 | Untrusted text can steer what the agent does next |
| MCP07:2025 | A remote check is missing or turned off |

MCP03, MCP08, MCP09, and MCP10 are on that page and are not mapped. This linter does not read tool descriptions, audit logs, or a fleet inventory.

Back to the [README](../../README.md).
