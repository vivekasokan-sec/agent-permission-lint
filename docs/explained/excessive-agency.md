# Excessive agency

## Beginner explanation

Excessive agency is [LLM06:2025](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) in the OWASP Top 10 for LLM Applications 2025. It means the agent was given too much function, too much permission, or too much autonomy. A prompt injection, or a plain mistake, can then do real damage.

## A simple example

A filesystem server whose argument is `/`. The task needed one project folder. The config granted the whole machine. This linter flags that shape.

## Why it matters

Rules APL001, APL002, APL003, APL010, APL011, and APL013 are in this family. The short id on a finding is `LLM06:2025`. The Agentic list's matching entry used here is `ASI02` (Tool Misuse & Exploitation). The draft MCP list's matching entry is often `MCP02:2025` (a grant wider than the task). Full names: `agent-permission-lint rules`.

The filesystem server CVEs (CVE-2025-53109, CVE-2025-53110) are bugs inside that server. A wide directory argument makes those bugs the whole machine. This tool sees the argument. It does not see the bug in the server's source.

Back to the [README](../../README.md).
