# Supply chain pins

## Beginner explanation

A supply-chain pin is an exact version of a program you did not write. [LLM03:2025](https://genai.owasp.org/llm-top-10/) is the OWASP 2025 name for supply chain risk. `npx some-package` with no version installs whatever the registry serves today. `some-package@latest` moves after you reviewed it.

## A simple example

This fails the check:

```json
"args": ["-y", "@modelcontextprotocol/server-memory"]
```

This passes:

```json
"args": ["-y", "@modelcontextprotocol/server-memory@0.6.3"]
```

## Why it matters

The check does not ask the registry if that version exists. A normal version tag such as `python:3.12.7` is accepted for images. `python:latest` is not. A full `sha256` digest is accepted. APL006, APL007, and APL008 are these checks. Agentic id: `ASI04`. Draft MCP id: `MCP04:2025`.

Back to the [README](../../README.md).
