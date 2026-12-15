# Third-party components and data

Only items that this repository actually uses are listed.

## PyYAML

- Role: runtime dependency. It parses YAML config files. The PyYAML source is not copied into this repository.
- Version pinned in `pyproject.toml`: 6.0.4
- Licence: MIT

## OWASP identifiers

Identifiers and short titles from the OWASP LLM Top 10 2025, the OWASP Top 10 for Agentic Applications (ASI01–ASI10), and the draft OWASP MCP Top 10. No OWASP descriptive text is copied. The credit line is in [NOTICE](NOTICE).

## Data that is not shipped

`validation/corpus.lock` stores URLs and commit pins. `make verify` downloads those public files into a temporary directory and deletes them. They are not part of the package. A count in [VALIDATION.md](VALIDATION.md) is not a claim that an upstream project is vulnerable.
