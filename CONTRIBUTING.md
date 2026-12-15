# Contributing

## Setup

Python 3.11 or newer.

```bash
python3 -m pip install --require-hashes -r requirements/dev.lock
python3 -m pip install --no-deps --no-build-isolation -e .
make check
```

`make verify` also runs the lab and the public corpus. The CI workflow runs `make check` on Python 3.11, 3.12, and 3.13.

## Adding a rule

1. Give it the next free `APL` id. Do not recycle an id.
2. Put the rationale, the fix, the default severity, and the mapping in `src/agent_permission_lint/rules/catalog.py`. Use only ids you can point at on a page: LLM Top 10 2025 (`LLMnn:2025`), Agentic Top 10 ASI01–ASI10, or the draft MCP Top 10 (`MCPnn:2025`, and the string must say draft). Do not add an `LLM:2026` id. If you cannot point at a page, leave the mapping empty.
3. Implement the check in the smallest module that already owns that kind of grant. Do not shell out and do not open a network connection. A pin is a string we can see, not a registry lookup.
4. Add a bad fixture and a good fixture under `tests/fixtures/aplNNN/`. The bad file should trip that rule and no other rule, unless the test names both. The good file should produce no findings.
5. Register both files in `EXPECTED` in `tests/test_fixtures.py`.
6. Add a row to `docs/explained/rules.md`. The test `test_readme_lists_every_rule` fails if the id is missing. Keep the README short.

Suppression reasons in fixtures have to be real phrases. `nope` is the fixture we use to prove a short reason does not suppress.

## Secrets in the tree

Fixtures use obvious synthetic values. Do not paste a live token to demonstrate a match. The reporter redacts matched secrets; if you change that, extend `test_secret_values_are_not_echoed`.

## Scope of a change

A new check should be something a config file can show on its own. Tool-description poisoning, runtime allow-lists that exist only after a server starts, and "is this package malicious" are out of scope for this program. Those need a different tool, and this one should say so rather than pretend.
