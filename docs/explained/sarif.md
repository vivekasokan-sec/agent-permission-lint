# What is a SARIF file?

## Beginner explanation

SARIF is a JSON format for linter results. Version 2.1.0 is the one GitHub code scanning accepts. The file has a `runs` array. Each run names the tool and lists `results`. Each result has a `ruleId`, a `level` (`error`, `warning`, or `note`), and a `location` with a line number.

## A simple example

```bash
agent-permission-lint --format sarif --output results.sarif examples/risky.json
```

Expected: the process exits 1, and `results.sarif` starts with `"version": "2.1.0"`. `critical` and `high` become SARIF `error`. `medium` becomes `warning`.

## Why it matters

The text report is easier to read in a terminal. Use SARIF when another program will ingest the results. A consumer that rejects the file is usually looking at the version or at a `startLine` below 1. This tool writes `startLine` of at least 1.

Back to the [README](../../README.md).
