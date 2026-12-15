# How to read one finding

## Beginner explanation

A finding is one match. The first line says where it is, which rule fired, how serious it is, and what was wrong. The lines under it are the config text, a fix, and a short OWASP id.

## A simple example

```text
examples/risky.json:8:9: APL001 (critical): MCP server `filesystem`: path is the filesystem root (`/`)
```

1. `examples/risky.json` is the file.
2. `8:9` is the line and column. Open the file and go there.
3. `APL001` is the rule id. It does not change between releases.
4. `critical` is the severity. The default fail threshold is `high`, so `critical` and `high` fail the command. `medium` prints and does not fail until you pass `--fail-on medium`. See [exit codes](exit-code.md).
5. The sentence after the colon is what was wrong.
6. The indented line under it is the config text. If it had been a token, you would see `<redacted>` instead of the value.
7. `Fix` is the change to make.
8. `OWASP` is a short id. Look up the full name with `agent-permission-lint rules`, or read [owasp-ids.md](owasp-ids.md).

The last line of a report is the count and the threshold. `6 findings (1 critical, 3 high, 2 medium)` means six problems. Exit code 1 follows from the critical and the highs.

## Why it matters

The first line is enough to open the file at the right spot. The fix line is the change. The OWASP id is a shared name for the class of bug, not a second verdict.

Back to the [README](../../README.md).
