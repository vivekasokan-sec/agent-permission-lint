# What the exit code means

## Beginner explanation

The exit code is the number the command leaves behind for the next program. A script, a git hook, or CI uses it to decide whether to stop. The text on screen can show findings even when the number is 0.

## A simple example

```bash
agent-permission-lint examples/scoped.json
```

Expected:

```text
No findings. 1 file scanned. Exit threshold is high.
```

The exit code is 0. The same command on `examples/risky.json` prints findings and exits 1, because a finding is `high` or `critical`. The default threshold is `high`.

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing at or above `--fail-on` (default `high`). Medium findings still print. |
| 1 | At least one finding at or above the threshold. |
| 2 | A path is missing, or the arguments are wrong. |

`--fail-on medium` makes a medium finding exit 1 as well.

## Why it matters

CI fails the job on exit code 1. If you only look at the number, you can miss a medium finding that still printed. Read the last line of the report. It names the threshold that was used.

Back to the [README](../../README.md).
