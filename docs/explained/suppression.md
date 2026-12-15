# Suppression

## Beginner explanation

A suppression tells the linter to hide one finding you have already reviewed. It is an honor system. The program checks that you named a real rule and wrote a reason. It does not check that the reason is true.

The reason must be a phrase: at least 8 characters, and it must contain a space. `nope` does not count. The finding stays, and you also get APL900.

## A simple example

In YAML, on the line above the grant:

```yaml
# apl-disable-next-line APL001: scratch CI container mounts a root filesystem
- "/"
```

In strict JSON, which has no comments, put this on the same object:

```json
"x-apl-suppress": [
  {"rule": "APL001", "reason": "scratch CI container mounts a root filesystem"}
]
```

That covers the object it sits on, not the next server in the file.

## Why it matters

A hidden finding still exists in the file. `--include-suppressed` prints it. It still does not change the exit code. The reason is the note the next reviewer reads, so a one-word reason is rejected on purpose.

Back to the [README](../../README.md).
