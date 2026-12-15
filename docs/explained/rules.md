# Rule ids

## Beginner explanation

A rule id is a stable name such as `APL001`. The text of the message can change. The id does not. `agent-permission-lint rules` prints the rationale. This page is the index.

## A simple example

`APL001` means the filesystem grant is `/`, a home directory, or a broad system directory. The sample in the README shows it on `examples/risky.json` at the argument `"/"`.

## Why it matters

A suppression names the id. If you silence `APL004` and the next line is `APL001`, the second finding still prints.

| Id | Default severity | One-line meaning |
| --- | --- | --- |
| APL000 | high | The file could not be parsed |
| APL001 | high | Filesystem scope is `/`, a home directory, or a broad system directory |
| APL002 | high | Unrestricted shell |
| APL003 | high | Open-ended fetch or browser tool |
| APL004 | high | Plaintext secret |
| APL005 | high | Grant covers SSH keys, cloud credentials, or a dotenv file |
| APL006 | medium | Package runner has no exact version. Floating tags are high |
| APL007 | medium | Container image is untagged or uses a floating tag |
| APL008 | critical | A remote script is piped into a shell |
| APL009 | medium | Remote endpoint is cleartext HTTP or WebSocket |
| APL010 | medium | `tools` is `*` or `all` |
| APL011 | high | Permission prompts are bypassed, or every tool is auto-approved |
| APL012 | high | TLS certificate verification is disabled |
| APL013 | high | `docker.sock` is mounted |
| APL900 | medium | Suppression is missing a usable reason or names an unknown rule |

Back to the [README](../../README.md).
