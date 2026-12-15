# Security

agent-permission-lint is a defensive review tool. It reads configuration files you point it at. It does not start the commands in those files. The `make verify` corpus step is the one place that downloads public files, and it deletes them when it finishes.

GitHub Actions are pinned to full commit SHAs. The release workflow runs only on a version tag. It builds a CycloneDX SBOM and a Sigstore build provenance attestation. It is not run from a normal push.

## Reporting a vulnerability

If you find a vulnerability in this linter, use the repository's private security advisory flow. Do not open a public issue that includes a working bypass, a live credential, or a config copied from a system you do not own.

A false positive or a missed pattern in a rule is a normal bug. Open an issue for those.

## Supported versions

| Version | Status        |
| ------- | ------------- |
| 0.1.x   | Supported     |

## What this file is not

The fixtures in `tests/fixtures` and `examples/` use an obvious stand-in, `EXAMPLE-NOT-A-REAL-KEY-0000`, so the linter can be shown to redact a match. They are not credentials, and matching them is not a vulnerability in the tool.

Suppressions are an honor system. A reason that is untrue is a review failure, not something the program can detect.
