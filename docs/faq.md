# Questions people ask

## Does exit code 0 mean the config is safe?

No. It means none of these rules matched at or above the fail threshold. Medium findings can still be on screen when the exit code is 0. A symlink inside an allowed directory is invisible to this tool. See [how it works](explained/how-it-works.md).

## Why did a fetch server fail the build?

APL003 flags known open-ended fetch and browser packages. That is the point of the rule. If you need the server, add a [suppression](explained/suppression.md) with a reason. The default fail level is `high`, and APL003 is high.

## Why is `@latest` high and a missing version medium?

`@latest` is a tag that moves. A missing version also moves, but people sometimes mean "I will pin this before merge". Both are reported. Only the floating tag fails a default `high` threshold. Pass `--fail-on medium` to fail on both.

## Can I silence one line?

Yes. The reason has to be a phrase of at least 8 characters with a space. `nope` does not work.

## The report says MCP (draft). Is that id real?

`MCP01:2025` through `MCP10:2025` are on the OWASP MCP Top 10 project page. That project says it is still in beta. This tool labels them draft so they are not confused with the finished LLM 2025 list. See [owasp-ids.md](explained/owasp-ids.md).

## Does it upload my config anywhere?

The linter does not. `make verify` downloads public files listed in `validation/corpus.lock` and deletes them when it finishes. It does not upload your files.

## What does each lab machine do?

VIVEKA-WEB is an HTTP server. It serves the planted config files on port 8080. VIVEKA-FTS is the file server the client fetches from. VIVEKA-CL1 is that client. Rebuild steps are in [lab-setup.md](lab-setup.md).

## Where is the demo?

[docs/demo/lint.cast](demo/lint.cast) and [docs/demo/lint.svg](demo/lint.svg). The prompt is `viveka@viveka-lab:~$`. The files it lints are the synthetic examples in this repo.
