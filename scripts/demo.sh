#!/bin/bash
# Recorded as viveka@viveka-lab. The commands are the synthetic examples only.
set -u
cd "$(dirname "$0")/.."
export PATH="${HOME}/.local/bin:${PATH}"
prompt='viveka@viveka-lab:~$'
run() {
  printf '%s %s\n' "${prompt}" "$*"
  "$@" || true
}
run agent-permission-lint --version
run agent-permission-lint examples/scoped.json
run agent-permission-lint examples/risky.json
printf '%s\n' "${prompt}"
