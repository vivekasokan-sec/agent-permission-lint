# If a command fails

## `agent-permission-lint: command not found`

The install script put the command in `~/.local/bin`, and that directory is not on `PATH`.

1. Run `python3 -m agent_permission_lint --version` instead.
2. Expected: `agent-permission-lint 0.1.1`.

## Exit code 2

The path does not exist, or it is not a file or directory.

1. Run `ls` on the path you passed.
2. Expected: the file is listed. Then run the linter again.

## `docker: permission denied`

On this machine the Docker socket is root-only. Prefix the compose command with `sudo`. `scripts/verify_lab.py` retries with `sudo` when the error text says permission denied.

## An old container is still listed

`sudo docker compose up -d --remove-orphans` from `lab/` drops a container whose service is no longer in the file. Expected: `sudo docker compose ps` shows `viveka-web`, `viveka-fts`, and `viveka-cl1`.

## CL1 cannot fetch from FTS

On this VM, `iptables-legacy` has FORWARD policy DROP, and Docker's rules are on the other iptables backend. Traffic between the lab containers then times out. Recreating the network makes a new bridge, so a rule for the previous bridge does nothing.

1. Find the bridge:

```bash
ip -o route show 192.0.2.0/24
```

Expected: a line whose device starts with `br-`. On the 15 December 2026 run that device was `br-da79c296985c`.

2. Allow that bridge to forward to itself. Use the device from step 1:

```bash
sudo iptables-legacy -I FORWARD 1 -i br-da79c296985c -o br-da79c296985c -j ACCEPT
```

3. Retry the fetch in [lab-setup.md](lab-setup.md). Expected: `200`.

`scripts/verify_lab.py` adds that rule when the first fetch fails and `sudo` works.

## `make verify` cannot download the corpus

The public files are fetched when you verify, not stored in git. You need outbound HTTPS to `raw.githubusercontent.com`. A failed download stops the command and names the item number, not a verdict about that project.

## SARIF upload is rejected

`startLine` is at least 1. If a consumer still rejects the file, check that you passed `--format sarif` and that the file starts with `"version": "2.1.0"`.
