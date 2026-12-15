# Validation

Date of this run: 15 December 2026.

## Test lab

To validate this tool, Vivek A built a 3-machine lab: VIVEKA-WEB (container `viveka-web`, address 192.0.2.10, DNS `viveka-web.viveka.lab`, HTTP server for the planted configs), VIVEKA-FTS (container `viveka-fts`, address 192.0.2.11, file server), and VIVEKA-CL1 (container `viveka-cl1`, address 192.0.2.12, client). DNS for the bridge is `viveka.lab`.

```mermaid
flowchart LR
  CL1["VIVEKA-CL1\n192.0.2.12\nclient"]
  FTS["VIVEKA-FTS\n192.0.2.11\nfile server"]
  WEB["VIVEKA-WEB\n192.0.2.10\nHTTP server"]
  CL1 -->|"HTTP GET clean.json"| FTS
  WEB --- FTS
```

| Name | Container | OS / image | What was planted or configured |
| --- | --- | --- | --- |
| VIVEKA-WEB | viveka-web | python:3.12-slim, Python 3.12.16, digest `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `python -m http.server 8080` serving `lab/planted`, including `web-root.json` (filesystem argument `/`) |
| VIVEKA-FTS | viveka-fts | same image and digest | Same directory. CL1 fetches `clean.json` from here |
| VIVEKA-CL1 | viveka-cl1 | same image and digest | `sleep infinity`. Used to fetch from FTS. The linter itself ran on the host, which mounts the same files |

Host tools for the linter: Python 3.12.3. Docker server and client 29.1.3. Compose 2.40.3.

How it was built: `lab/docker-compose.yml`, then `sudo docker compose up -d --remove-orphans` from `lab/`. `hostname` inside each container was `viveka-web`, `viveka-fts`, and `viveka-cl1`. The first fetch from CL1 to FTS timed out because this VM's `iptables-legacy` FORWARD policy is DROP. An ACCEPT rule on this run's bridge (`br-da79c296985c`) was inserted. The retry returned HTTP 200. The bridge name changes if the network is recreated. `web-clear.json` contains the text `http://viveka-web.viveka.lab/mcp`. VIVEKA-WEB does not serve that path. It serves the planted files on port 8080.

What each planted file proved, checked by `scripts/verify_lab.py`:

| File | Result |
| --- | --- |
| web-root.json | APL001 only. A root path is reported. |
| fts-unpinned.json | APL006 only. `npx` with no version is reported. |
| cl1-secret.json | APL004 only. A fake token is reported and redacted. |
| web-clear.json | APL009 only. `http://viveka-web.viveka.lab/mcp` is reported. |
| clean.json | No findings. A pinned package, `${workspaceFolder}`, and `https://` stay quiet. |
| miss-custom-token.json | No findings. Key `SESSION` and value `vk-custom-0000000001` are a known miss. |

## Environment

| Piece | Version |
| --- | --- |
| Date | 15 December 2026 |
| Host Python | 3.12.3 |
| Container Python | 3.12.16 |
| Docker | 29.1.3 |
| Compose | 2.40.3+ds1-0ubuntu1~24.04.1 |
| agent-permission-lint | 0.1.1 |
| pytest in the lock | 9.2.0, which is at least 9.0.3 |

## Commands

From the repo root, after `python3 -m pip install -e ".[dev]"` or the hash lock in `requirements/dev.lock`:

```bash
make verify
```

That is `ruff`, `mypy`, `pytest`, `scripts/verify_corpus.py`, `scripts/verify_lab.py`, and `scripts/check_readme.py`.

Corpus only:

```bash
python3 scripts/verify_corpus.py
```

Lab only:

```bash
python3 scripts/verify_lab.py
```

## Public corpus

Eleven public config files, pinned by commit in `validation/corpus.lock`, downloaded at verify time and not stored in git. The results below are aggregate. A count is not a statement that an upstream project is vulnerable.

| | |
| --- | --- |
| Files | 11 |
| Findings | 45 |
| APL001 | 1 |
| APL003 | 5 |
| APL004 | 1 |
| APL006 | 38 |
| Other rules | 0 |

Review of those 45: 44 match the rule text (unpinned or floating package, a known open-ended fetch or browser package, a password in a URL, or a home-directory-shaped path). One APL001 is the template path `/Users/yourname`. That one is counted as a false positive. Rate: 1/45, about 2.2%.

Two of the eleven files produced no findings.

## What it missed, and why

- CVE-2025-53109 and CVE-2025-53110 are bugs inside the filesystem server. A config that names one project directory does not show the symlink or the prefix trick. The linter stays quiet. That is correct for a config check and useless as a patch scanner.
- `lab/planted/miss-custom-token.json` uses a made-up token under the key `SESSION`. The key does not look like a secret, and the value is not a known token shape. No finding. Custom formats are out of scope on purpose.
- `Bash(npm run *)` is not flagged. The client's own docs say a Bash prefix is not a sandbox. This tool does not pretend to analyze it.
- Image tags other than `latest`, `stable`, `main`, `edge`, and `nightly` are accepted. They can still move. The tool does not call a registry.
