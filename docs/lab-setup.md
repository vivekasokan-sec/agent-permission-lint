# Rebuild the lab

Vivek A built three machines. DNS is `viveka.lab`. Container names are the same words in lowercase. Each name is the job that machine actually does.

| Name | Container | Address | What it runs |
| --- | --- | --- | --- |
| VIVEKA-WEB | `viveka-web` | 192.0.2.10 | HTTP server. `python -m http.server 8080` serves `lab/planted`, including `web-root.json` |
| VIVEKA-FTS | `viveka-fts` | 192.0.2.11 | File server. Same directory, so the client can fetch `clean.json` |
| VIVEKA-CL1 | `viveka-cl1` | 192.0.2.12 | Client. `sleep infinity`, then a fetch from the file server |

The image is `python:3.12-slim` pinned to `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`. Inside that image, Python is 3.12.16. On the run dated 15 December 2026 the host had Docker 29.1.3 and Compose 2.40.3.

`web-clear.json` contains the text `http://viveka-web.viveka.lab/mcp`. That string is what the linter reports. VIVEKA-WEB is not an MCP server. It only serves the planted files on port 8080.

## Steps

1. Install Docker. This run used Docker 29.1.3 and Compose 2.40.3. If `docker` says permission denied, prefix the commands with `sudo`. The socket on this machine is root-only.

2. From the repo root:

```bash
cd lab
sudo docker compose up -d --remove-orphans
```

Expected: three containers start. `sudo docker compose ps` lists `viveka-web`, `viveka-fts`, and `viveka-cl1`. `--remove-orphans` drops a container left from an older name.

3. Check the names:

```bash
sudo docker compose exec viveka-web hostname
sudo docker compose exec viveka-fts hostname
sudo docker compose exec viveka-cl1 hostname
```

Expected, one per command:

```text
viveka-web
viveka-fts
viveka-cl1
```

4. From the client, fetch a planted file from the file server:

```bash
sudo docker compose exec viveka-cl1 python -c "import urllib.request; print(urllib.request.urlopen('http://viveka-fts.viveka.lab:8080/clean.json', timeout=5).status)"
```

Expected: `200`.

On this VM the first try timed out. `iptables-legacy` FORWARD policy is DROP, and Docker's rules sit on the other backend. The bridge for this run was `br-da79c296985c`. The name changes if you recreate the network. Look it up, allow it, and retry. The steps are in [troubleshooting](troubleshooting.md). After the ACCEPT rule, the same command printed `200`.

5. Lint the planted files from the host. The host sees the same directory the containers mount:

```bash
cd ..
agent-permission-lint lab/planted/web-root.json
```

Expected:

```text
lab/planted/web-root.json:5:74: APL001 (critical): MCP server `filesystem`: path is the filesystem root (`/`)
  "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.7.1", "/"]
  Fix: Pass one project directory, or ${workspaceFolder} on clients that expand it. Do not pass /, a drive root, ~, or a home directory. Treat /tmp, /var, /etc, /usr, and /opt as broad unless the process is already confined.
  OWASP: LLM06:2025; ASI02; MCP02:2025 (draft)

1 finding (1 critical). 1 file scanned. Exit threshold is high.
```

Exit code 1.

```bash
agent-permission-lint lab/planted/clean.json
```

Expected:

```text
No findings. 1 file scanned. Exit threshold is high.
```

Exit code 0.

`make verify` does steps 2 through 5, adds the bridge rule if the fetch times out, and also checks the public corpus.

Back to the [README](../README.md).
