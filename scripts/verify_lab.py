"""Start the viveka lab and check planted configs.

The three containers are viveka-web (HTTP server for the planted configs),
viveka-fts (file server), and viveka-cl1 (client). It checks those
hostnames, a file fetch from CL1 to FTS, and the linter results on the
planted files.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
EXPECTED = json.loads((ROOT / "validation" / "expected-lab.json").read_text(encoding="utf-8"))

sys.path.insert(0, str(ROOT / "src"))
from agent_permission_lint.engine import lint_paths  # noqa: E402


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, check=False, capture_output=True, text=True)
    if result.returncode != 0 and "permission denied" in result.stderr.lower():
        return subprocess.run(["sudo", *args], check=False, capture_output=True, text=True)
    return result


def _need(args: list[str]) -> str:
    result = _run(args)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit(f"command failed: {' '.join(args)}")
    return result.stdout.strip()


def _allow_bridge() -> None:
    """This VM's iptables-legacy FORWARD policy drops the lab bridge."""
    route = _run(["ip", "-o", "route", "show", "192.0.2.0/24"])
    if route.returncode != 0 or not route.stdout.strip():
        return
    bridge = route.stdout.split()[2]
    check = _run(
        [
            "sudo",
            "iptables-legacy",
            "-C",
            "FORWARD",
            "-i",
            bridge,
            "-o",
            bridge,
            "-j",
            "ACCEPT",
        ]
    )
    if check.returncode == 0:
        return
    added = _run(
        [
            "sudo",
            "iptables-legacy",
            "-I",
            "FORWARD",
            "1",
            "-i",
            bridge,
            "-o",
            bridge,
            "-j",
            "ACCEPT",
        ]
    )
    if added.returncode != 0:
        sys.stderr.write(added.stderr)


def main() -> int:
    up = _run(
        ["docker", "compose", "-f", str(LAB / "docker-compose.yml"), "up", "-d", "--remove-orphans"]
    )
    if up.returncode != 0:
        sys.stderr.write(up.stderr)
        raise SystemExit("docker compose up failed")
    ids: dict[str, str] = {}
    for service in ("viveka-web", "viveka-fts", "viveka-cl1"):
        container = _need(
            ["docker", "compose", "-f", str(LAB / "docker-compose.yml"), "ps", "-q", service]
        )
        hostname = _need(["docker", "exec", container, "hostname"])
        if hostname != service:
            raise SystemExit(f"{service} hostname is {hostname}")
        ids[service] = container
    fetch = _run(
        [
            "docker",
            "exec",
            ids["viveka-cl1"],
            "python",
            "-c",
            "import urllib.request; "
            "urllib.request.urlopen('http://viveka-fts.viveka.lab:8080/clean.json', timeout=5).read()",
        ]
    )
    if fetch.returncode != 0:
        _allow_bridge()
        fetch = _run(
            [
                "docker",
                "exec",
                ids["viveka-cl1"],
                "python",
                "-c",
                "import urllib.request; "
                "print(urllib.request.urlopen('http://viveka-fts.viveka.lab:8080/clean.json', timeout=5).status)",
            ]
        )
    if fetch.returncode != 0:
        sys.stderr.write(fetch.stderr)
        raise SystemExit("CL1 could not fetch a planted file from FTS")
    planted = LAB / "planted"
    mismatches: list[str] = []
    for name, expected in EXPECTED.items():
        result = lint_paths([planted / name])
        got = sorted({finding.rule_id for finding in result.findings})
        if got != sorted(expected):
            mismatches.append(f"{name}: got {got}, expected {sorted(expected)}")
    if mismatches:
        raise SystemExit("lab lint mismatch:\n" + "\n".join(mismatches))
    print(f"lab ok: viveka-web, viveka-fts, viveka-cl1; {len(EXPECTED)} planted files matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
