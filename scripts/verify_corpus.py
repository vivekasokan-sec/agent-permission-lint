"""Download the pinned public corpus and compare aggregate counts.

Prints counts only. It does not print file contents or call a project vulnerable.
"""

from __future__ import annotations

import json
import sys
import tempfile
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "validation" / "corpus.lock"
EXPECTED = json.loads((ROOT / "validation" / "expected-corpus.json").read_text(encoding="utf-8"))

sys.path.insert(0, str(ROOT / "src"))
from agent_permission_lint.engine import lint_paths  # noqa: E402


def _urls() -> list[str]:
    urls: list[str] = []
    for line in LOCK.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls


def main() -> int:
    urls = _urls()
    with tempfile.TemporaryDirectory(prefix="apl-corpus-") as tmp:
        folder = Path(tmp)
        for index, url in enumerate(urls):
            request = urllib.request.Request(
                url, headers={"User-Agent": "agent-permission-lint-verify"}
            )
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    payload = response.read()
            except OSError as exc:
                raise SystemExit(f"download failed for corpus item {index}: {exc}") from exc
            (folder / f"{index:02d}.json").write_bytes(payload)
        files = sorted(folder.glob("*.json"))
        result = lint_paths(files)
        counts = Counter(finding.rule_id for finding in result.findings)
        got = {
            "files": result.files_scanned,
            "findings": len(result.findings),
            "by_rule": dict(sorted(counts.items())),
        }
        expected_rules = EXPECTED["by_rule"]
        if got["files"] != EXPECTED["files"] or got["findings"] != EXPECTED["findings"]:
            raise SystemExit(f"corpus counts changed: {got}")
        if got["by_rule"] != expected_rules:
            raise SystemExit(f"corpus rule counts changed: {got['by_rule']}")
    print(
        f"corpus ok: {got['files']} files, {got['findings']} findings, "
        f"false positives recorded as {EXPECTED['false_positives']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
