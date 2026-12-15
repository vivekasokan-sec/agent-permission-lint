"""Fail if the README sample is not the current text report."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agent_permission_lint.cli import run  # noqa: E402


def main() -> int:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    marker = "### Expected output"
    if marker not in readme:
        raise SystemExit("README is missing the Expected output heading")
    section = readme.split(marker, 1)[1]
    start = section.index("```text\n") + len("```text\n")
    sample = section[start : section.index("```", start)]
    from io import StringIO

    buffer = StringIO()
    previous = sys.stdout
    sys.stdout = buffer
    try:
        code = run([str(ROOT / "examples" / "risky.json")])
    finally:
        sys.stdout = previous
    if code != 1:
        raise SystemExit(f"risky example exited {code}, expected 1")
    if buffer.getvalue() != sample:
        raise SystemExit("README expected output does not match the linter")
    saved = ROOT / "docs" / "sample-output" / "risky.txt"
    if saved.read_text(encoding="utf-8") != sample:
        raise SystemExit("docs/sample-output/risky.txt does not match the linter")
    print("readme sample matches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
