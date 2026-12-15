import re
import tomllib
from pathlib import Path

import pytest
import yaml

from agent_permission_lint.rules.catalog import RULES

ROOT = Path(__file__).resolve().parents[1]


def test_readme_sample_matches_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    from agent_permission_lint.cli import run

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("### Expected output", 1)[1]
    start = section.index("```text\n") + len("```text\n")
    sample = section[start : section.index("```", start)]
    assert run([str(ROOT / "examples" / "risky.json")]) == 1
    assert capsys.readouterr().out == sample


def test_readme_lists_every_rule() -> None:
    page = (ROOT / "docs" / "explained" / "rules.md").read_text(encoding="utf-8")
    for rule in RULES:
        assert rule.id in page, rule.id


def test_pre_commit_hook() -> None:
    data = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    hook = data[0]
    assert hook["id"] == "agent-permission-lint"
    assert hook["entry"] == "agent-permission-lint"
    assert hook["language"] == "python"
    pattern = re.compile(hook["files"])
    assert pattern.search(".cursor/mcp.json")
    assert pattern.search("claude_desktop_config.json")
    assert pattern.search(".claude/settings.json")
    assert not pattern.search("package.json")
    assert not pattern.search("examples/risky.json")


def test_license_notices_ship_with_the_package() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    listed = project["project"]["license-files"]
    assert listed == ["LICENSE", "NOTICE", "THIRD_PARTY.md"]
    for name in listed:
        assert (ROOT / name).is_file(), name


def test_ci_workflow_covers_lint_types_and_tests() -> None:
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    assert workflow["permissions"]["contents"] == "read"
    job = workflow["jobs"]["test"]
    assert "3.11" in job["strategy"]["matrix"]["python-version"]
    assert "ruff check" in text
    assert "mypy" in text
    assert "pytest" in text
    assert "3d3c42e5aac5ba805825da76410c181273ba90b1" in text
    assert "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0" in text
    assert "persist-credentials: false" in text
