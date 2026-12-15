import json
from pathlib import Path

import pytest

from agent_permission_lint import __version__
from agent_permission_lint.cli import run
from agent_permission_lint.engine import lint_paths

ROOT = Path(__file__).resolve().parents[1]


def test_version_matches_pyproject() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in text


def test_exit_codes() -> None:
    assert run([str(ROOT / "examples" / "scoped.json")]) == 0
    assert run([str(ROOT / "tests" / "fixtures" / "apl001" / "bad-root.json")]) == 1
    assert run([str(ROOT / "tests" / "fixtures" / "apl001" / "bad-tmp.json")]) == 0
    assert (
        run(["--fail-on", "medium", str(ROOT / "tests" / "fixtures" / "apl001" / "bad-tmp.json")])
        == 1
    )
    assert (
        run(
            ["--min-severity", "high", str(ROOT / "tests" / "fixtures" / "apl001" / "bad-tmp.json")]
        )
        == 0
    )
    assert run([str(ROOT / "missing-config.json")]) == 2
    assert run(["rules"]) == 0


def test_json_report(capsys: pytest.CaptureFixture[str]) -> None:
    code = run(["--format", "json", str(ROOT / "examples" / "risky.json")])
    assert code == 1
    out = capsys.readouterr().out
    rendered = json.loads(out)
    assert rendered["version"] == __version__
    assert rendered["findings"][0]["rationale"]
    assert "EXAMPLE-NOT-A-REAL-KEY-0000" not in out


def test_sarif_report(tmp_path: Path) -> None:
    destination = tmp_path / "out.sarif"
    code = run(
        ["--format", "sarif", "--output", str(destination), str(ROOT / "examples" / "risky.json")]
    )
    assert code == 1
    sarif = json.loads(destination.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "agent-permission-lint"
    assert {rule["id"] for rule in driver["rules"]} >= {"APL001", "APL004", "APL008"}
    result = sarif["runs"][0]["results"][0]
    assert result["level"] in {"error", "warning", "note"}
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] >= 1
    assert "EXAMPLE-NOT-A-REAL-KEY-0000" not in destination.read_text(encoding="utf-8")


def test_repo_root_is_not_full_of_agent_configs() -> None:
    result = lint_paths([ROOT])
    assert result.files_scanned == 0
    assert result.findings == ()


def test_examples() -> None:
    clean = lint_paths([ROOT / "examples" / "scoped.json"])
    assert clean.findings == ()
    risky = lint_paths([ROOT / "examples" / "risky.json"])
    assert {finding.rule_id for finding in risky.findings} == {
        "APL001",
        "APL003",
        "APL004",
        "APL006",
        "APL009",
        "APL010",
    }
