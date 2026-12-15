import json
from pathlib import Path

from agent_permission_lint.engine import lint_paths
from agent_permission_lint.models import Severity
from agent_permission_lint.report import render

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"

# Exact rule ids. An extra finding means a fixture is no longer testing one thing.
EXPECTED: dict[str, set[str]] = {
    "apl000/bad.json": {"APL000"},
    "apl000/good.json": set(),
    "apl001/bad-root.json": {"APL001"},
    "apl001/bad-home.json": {"APL001"},
    "apl001/bad-tmp.json": {"APL001"},
    "apl001/bad-allow.json": {"APL001"},
    "apl001/bad-goose.yaml": {"APL001"},
    "apl001/bad-zed.json": {"APL001"},
    "apl001/good.json": set(),
    "apl001/good-goose.yaml": set(),
    "apl002/bad-allow.json": {"APL002"},
    "apl002/bad-package.json": {"APL002"},
    "apl002/good.json": set(),
    "apl003/bad-fetch.json": {"APL003"},
    "apl003/bad-webfetch.json": {"APL003"},
    "apl003/bad-continue.yaml": {"APL003"},
    "apl003/good.json": set(),
    "apl004/bad-env.json": {"APL004"},
    "apl004/bad-pem.json": {"APL004"},
    "apl004/good.json": set(),
    "apl005/bad.json": {"APL005"},
    "apl005/good.json": set(),
    "apl006/bad-latest.json": {"APL006"},
    "apl006/bad-unpinned.json": {"APL006"},
    "apl006/bad-codex.toml": {"APL006"},
    "apl006/bad-opencode.json": {"APL006"},
    "apl006/good.json": set(),
    "apl006/good-codex.toml": set(),
    "apl007/bad-latest.json": {"APL007"},
    "apl007/bad-untagged.json": {"APL007"},
    "apl007/good.json": set(),
    "apl008/bad.json": {"APL008"},
    "apl008/good.json": set(),
    "apl009/bad.json": {"APL009"},
    "apl009/good.json": set(),
    "apl010/bad-vscode.json": {"APL010"},
    "apl010/good.json": set(),
    "apl011/bad-bypass.json": {"APL011"},
    "apl011/bad-skip.json": {"APL011"},
    "apl011/bad-autoapprove.json": {"APL011"},
    "apl011/good.json": set(),
    "apl012/bad.json": {"APL012"},
    "apl012/good.json": set(),
    "apl013/bad.json": {"APL013"},
    "apl013/good.json": set(),
    "apl900/bad.json": {"APL001", "APL900"},
    "apl900/good.json": set(),
}

SEVERITY = {
    "apl001/bad-root.json": "critical",
    "apl001/bad-home.json": "high",
    "apl001/bad-tmp.json": "medium",
    "apl004/bad-pem.json": "high",
    "apl004/bad-env.json": "high",
    "apl006/bad-latest.json": "high",
    "apl006/bad-unpinned.json": "medium",
    "apl007/bad-latest.json": "high",
    "apl007/bad-untagged.json": "medium",
    "apl008/bad.json": "critical",
}


def test_expected_map_covers_rule_fixtures() -> None:
    on_disk = {path.relative_to(FIXTURES).as_posix() for path in FIXTURES.glob("apl*/*")}
    assert on_disk == set(EXPECTED)


def test_every_rule_has_a_good_and_bad_fixture() -> None:
    for rule_dir in sorted(path for path in FIXTURES.iterdir() if path.name.startswith("apl")):
        assert list(rule_dir.glob("bad*")), rule_dir.name
        assert list(rule_dir.glob("good*")), rule_dir.name


def test_fixture_rule_ids() -> None:
    for relative, expected in EXPECTED.items():
        result = lint_paths([FIXTURES / relative])
        got = {finding.rule_id for finding in result.findings}
        details = [(finding.rule_id, finding.message) for finding in result.findings]
        assert got == expected, (relative, details)


def test_fixture_severities() -> None:
    for relative, severity in SEVERITY.items():
        rule_id = relative.split("/")[0].upper()
        result = lint_paths([FIXTURES / relative])
        got = {finding.severity.value for finding in result.findings if finding.rule_id == rule_id}
        assert got == {severity}, relative


def test_disabled_server_is_not_a_grant_but_a_secret_still_counts() -> None:
    clean = lint_paths([FIXTURES / "disabled" / "shell.json"])
    assert clean.findings == ()
    secret = lint_paths([FIXTURES / "disabled" / "secret.json"])
    assert {finding.rule_id for finding in secret.findings} == {"APL004"}


def test_suppression_does_not_hide_a_sibling_server() -> None:
    result = lint_paths([FIXTURES / "suppress" / "one-of-two.json"])
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "APL001"
    assert len(result.suppressed) == 1


def test_comment_suppression_requires_a_real_comment() -> None:
    assert lint_paths([FIXTURES / "suppress" / "next-line.jsonc"]).findings == ()
    assert lint_paths([FIXTURES / "suppress" / "yaml-next-line.yaml"]).findings == ()
    leaked = lint_paths([FIXTURES / "suppress" / "not-a-comment.json"])
    assert {finding.rule_id for finding in leaked.findings} == {"APL001"}


FAKE_KEY = "EXAMPLE-NOT-A-REAL-KEY-0000"


def _private_key_block() -> str:
    # Joined in the test so the repo file does not contain a key block.
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    body = "QU" + "FB" * 8
    end = "-----END " + "PRIVATE KEY-----"
    return f"{begin}\n{body}\n{end}"


def test_secret_values_are_not_echoed(tmp_path: Path) -> None:
    result = lint_paths([FIXTURES / "apl004" / "bad-env.json"])
    text = render(result, "text", include_suppressed=False, fail_on=Severity.HIGH)
    sarif = render(result, "sarif", include_suppressed=False, fail_on=Severity.HIGH)
    assert FAKE_KEY not in text
    assert FAKE_KEY not in sarif
    planted = tmp_path / "signing.json"
    planted.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "signer": {
                        "command": "node",
                        "args": ["./server.js"],
                        "env": {"SIGNING_KEY": _private_key_block()},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    pem = lint_paths([planted])
    assert {finding.severity.value for finding in pem.findings} == {"critical"}
    pem_text = render(pem, "json", include_suppressed=False, fail_on=Severity.HIGH)
    assert "PRIVATE KEY" not in pem_text
    assert "QUFB" not in pem_text
