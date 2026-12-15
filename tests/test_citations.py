"""Cited ids must be on the lists this project is allowed to use."""

import re
from pathlib import Path

from agent_permission_lint.rules.catalog import RULES

ROOT = Path(__file__).resolve().parents[1]
LLM = re.compile(r"LLM\d+:2025")
ASI = re.compile(r"ASI(0[1-9]|10)\b")
MCP = re.compile(r"MCP\d+:2025")
FORBIDDEN = re.compile(r"LLM\d+:2026|ASI1[1-9]|example\.invalid|vivekasokan\.lab|VIVEKASOKAN")


def test_catalog_ids_are_on_real_lists() -> None:
    for rule in RULES:
        for item in rule.owasp_llm:
            assert LLM.search(item), item
            assert "2026" not in item
        for item in rule.owasp_agentic:
            assert ASI.search(item), item
            assert ":2026" not in item
        for item in rule.owasp_mcp:
            assert MCP.search(item), item
            assert "(draft)" in item


def test_tree_has_no_invented_ids_or_old_lab_names() -> None:
    skip = {".git", ".venv", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache"}
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in skip for part in path.parts):
            continue
        if path.name == "test_citations.py":
            continue
        if path.suffix not in {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".txt", ".in"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        match = FORBIDDEN.search(text)
        assert match is None, f"{path}: {match.group(0) if match else ''}"
