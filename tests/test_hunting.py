"""Hunting queries are checked with the same analyser as the analytics rules."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from kqlcheck.kql import analyse

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = yaml.safe_load((ROOT / "kqlcheck" / "schemas" / "tables.yml").read_text())
QUERIES = sorted((ROOT / "hunting").glob("*.kql"))


def test_hunting_queries_exist():
    assert QUERIES


@pytest.mark.parametrize("path", QUERIES, ids=lambda p: p.stem)
def test_query_resolves(path):
    analysis = analyse(path.read_text(encoding="utf-8"), SCHEMAS)
    assert not analysis.findings, "\n".join(f.message for f in analysis.findings)
    assert analysis.tables, "query does not read a known table"


@pytest.mark.parametrize("path", QUERIES, ids=lambda p: p.stem)
def test_query_explains_itself(path):
    text = path.read_text(encoding="utf-8")
    assert text.lstrip().startswith("//"), (
        "hunting query must open with a comment saying what it finds"
    )
    assert "Tune:" in text or "tune" in text.lower()


@pytest.mark.parametrize("path", QUERIES, ids=lambda p: p.stem)
def test_query_is_time_bounded(path):
    text = path.read_text(encoding="utf-8")
    assert "ago(" in text or "between" in text, "an unbounded hunt scans the whole workspace"
