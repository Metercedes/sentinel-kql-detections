"""Validation of the shipped analytics rules, and of the validator itself."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from kqlcheck.rules import AnalyticsRule, load_rules, validate

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = yaml.safe_load((ROOT / "kqlcheck" / "schemas" / "tables.yml").read_text())
RULES = load_rules(ROOT / "rules")


def kinds(rule: AnalyticsRule) -> list[str]:
    return [f.kind for f in validate(rule, SCHEMAS)]


def mutate(rule: AnalyticsRule, **changes) -> AnalyticsRule:
    raw = copy.deepcopy(rule.raw)
    raw.update(changes)
    return AnalyticsRule(path=rule.path, raw=raw)


def test_rules_were_found():
    assert len(RULES) >= 10


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_rule_is_valid(rule):
    findings = validate(rule, SCHEMAS)
    assert not findings, "\n".join(f"{f.kind}: {f.message}" for f in findings)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_rule_has_investigation_and_false_positive_guidance(rule):
    assert rule.raw.get("investigation", "").strip()
    assert rule.raw.get("falsePositives", "").strip()


def test_rule_ids_are_unique():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))


def test_rule_names_are_unique():
    names = [r.name for r in RULES]
    assert len(names) == len(set(names))


class TestValidatorCatchesMistakes:
    """Each case is a mistake that makes a real Sentinel rule fail quietly."""

    base = RULES[0]

    def test_period_shorter_than_frequency(self):
        broken = mutate(self.base, queryFrequency="1h", queryPeriod="15m")
        assert "coverage-gap" in kinds(broken)

    def test_unknown_tactic(self):
        assert "tactic" in kinds(mutate(self.base, tactics=["NotATactic"]))

    def test_malformed_technique(self):
        assert "technique" in kinds(mutate(self.base, relevantTechniques=["1110"]))

    def test_bad_severity(self):
        assert "severity" in kinds(mutate(self.base, severity="Catastrophic"))

    def test_non_guid_id(self):
        assert "id" in kinds(mutate(self.base, id="rule-1"))

    def test_entity_mapping_to_a_column_the_query_never_projects(self):
        broken = mutate(
            self.base,
            entityMappings=[
                {
                    "entityType": "Account",
                    "fieldMappings": [{"identifier": "FullName", "columnName": "NoSuchColumn"}],
                }
            ],
        )
        assert "entity-column" in kinds(broken)

    def test_unknown_entity_type(self):
        broken = mutate(
            self.base,
            entityMappings=[
                {
                    "entityType": "Spaceship",
                    "fieldMappings": [{"identifier": "FullName", "columnName": "IPCustomEntity"}],
                }
            ],
        )
        assert "entity-type" in kinds(broken)

    def test_table_not_declared_in_connectors(self):
        broken = mutate(
            self.base,
            requiredDataConnectors=[{"connectorId": "Office365", "dataTypes": ["OfficeActivity"]}],
        )
        assert "undeclared-table" in kinds(broken)

    def test_missing_required_key(self):
        raw = copy.deepcopy(self.base.raw)
        del raw["severity"]
        assert "missing-key" in kinds(AnalyticsRule(path=self.base.path, raw=raw))

    def test_misspelled_column_in_the_query(self):
        broken = mutate(self.base, query="SigninLogs | where ResultTyp == '50126'")
        assert "unknown-column" in kinds(broken)


class TestSchemaCoverage:
    """The README describes the schema file, so the description has to stay true."""

    SCHEMAS = SCHEMAS

    def test_every_table_a_rule_reads_has_a_schema(self):
        from kqlcheck.kql import analyse

        for rule in RULES:
            for table in rule.tables:
                assert table in self.SCHEMAS, f"{rule.name} declares {table} with no schema"
            assert not [
                f for f in analyse(rule.query, self.SCHEMAS).findings if f.kind == "unknown-table"
            ]

    def test_schema_count_matches_the_readme(self):
        readme = (ROOT / "README.md").read_text()
        written = {5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine"}
        count = len(self.SCHEMAS)
        assert f"{written.get(count, count)} tables" in readme or f"{count} tables" in readme, (
            f"README must state the real table count, which is {count}"
        )

    def test_tables_not_read_by_any_rule_are_justified(self):
        """A schema nobody reads is dead weight unless something points an analyst at it."""
        from kqlcheck.kql import analyse

        used = {
            t for r in RULES for t in set(r.tables) | set(analyse(r.query, self.SCHEMAS).tables)
        }
        for path in (ROOT / "hunting").glob("*.kql"):
            used |= set(analyse(path.read_text(), self.SCHEMAS).tables)

        corpus = "\n".join(
            p.read_text() for p in [*(ROOT / "rules").rglob("*.yml"), *(ROOT / "docs").glob("*.md")]
        )
        for table in set(self.SCHEMAS) - used:
            assert table in corpus, (
                f"{table} has a schema, is read by no rule, and is referenced nowhere"
            )
