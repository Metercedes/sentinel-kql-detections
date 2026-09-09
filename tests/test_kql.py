"""Tests for the KQL reader, including the mistakes it exists to catch."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from kqlcheck.kql import analyse, tokenize

SCHEMAS = yaml.safe_load(
    (Path(__file__).resolve().parents[1] / "kqlcheck" / "schemas" / "tables.yml").read_text()
)


def kinds(query: str) -> list[str]:
    return [f.kind for f in analyse(query, SCHEMAS).findings]


class TestTokenizer:
    def test_strings_are_not_split(self):
        assert ("string", '"a | b"') in tokenize('where X == "a | b"')

    def test_comments_are_dropped(self):
        assert all(k != "comment" for k, _ in tokenize("// note\nSecurityEvent"))

    def test_hyphenated_operators_are_one_token(self):
        assert ("ident", "mv-expand") in tokenize("| mv-expand X = Y")
        assert ("ident", "project-away") in tokenize("| project-away X")

    def test_a_real_subtraction_is_not_merged(self):
        assert ("punct", "-") in tokenize("| extend D = A - B")


class TestColumnResolution:
    def test_valid_query_has_no_findings(self):
        assert not kinds("SecurityEvent | where EventID == 4625 | project TimeGenerated, Account")

    def test_misspelled_column_is_reported(self):
        assert "unknown-column" in kinds("SecurityEvent | where EvenetID == 4625")

    def test_column_from_another_table_is_reported(self):
        # DeviceName belongs to DeviceProcessEvents, not SecurityEvent.
        assert "unknown-column" in kinds("SecurityEvent | where DeviceName == 'x'")

    def test_extended_column_is_available_downstream(self):
        query = "SecurityEvent | extend Actor = Account | where Actor != ''"
        assert not kinds(query)

    def test_summarize_output_is_available_downstream(self):
        query = """SecurityEvent
        | summarize Failures = count() by TargetAccount
        | where Failures > 5"""
        assert not kinds(query)

    def test_column_dropped_by_summarize_is_reported(self):
        query = """SecurityEvent
        | summarize Failures = count() by TargetAccount
        | where IpAddress == '10.0.0.1'"""
        assert "unknown-column" in kinds(query)

    def test_let_bound_name_is_accepted(self):
        query = """let Threshold = 10;
        SecurityEvent | summarize C = count() by Account | where C >= Threshold"""
        assert not kinds(query)

    def test_unknown_table_is_reported(self):
        assert "unknown-table" in kinds("NoSuchTable | where X == 1")

    def test_analysis_stops_after_an_opaque_operator(self):
        # A join brings in columns this reader cannot know, so it must stop reporting rather
        # than call every right-hand column unknown.
        query = """SecurityEvent
        | join kind=inner (SecurityEvent | project Account) on Account
        | where SomethingFromTheOtherSide == 1"""
        assert "unknown-column" not in kinds(query)

    def test_function_names_are_not_treated_as_columns(self):
        assert not kinds("SecurityEvent | where TimeGenerated > ago(1h) | summarize count()")

    def test_dynamic_property_access_is_not_treated_as_a_column(self):
        assert not kinds("SigninLogs | extend City = tostring(LocationDetails.city)")

    @pytest.mark.parametrize("table", sorted(SCHEMAS))
    def test_every_declared_table_resolves(self, table):
        assert not kinds(f"{table} | take 1")
