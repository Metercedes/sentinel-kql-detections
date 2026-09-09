"""Load and validate Microsoft Sentinel scheduled analytics rules.

The checks encode the mistakes that actually stop a Sentinel rule from working or from being
usable in an investigation: a query period shorter than the frequency (which leaves gaps between
runs), an entity mapping that names a column the query never projects (which produces alerts with
no pivotable entities), a tactic that is not in the ATT&CK enterprise set, and a column that does
not exist in the table.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from kqlcheck.kql import Finding, analyse

REQUIRED_KEYS = (
    "id",
    "name",
    "description",
    "severity",
    "requiredDataConnectors",
    "queryFrequency",
    "queryPeriod",
    "triggerOperator",
    "triggerThreshold",
    "tactics",
    "relevantTechniques",
    "query",
    "entityMappings",
    "version",
    "kind",
)

SEVERITIES = ("Informational", "Low", "Medium", "High")

TACTICS = {
    "Reconnaissance",
    "ResourceDevelopment",
    "InitialAccess",
    "Execution",
    "Persistence",
    "PrivilegeEscalation",
    "DefenseEvasion",
    "CredentialAccess",
    "Discovery",
    "LateralMovement",
    "Collection",
    "CommandAndControl",
    "Exfiltration",
    "Impact",
    "ImpairProcessControl",
    "InhibitResponseFunction",
}

ENTITY_TYPES = {
    "Account",
    "Host",
    "IP",
    "URL",
    "FileHash",
    "File",
    "Process",
    "Malware",
    "Mailbox",
    "MailMessage",
    "CloudApplication",
    "DNS",
    "AzureResource",
    "SecurityGroup",
    "RegistryKey",
    "RegistryValue",
    "IoTDevice",
    "MailCluster",
    "SubmissionMail",
}

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
DURATION = re.compile(r"^(\d+)([mhd])$")
_MINUTES = {"m": 1, "h": 60, "d": 1440}


def duration_minutes(value: str) -> int | None:
    match = DURATION.match(str(value).strip())
    return int(match.group(1)) * _MINUTES[match.group(2)] if match else None


@dataclass
class AnalyticsRule:
    path: Path
    raw: dict
    findings: list[Finding] = field(default_factory=list)

    @property
    def id(self) -> str:
        return self.raw.get("id", "")

    @property
    def name(self) -> str:
        return self.raw.get("name", self.path.stem)

    @property
    def query(self) -> str:
        return self.raw.get("query", "")

    @property
    def tables(self) -> list[str]:
        return sorted(
            {
                data_type
                for connector in self.raw.get("requiredDataConnectors", []) or []
                for data_type in connector.get("dataTypes", []) or []
            }
        )


def load_rules(root: Path) -> list[AnalyticsRule]:
    rules = []
    for path in sorted(root.rglob("*.yml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules.append(AnalyticsRule(path=path, raw=raw))
    return rules


def _projected_columns(query: str) -> set[str]:
    """Columns the query makes available to entity mappings: projected or extended names."""
    names: set[str] = set()
    for statement in re.findall(r"\|\s*(?:project|extend|project-keep)\b([^|]*)", query):
        for part in statement.split(","):
            part = part.strip()
            if not part:
                continue
            head = part.split("=")[0].strip() if "=" in part else part
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", head):
                names.add(head)
    for statement in re.findall(r"\|\s*summarize\b([^|]*)", query):
        by_clause = statement.split(" by ", 1)
        for part in (by_clause[1] if len(by_clause) > 1 else "").split(","):
            head = part.split("=")[0].strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", head):
                names.add(head)
        for part in by_clause[0].split(","):
            if "=" in part:
                head = part.split("=")[0].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", head):
                    names.add(head)
    return names


def validate(rule: AnalyticsRule, schemas: dict[str, dict]) -> list[Finding]:
    findings: list[Finding] = []
    raw = rule.raw

    for key in REQUIRED_KEYS:
        if key not in raw:
            findings.append(Finding("missing-key", f"required key {key!r} is absent"))

    if raw.get("kind") != "Scheduled":
        findings.append(Finding("kind", f"kind must be Scheduled, found {raw.get('kind')!r}"))

    if raw.get("severity") not in SEVERITIES:
        findings.append(
            Finding("severity", f"severity {raw.get('severity')!r} is not one of {SEVERITIES}")
        )

    if not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", str(rule.id)
    ):
        findings.append(Finding("id", f"id {rule.id!r} is not a GUID"))

    for tactic in raw.get("tactics", []) or []:
        if tactic not in TACTICS:
            findings.append(Finding("tactic", f"unknown ATT&CK tactic {tactic!r}"))

    for technique in raw.get("relevantTechniques", []) or []:
        if not TECHNIQUE.fullmatch(str(technique)):
            findings.append(Finding("technique", f"malformed technique id {technique!r}"))

    frequency = duration_minutes(raw.get("queryFrequency", ""))
    period = duration_minutes(raw.get("queryPeriod", ""))
    if frequency is None:
        findings.append(
            Finding("frequency", f"unparseable queryFrequency {raw.get('queryFrequency')!r}")
        )
    if period is None:
        findings.append(Finding("period", f"unparseable queryPeriod {raw.get('queryPeriod')!r}"))
    if frequency and period and period < frequency:
        findings.append(
            Finding(
                "coverage-gap",
                f"queryPeriod ({raw['queryPeriod']}) is shorter than queryFrequency "
                f"({raw['queryFrequency']}), so events between runs are never evaluated",
            )
        )

    projected = _projected_columns(rule.query)
    for mapping in raw.get("entityMappings", []) or []:
        entity_type = mapping.get("entityType")
        if entity_type not in ENTITY_TYPES:
            findings.append(Finding("entity-type", f"unknown entityType {entity_type!r}"))
        for field_mapping in mapping.get("fieldMappings", []) or []:
            column = field_mapping.get("columnName")
            if column and column not in projected:
                findings.append(
                    Finding(
                        "entity-column",
                        f"entity mapping references {column!r}, which the query never projects",
                        column,
                    )
                )

    declared = set(rule.tables)
    analysis = analyse(rule.query, schemas)
    findings.extend(analysis.findings)
    for table in analysis.tables:
        if table not in declared:
            findings.append(
                Finding(
                    "undeclared-table",
                    f"query reads {table!r} but requiredDataConnectors does not list it",
                    table,
                )
            )

    if not str(raw.get("description", "")).strip():
        findings.append(Finding("description", "description is empty"))
    if not str(raw.get("falsePositives", "")).strip():
        findings.append(Finding("false-positives", "no falsePositives guidance"))
    if not str(raw.get("investigation", "")).strip():
        findings.append(Finding("investigation", "no investigation guidance"))

    return findings
