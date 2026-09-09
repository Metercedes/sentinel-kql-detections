"""Command line entry point.

kqlcheck validate            validate every analytics rule
kqlcheck coverage            print the ATT&CK coverage table
kqlcheck tables              list the table schemas the analyser knows about
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

import yaml

from kqlcheck.rules import load_rules, validate

DEFAULT_RULES = Path("rules")
DEFAULT_SCHEMAS = Path(__file__).resolve().parent / "schemas" / "tables.yml"

TACTIC_ORDER = [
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
]


def _schemas(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def cmd_validate(args: argparse.Namespace) -> int:
    schemas = _schemas(args.schemas)
    rules = load_rules(args.rules)
    failed = 0
    for rule in rules:
        findings = validate(rule, schemas)
        if findings:
            failed += 1
            print(f"FAIL {rule.path}")
            for finding in findings:
                print(f"     {finding.kind}: {finding.message}")
        elif args.verbose:
            print(f"ok   {rule.path.stem}")
    print(f"{len(rules) - failed}/{len(rules)} rules valid")
    return 1 if failed else 0


def cmd_coverage(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    by_tactic: dict[str, list[str]] = defaultdict(list)
    techniques: dict[str, set[str]] = defaultdict(set)
    for rule in rules:
        for tactic in rule.raw.get("tactics", []) or []:
            by_tactic[tactic].append(rule.name)
            techniques[tactic].update(rule.raw.get("relevantTechniques", []) or [])

    print("| Tactic | Techniques | Rules |")
    print("| --- | --- | --- |")
    for tactic in [*TACTIC_ORDER, *sorted(set(by_tactic) - set(TACTIC_ORDER))]:
        if tactic not in by_tactic:
            continue
        print(f"| {tactic} | {', '.join(sorted(techniques[tactic]))} | {len(by_tactic[tactic])} |")

    all_techniques = sorted({t for ts in techniques.values() for t in ts})
    print()
    print(
        f"{len(rules)} rules covering {len(all_techniques)} techniques "
        f"across {len(by_tactic)} tactics."
    )
    return 0


def cmd_tables(args: argparse.Namespace) -> int:
    schemas = _schemas(args.schemas)
    for name, table in sorted(schemas.items()):
        print(f"{name}  ({len(table['columns'])} columns)")
        print(f"    {table['description']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kqlcheck", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--schemas", type=Path, default=DEFAULT_SCHEMAS)
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("validate", help="validate every analytics rule").set_defaults(func=cmd_validate)
    sub.add_parser("coverage", help="print the ATT&CK coverage table").set_defaults(
        func=cmd_coverage
    )
    sub.add_parser("tables", help="list known table schemas").set_defaults(func=cmd_tables)

    args = parser.parse_args(argv)
    if not args.rules.exists():
        print(f"error: {args.rules} does not exist", file=sys.stderr)
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
