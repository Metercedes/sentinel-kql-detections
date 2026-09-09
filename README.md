# sentinel-kql-detections

Ten Microsoft Sentinel analytics rules and three hunting queries covering Entra ID sign-ins,
Defender for Endpoint process telemetry, the Windows Security log and the Microsoft 365 audit log.
`kqlcheck` validates them: it resolves every column reference in every query against the table
schemas, and checks the rule metadata that Sentinel itself does not check.

The reason for the validator is specific. A Sentinel rule with a mistyped column name is accepted
by the portal, runs on schedule, and returns nothing forever. Nothing alerts you. The same is true
of an entity mapping pointing at a column the query never projects, and of a `queryPeriod` shorter
than the `queryFrequency`, which leaves the events between runs unevaluated.

```
$ kqlcheck validate
10/10 rules valid
```

What it looks like when a rule is wrong. Misspelling `UserPrincipalName` in the password spray
rule produces:

```
$ kqlcheck validate
FAIL rules/identity/entra_password_spray.yml
     unknown-column: summarize: column 'UserPrincipleName' is not produced by anything before it
9/10 rules valid
```

Sentinel would have accepted that rule and returned nothing, indefinitely, without an error.

## Running it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

kqlcheck validate      # every rule, every column reference
kqlcheck coverage      # ATT&CK coverage table
kqlcheck tables        # table schemas the analyser knows
pytest                 # 68 tests
```

## Detections

| Rule | Table | Tactic | Technique |
| --- | --- | --- | --- |
| Password spray against Entra ID | `SigninLogs` | Credential Access | T1110.003 |
| Successful sign-in following a burst of failures | `SigninLogs` | Credential Access | T1110.001 |
| Legacy authentication protocol used successfully | `SigninLogs` | Defense Evasion | T1078.004 |
| Privileged directory role assigned | `AuditLogs` | Persistence, Privilege Escalation | T1098.003 |
| Encoded PowerShell command executed | `DeviceProcessEvents` | Execution, Defense Evasion | T1059.001, T1027 |
| Office application started a script interpreter | `DeviceProcessEvents` | Initial Access, Execution | T1566.001, T1204.002 |
| Signed binary proxy execution of remote content | `DeviceProcessEvents` | Defense Evasion | T1218.005/.010/.011 |
| Service installed matching remote execution tooling | `SecurityEvent` | Execution, Lateral Movement | T1569.002, T1021.002 |
| Failed logon burst against a single account | `SecurityEvent` | Credential Access | T1110.001 |
| Mailbox forwarding rule created to an external address | `OfficeActivity` | Collection, Exfiltration | T1114.003 |

14 techniques across 9 tactics. Each rule carries an `investigation` block with the triage steps
and a `falsePositives` block naming what benign activity looks like the same.

Hunting queries in `hunting/` are deliberately not analytics rules: sign-ins from an unfamiliar
country, rare parent-child process pairs, and accounts using a logon type they have not used
before. All three are too noisy to alert on and useful to look at.

## What the validator checks

**Column resolution.** `kqlcheck` tokenises the query, identifies the table it reads from, and
tracks the column set through the pipeline. `extend` and `mv-expand` add columns, `summarize` and
`project` replace the set, `let`-bound pipelines are checked in their own scope. Any identifier
that is not a column, a bound name, a function or a keyword is reported.

Where it cannot be certain it stops rather than guessing. After a `join`, a `union`, an `evaluate`
or a `bag_unpack`, columns arrive from somewhere the reader does not model, so those stages are
skipped and everything downstream is left alone. A validator that produced confident false reports
would be worse than none.

**Rule metadata.** GUID-shaped `id`, a severity Sentinel accepts, tactics from the ATT&CK
enterprise set, technique ids in `Txxxx` or `Txxxx.yyy` form, `queryPeriod` at least as long as
`queryFrequency`, entity mappings whose `columnName` the query actually projects and whose
`entityType` Sentinel recognises, every table read by the query declared in
`requiredDataConnectors`, and non-empty description, false-positive and investigation text.

`tests/test_rules.py` has a case for each of those built by breaking a working rule, so the
validator is tested against the mistakes rather than only against correct input.

## Table schemas

`kqlcheck/schemas/tables.yml` holds column definitions for seven tables, transcribed from the
Microsoft table reference. Five are read by the rules and hunting queries; `DeviceNetworkEvents`
and `AADNonInteractiveUserSignInLogs` are defined because the investigation steps direct an
analyst to pivot into them and `docs/deploying.md` lists their connectors.

It is a subset in the other direction too: only the columns the queries reference, plus the
identity columns needed for entity mapping. Adding a rule that reads a new column means adding it
to the schema, which is the intended friction. It forces a check against the documentation rather
than a guess.

## Limitations

- This is static analysis, not execution. It proves a query refers to columns that exist and that
  the rule metadata is coherent. It cannot tell you whether the logic finds the technique, and it
  cannot measure a false-positive rate.
- The KQL reader covers the subset these queries use. It is not a Kusto parser and does not
  attempt to be one.
- The rules have not been run against a production Sentinel workspace. Thresholds are reasoned
  starting points, not tuned values. `docs/deploying.md` sets out how to measure them against real
  data before enabling alerting, and names the two rules that contain tenant-specific values you
  must change first.
- Behavioural detections that need a baseline, such as impossible travel, are shipped as hunting
  queries rather than rules, because alerting on them without tuning produces mostly noise.

## Layout

```
rules/identity/    Entra ID sign-in and directory audit rules
rules/endpoint/    Defender for Endpoint process rules
rules/windows/     Windows Security log rules
rules/office/      Microsoft 365 audit log rules
hunting/           Queries for review rather than alerting
kqlcheck/          KQL reader, rule validator, CLI, table schemas
docs/deploying.md  Connector requirements, installation, and what to change first
```
