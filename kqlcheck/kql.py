"""A small KQL reader that resolves column references.

This is not a full Kusto parser. It tokenises a query, tracks which table it starts from and
which columns each operator introduces or drops, and reports references that resolve to nothing.
That is enough to catch the failure this repository cares about: a mistyped column name makes a
Sentinel rule return zero rows forever, and nothing in the portal tells you it is wrong.

Where the analysis cannot be certain - after a `bag_unpack`, a wildcard `project-away`, or a
`union` with a table it does not know - it records the query as opaque from that point and stops
reporting, rather than emitting confident nonsense.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Operators that replace the column set outright.
PROJECTING = {
    "project",
    "project-away",
    "project-keep",
    "project-rename",
    "project-reorder",
    "summarize",
    "distinct",
    "evaluate",
    "getschema",
    "make-series",
}

# Operators that add columns while keeping the existing ones. mv-expand belongs here rather than
# with the projecting operators: it expands one dynamic column into rows and leaves the rest alone.
EXTENDING = {
    "extend",
    "join",
    "lookup",
    "parse",
    "parse-where",
    "parse-kv",
    "mv-expand",
    "mv-apply",
}

# KQL operator names containing a hyphen. The tokenizer emits the hyphen separately, so these are
# stitched back together before a stage is classified; otherwise "mv-expand" reads as the operator
# "mv" followed by a column reference called "expand".
HYPHENATED_OPERATORS = frozenset(PROJECTING | EXTENDING | {"top-nested", "top-hitters"})

# Stages whose contents this reader cannot reason about: they either introduce columns from a
# source it does not model, or contain a nested query whose identifiers belong to a different
# scope. References inside them are not checked, and everything after them is left alone.
OPAQUE_OPERATORS = {
    "join",
    "lookup",
    "union",
    "evaluate",
    "externaldata",
    "bag_unpack",
    "invoke",
    "fork",
    "partition",
    "search",
}

KEYWORDS = {
    "and",
    "or",
    "not",
    "by",
    "on",
    "asc",
    "desc",
    "let",
    "true",
    "false",
    "null",
    "in",
    "has",
    "has_any",
    "has_all",
    "hasprefix",
    "hassuffix",
    "contains",
    "startswith",
    "endswith",
    "matches",
    "regex",
    "between",
    "where",
    "if",
    "case",
    "kind",
    "hint",
    "with",
    "step",
    "from",
    "to",
    "int",
    "long",
    "real",
    "string",
    "bool",
    "datetime",
    "timespan",
    "dynamic",
    "guid",
    "decimal",
    "d",
    "h",
    "m",
    "s",
    "ms",
    "microseconds",
    "tick",
    "nulls",
    "first",
    "last",
    "typeof",
    "inner",
    "innerunique",
    "leftouter",
    "rightouter",
    "fullouter",
    "leftanti",
    "rightanti",
    "leftsemi",
    "rightsemi",
    "anti",
    "semi",
    "flags",
    "as",
    "of",
}

FUNCTIONS = {
    "ago",
    "now",
    "bin",
    "floor",
    "startofday",
    "endofday",
    "startofweek",
    "todatetime",
    "totimespan",
    "tostring",
    "toint",
    "tolong",
    "toreal",
    "tolower",
    "toupper",
    "tobool",
    "count",
    "countif",
    "dcount",
    "dcountif",
    "sum",
    "sumif",
    "avg",
    "min",
    "max",
    "make_set",
    "make_list",
    "make_bag",
    "arg_min",
    "arg_max",
    "any",
    "anyif",
    "take_any",
    "percentile",
    "strcat",
    "strlen",
    "substring",
    "split",
    "replace_string",
    "trim",
    "extract",
    "extract_all",
    "parse_json",
    "parse_url",
    "todynamic",
    "array_length",
    "set_has_element",
    "isnotempty",
    "isempty",
    "isnull",
    "isnotnull",
    "iff",
    "iif",
    "coalesce",
    "column_ifexists",
    "materialize",
    "range",
    "datatable",
    "toscalar",
    "format_datetime",
    "datetime_diff",
    "hourofday",
    "dayofweek",
    "row_number",
    "prev",
    "next",
    "series_stats",
    "geo_info_from_ip_address",
    "ipv4_is_private",
    "ipv4_is_match",
    "ipv4_lookup",
    "has_ipv4",
    "indexof",
    "countof",
    "array_index_of",
    "bag_keys",
    "zip",
    "pack",
    "pack_array",
    "treepath",
    "tohex",
    "base64_decode_tostring",
    "base64_encode_tostring",
    "unixtime_seconds_todatetime",
    "hash_sha256",
    "gettype",
    "cos",
    "abs",
}

_TOKEN = re.compile(
    r"""
    (?P<comment>//[^\n]*)
  | (?P<string>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
  | (?P<timespan>\b\d+(?:\.\d+)?(?:d|h|m|s|ms|microsecond|tick)\b)
  | (?P<number>\b\d+(?:\.\d+)?\b)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<pipe>\|)
  | (?P<punct>[(){}\[\],;=<>!~+\-*/%.@$])
  | (?P<ws>\s+)
    """,
    re.VERBOSE,
)


@dataclass
class Finding:
    kind: str
    message: str
    token: str = ""


@dataclass
class Analysis:
    tables: list[str] = field(default_factory=list)
    columns: set[str] = field(default_factory=set)
    findings: list[Finding] = field(default_factory=list)
    opaque: bool = False


def tokenize(query: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(query):
        match = _TOKEN.match(query, position)
        if not match:
            position += 1
            continue
        position = match.end()
        kind = match.lastgroup
        if kind in ("ws", "comment"):
            continue
        tokens.append((kind, match.group()))
    return _merge_hyphenated(tokens)


def _merge_hyphenated(tokens: list[tuple[str, str]]) -> list[tuple[str, str]]:
    merged: list[tuple[str, str]] = []
    index = 0
    while index < len(tokens):
        if (
            index + 2 < len(tokens)
            and tokens[index][0] == "ident"
            and tokens[index + 1] == ("punct", "-")
            and tokens[index + 2][0] == "ident"
        ):
            joined = f"{tokens[index][1]}-{tokens[index + 2][1]}"
            if joined.lower() in HYPHENATED_OPERATORS:
                merged.append(("ident", joined))
                index += 3
                continue
        merged.append(tokens[index])
        index += 1
    return merged


def _split_statements(tokens: list[tuple[str, str]]) -> list[list[tuple[str, str]]]:
    statements: list[list[tuple[str, str]]] = [[]]
    depth = 0
    for kind, text in tokens:
        if kind == "punct" and text in "([{":
            depth += 1
        elif kind == "punct" and text in ")]}":
            depth -= 1
        if kind == "punct" and text == ";" and depth == 0:
            statements.append([])
            continue
        statements[-1].append((kind, text))
    return [s for s in statements if s]


def _split_pipes(tokens: list[tuple[str, str]]) -> list[list[tuple[str, str]]]:
    stages: list[list[tuple[str, str]]] = [[]]
    depth = 0
    for kind, text in tokens:
        if kind == "punct" and text in "([{":
            depth += 1
        elif kind == "punct" and text in ")]}":
            depth -= 1
        if kind == "pipe" and depth == 0:
            stages.append([])
            continue
        stages[-1].append((kind, text))
    return [s for s in stages if s]


def _identifiers(stage: list[tuple[str, str]]) -> list[str]:
    """Identifiers that are read as columns: not function calls, not after a dot, not keywords."""
    names: list[str] = []
    for index, (kind, text) in enumerate(stage):
        if kind != "ident" or text.lower() in KEYWORDS or text.lower() in FUNCTIONS:
            continue
        following = stage[index + 1] if index + 1 < len(stage) else None
        if following and following == ("punct", "("):
            continue
        preceding = stage[index - 1] if index else None
        if preceding and preceding == ("punct", "."):
            continue
        names.append(text)
    return names


def _assigned_names(stage: list[tuple[str, str]]) -> set[str]:
    """Names bound by `Name =` inside extend, summarize, project and join."""
    assigned = set()
    for index, (kind, text) in enumerate(stage):
        if kind != "ident":
            continue
        following = stage[index + 1] if index + 1 < len(stage) else None
        if following == ("punct", "=") and stage[index + 2 : index + 3] != [("punct", "=")]:
            assigned.add(text)
    return assigned


def analyse(query: str, schemas: dict[str, dict], known_lets: set[str] | None = None) -> Analysis:
    result = Analysis()
    known_lets = set(known_lets or set())

    for statement in _split_statements(tokenize(query)):
        if statement[0][1].lower() == "let":
            if len(statement) > 1 and statement[1][0] == "ident":
                known_lets.add(statement[1][1])
            # A let often holds most of the logic. If its body is a pipeline over a known table,
            # check it in its own scope so a typo there is reported too; scalar lets are skipped.
            body = _let_body(statement)
            if body and body[0][1] in schemas:
                nested = Analysis()
                _analyse_pipeline(body, schemas, set(known_lets), nested)
                result.findings.extend(nested.findings)
            continue
        _analyse_pipeline(statement, schemas, known_lets, result)
    return result


def _let_body(statement: list[tuple[str, str]]) -> list[tuple[str, str]]:
    for index, token in enumerate(statement):
        if token == ("punct", "="):
            return statement[index + 1 :]
    return []


def _analyse_pipeline(
    tokens: list[tuple[str, str]], schemas: dict[str, dict], lets: set[str], result: Analysis
) -> None:
    stages = _split_pipes(tokens)
    if not stages:
        return

    source = stages[0]
    head = source[0][1]

    if head in schemas:
        result.tables.append(head)
        result.columns = set(schemas[head]["columns"])
    elif head in lets or head.lower() in FUNCTIONS or head.lower() in ("union", "search", "print"):
        result.opaque = True
    else:
        result.findings.append(
            Finding("unknown-table", f"query starts from unknown table or symbol {head!r}", head)
        )
        result.opaque = True

    for stage in stages[1:]:
        operator = stage[0][1].lower()
        body = stage[1:]

        if operator in OPAQUE_OPERATORS:
            result.opaque = True
            continue

        if not result.opaque:
            for name in _identifiers(body):
                if name in result.columns or name in lets:
                    continue
                if name in _assigned_names(body):
                    continue
                result.findings.append(
                    Finding(
                        "unknown-column",
                        f"{operator}: column {name!r} is not produced by anything before it",
                        name,
                    )
                )

        if operator in PROJECTING:
            introduced = _assigned_names(body)
            kept = {n for n in _identifiers(body) if n in result.columns}
            if operator == "project-away":
                result.columns -= kept
            elif operator == "summarize":
                result.columns = introduced | kept
            else:
                result.columns = introduced | kept
        elif operator in EXTENDING:
            result.columns |= _assigned_names(body)
