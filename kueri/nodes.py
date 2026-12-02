"""Abstract syntax tree node types, plus printers used by --ast / --explain."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


def _pos():
    return field(default=-1, compare=False, repr=False)


# ----------------------------------------------------------------- expressions
@dataclass
class Search:
    """Bare word or quoted string: case-insensitive full-text search on the raw line."""
    text: str
    pos: int = _pos()


@dataclass
class Compare:
    op: str            # = != < <= > >= ~ !~ contains in
    name: str          # field name
    value: Any         # literal (frozenset for `in`, (pattern, flags) for regex)
    kind: str          # literal kind: str | num | time | regex | mixed
    regex: Any = field(default=None, compare=False, repr=False)  # compiled by semantic pass
    pos: int = _pos()


@dataclass
class Range:
    """field in [lo .. hi]  (inclusive). Lowered to two comparisons by the optimizer."""
    name: str
    lo: Any
    hi: Any
    kind: str
    pos: int = _pos()


@dataclass
class And:
    items: list
    pos: int = _pos()


@dataclass
class Or:
    items: list
    pos: int = _pos()


@dataclass
class Not:
    expr: Any
    pos: int = _pos()


@dataclass
class Const:
    value: bool
    pos: int = _pos()


# --------------------------------------------------------------------- stages
@dataclass
class Where:
    expr: Any
    pos: int = _pos()


@dataclass
class Count:
    by: list
    pos: int = _pos()


@dataclass
class Sort:
    name: str
    desc: bool = False
    pos: int = _pos()


@dataclass
class Head:
    n: int
    pos: int = _pos()


@dataclass
class Fields:
    names: list
    pos: int = _pos()


@dataclass
class Top:
    """Sugar: `top N f` == `count by f | sort count desc | head N`."""
    n: int
    by: list
    pos: int = _pos()


@dataclass
class Query:
    filter: Any
    stages: list


# ------------------------------------------------------------------- printing
def lit(v, kind=None) -> str:
    if kind == "regex" or (isinstance(v, tuple) and len(v) == 2 and kind is None):
        pat, flags = v
        return f"/{pat}/{flags}"
    if isinstance(v, (set, frozenset)):
        return "[" + ", ".join(lit(x) for x in sorted(v, key=str)) + "]"
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, str):
        return repr(v)
    return str(v)


def fmt(e) -> str:
    """Render an expression back to query syntax (fully parenthesised)."""
    if isinstance(e, Search):
        return repr(e.text)
    if isinstance(e, Compare):
        return f"{e.name} {e.op} {lit(e.value, e.kind)}"
    if isinstance(e, Range):
        return f"{e.name} in [{lit(e.lo)} .. {lit(e.hi)}]"
    if isinstance(e, And):
        return "(" + " AND ".join(fmt(x) for x in e.items) + ")"
    if isinstance(e, Or):
        return "(" + " OR ".join(fmt(x) for x in e.items) + ")"
    if isinstance(e, Not):
        return f"NOT {fmt(e.expr)}"
    if isinstance(e, Const):
        return "TRUE" if e.value else "FALSE"
    return repr(e)


def fmt_stage(s) -> str:
    if isinstance(s, Where):
        return f"where {fmt(s.expr)}"
    if isinstance(s, Count):
        return "count" + (f" by {', '.join(s.by)}" if s.by else "")
    if isinstance(s, Sort):
        return f"sort {s.name} {'desc' if s.desc else 'asc'}"
    if isinstance(s, Head):
        return f"head {s.n}"
    if isinstance(s, Fields):
        return f"fields {', '.join(s.names)}"
    if isinstance(s, Top):
        return f"top {s.n} {', '.join(s.by)}"
    return repr(s)


def dump(node, prefix="", is_last=True, label=None) -> str:
    """Draw the AST as a tree with box-drawing characters."""
    lines = []
    branch = "" if label == "__root__" else ("└─ " if is_last else "├─ ")
    child_prefix = prefix + ("" if label == "__root__" else ("   " if is_last else "│  "))

    def head(text):
        tag = f"{label}: " if label and label != "__root__" else ""
        lines.append(f"{prefix}{branch}{tag}{text}")

    if isinstance(node, Query):
        head("Query")
        kids = []
        if node.filter is not None:
            kids.append(("filter", node.filter))
        for i, st in enumerate(node.stages):
            kids.append((f"stage {i + 1}", st))
        for i, (lbl, k) in enumerate(kids):
            lines.append(dump(k, child_prefix, i == len(kids) - 1, lbl))
    elif isinstance(node, (And, Or)):
        head(type(node).__name__)
        for i, k in enumerate(node.items):
            lines.append(dump(k, child_prefix, i == len(node.items) - 1))
    elif isinstance(node, Not):
        head("Not")
        lines.append(dump(node.expr, child_prefix, True))
    elif isinstance(node, Where):
        head("Where")
        lines.append(dump(node.expr, child_prefix, True))
    elif isinstance(node, Compare):
        head(f"Compare  {node.name} {node.op} {lit(node.value, node.kind)}")
    elif isinstance(node, Range):
        head(f"Range  {node.name} in [{lit(node.lo)} .. {lit(node.hi)}]")
    elif isinstance(node, Search):
        head(f"Search  {node.text!r}")
    elif isinstance(node, Const):
        head(f"Const  {node.value}")
    else:
        head(fmt_stage(node))
    return "\n".join(lines)