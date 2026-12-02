"""Baseline: a naive tree-walking interpreter over the *unoptimised* AST.

Used (1) as the comparison point in benchmarks and (2) as an oracle in
differential tests: the compiled + optimised program must accept exactly the
same records as this interpreter.
"""

from __future__ import annotations

from .nodes import And, Compare, Const, Not, Or, Range, Search


def evaluate(e, rec: dict) -> bool:
    if isinstance(e, And):
        for x in e.items:
            if not evaluate(x, rec):
                return False
        return True
    if isinstance(e, Or):
        for x in e.items:
            if evaluate(x, rec):
                return True
        return False
    if isinstance(e, Not):
        return not evaluate(e.expr, rec)
    if isinstance(e, Const):
        return e.value
    if isinstance(e, Search):
        return e.text.lower() in rec["_raw"].lower()
    if isinstance(e, Range):
        v = rec.get(e.name)
        return v is not None and e.lo <= v <= e.hi
    if isinstance(e, Compare):
        v = rec.get(e.name)
        op = e.op
        if v is None:
            return op in ("!=", "!~")
        if op == "=":
            return v == e.value
        if op == "!=":
            return v != e.value
        if op == "<":
            return v < e.value
        if op == "<=":
            return v <= e.value
        if op == ">":
            return v > e.value
        if op == ">=":
            return v >= e.value
        if op == "~":
            return e.regex.search(v) is not None
        if op == "!~":
            return e.regex.search(v) is None
        if op == "in":
            return v in e.value
        if op == "contains":
            return e.value.lower() in v.lower()
    raise TypeError(f"cannot evaluate {e!r}")