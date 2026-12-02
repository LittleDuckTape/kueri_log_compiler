"""Machine-independent optimisation of filter expressions (AST -> AST).

Passes, in order:
  1. lower     Range -> (f >= lo AND f <= hi);  `f in [x]` -> `f = x`
  2. simplify  flatten nested AND/OR, remove duplicates, fold constants,
               NOT NOT x -> x,  NOT (f = v) -> f != v,  NOT (f ~ r) -> f !~ r,
               detect contradictions (f = 1 AND f = 2  -> FALSE),
               merge equalities  (f = 1 OR f = 2 OR f = 3 -> f in {1,2,3})
  3. reorder   sort AND/OR operands by estimated cost so cheap tests run first
               and short-circuit evaluation skips the expensive ones (regex).

Missing-field semantics make the NOT rewrites sound: a positive test (=, ~, <, ...)
on a missing field is false, a negative test (!=, !~) is true. So NOT(f = v) and
f != v agree on every record. Ordering tests are *not* inverted because
NOT(f < 5) is true for a missing field while f >= 5 is false.

Every pass is a single traversal: O(size of AST), except duplicate removal which
is O(k^2) in the number of operands of one AND/OR (k is tiny in practice).
"""

from __future__ import annotations

from dataclasses import replace

from .nodes import And, Compare, Const, Not, Or, Range, Search

INVERT = {"=": "!=", "!=": "=", "~": "!~", "!~": "~"}
COST = {"=": 1, "!=": 1, "<": 1, "<=": 1, ">": 1, ">=": 1, "in": 2, "contains": 3, "~": 10, "!~": 10}
SEARCH_COST = 4


def optimize(e):
    if e is None:
        return None
    return reorder(simplify(lower(e)))


# ----------------------------------------------------------------- 1. lower
def lower(e):
    if isinstance(e, Range):
        return And([Compare(">=", e.name, e.lo, e.kind, pos=e.pos),
                    Compare("<=", e.name, e.hi, e.kind, pos=e.pos)], pos=e.pos)
    if isinstance(e, (And, Or)):
        return type(e)([lower(x) for x in e.items], pos=e.pos)
    if isinstance(e, Not):
        return Not(lower(e.expr), pos=e.pos)
    if isinstance(e, Compare) and e.op == "in" and len(e.value) == 1:
        return replace(e, op="=", value=next(iter(e.value)))
    return e


# -------------------------------------------------------------- 2. simplify
def simplify(e):
    if isinstance(e, Not):
        inner = simplify(e.expr)
        if isinstance(inner, Not):
            return inner.expr
        if isinstance(inner, Const):
            return Const(not inner.value, pos=e.pos)
        if isinstance(inner, Compare) and inner.op in INVERT:
            return replace(inner, op=INVERT[inner.op])
        return Not(inner, pos=e.pos)

    if isinstance(e, (And, Or)):
        cls = type(e)
        is_and = cls is And
        flat = []
        for x in e.items:
            x = simplify(x)
            flat.extend(x.items if isinstance(x, cls) else [x])
        out = []
        for x in flat:
            if isinstance(x, Const):
                if x.value != is_and:     # AND ... FALSE  /  OR ... TRUE
                    return Const(x.value, pos=e.pos)
                continue                  # identity element: drop it
            if x not in out:              # structural duplicate
                out.append(x)
        if is_and:
            if _contradicts(out):
                return Const(False, pos=e.pos)
        else:
            out = _merge_equalities(out)
        if not out:
            return Const(is_and, pos=e.pos)
        if len(out) == 1:
            return out[0]
        return cls(out, pos=e.pos)
    return e


def _contradicts(items) -> bool:
    """f = a AND f = b (a != b), or f = a AND f in S (a not in S)."""
    eq, sets = {}, {}
    for x in items:
        if isinstance(x, Compare) and x.op == "=":
            if x.name in eq and eq[x.name] != x.value:
                return True
            eq[x.name] = x.value
        elif isinstance(x, Compare) and x.op == "in":
            sets[x.name] = sets[x.name] & x.value if x.name in sets else x.value
            if not sets[x.name]:
                return True
    return any(name in sets and v not in sets[name] for name, v in eq.items())


def _merge_equalities(items):
    """Inside an OR: f = 1, f = 2, f in {3} -> f in {1, 2, 3} (one hash lookup)."""
    groups = {}
    for x in items:
        if isinstance(x, Compare) and x.op in ("=", "in"):
            groups.setdefault((x.name, x.kind), []).append(x)
    out, done = [], set()
    for x in items:
        key = (x.name, x.kind) if isinstance(x, Compare) and x.op in ("=", "in") else None
        if key is None or len(groups[key]) < 2:
            out.append(x)
        elif key not in done:
            done.add(key)
            values = set()
            for c in groups[key]:
                values |= c.value if c.op == "in" else {c.value}
            out.append(Compare("in", x.name, frozenset(values), x.kind, pos=x.pos))
    return out


# --------------------------------------------------------------- 3. reorder
def cost(e) -> int:
    if isinstance(e, Compare):
        return COST[e.op]
    if isinstance(e, Search):
        return SEARCH_COST
    if isinstance(e, Not):
        return cost(e.expr)
    if isinstance(e, (And, Or)):
        return sum(cost(x) for x in e.items)
    return 0


def reorder(e):
    if isinstance(e, (And, Or)):
        return type(e)(sorted((reorder(x) for x in e.items), key=cost), pos=e.pos)  # stable sort
    if isinstance(e, Not):
        return Not(reorder(e.expr), pos=e.pos)
    return e