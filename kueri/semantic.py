"""Semantic analysis: name resolution, type checking, regex compilation, lowering.

The schema maps each field to a type (str | int | time) and comes from the log
adapter (auth.log, Apache access log, raw). The analyzer threads the schema
through the pipeline because stages change it: after `count by src_ip` only
`src_ip` and `count` exist.

Runs in O(size of AST).
"""

from __future__ import annotations

import difflib
import re

from .errors import SemanticError
from .nodes import (And, Compare, Const, Count, Fields, Head, Not, Or, Query,
                    Range, Search, Sort, Top, Where)

ORDER_OPS = {"<", "<=", ">", ">="}
KIND_FOR_TYPE = {"int": "num", "time": "time", "str": "str"}
KIND_NAME = {"num": "a number", "time": "a time", "str": "text", "regex": "a regex", "mixed": "mixed values"}


class Analyzer:
    def __init__(self, schema: dict[str, str]):
        self.schema = dict(schema)

    def analyze(self, q: Query):
        schema = dict(self.schema)
        if q.filter is not None:
            q.filter = self.expr(q.filter, schema)
        stages = []
        for st in q.stages:
            # lowering of syntactic sugar
            lowered = ([Count(st.by, pos=st.pos), Sort("count", True, pos=st.pos), Head(st.n, pos=st.pos)]
                       if isinstance(st, Top) else [st])
            for s in lowered:
                schema = self.stage(s, schema)
                stages.append(s)
        q.stages = stages
        return q, schema

    # ------------------------------------------------------------ helpers
    def field_type(self, name, schema, pos):
        if name in schema:
            return schema[name]
        visible = [k for k in schema if not k.startswith("_")]
        close = difflib.get_close_matches(name, visible, n=1)
        hint = f" — did you mean '{close[0]}'?" if close else ""
        raise SemanticError(f"unknown field '{name}'{hint}  (available: {', '.join(visible)})", pos, len(name))

    # -------------------------------------------------------- expressions
    def expr(self, e, schema):
        if isinstance(e, (And, Or)):
            e.items = [self.expr(x, schema) for x in e.items]
            return e
        if isinstance(e, Not):
            e.expr = self.expr(e.expr, schema)
            return e
        if isinstance(e, Search):
            if "_raw" not in schema:
                raise SemanticError("full-text search is only possible before count/fields stages", e.pos,
                                    len(e.text))
            return e
        if isinstance(e, Const):
            return e
        if isinstance(e, Range):
            t = self.field_type(e.name, schema, e.pos)
            if t not in ("int", "time"):
                raise SemanticError(f"range needs a numeric or time field, '{e.name}' is text", e.pos, len(e.name))
            if e.kind != KIND_FOR_TYPE[t]:
                raise SemanticError(f"field '{e.name}' is {t} but the range bounds are {KIND_NAME[e.kind]}",
                                    e.pos, len(e.name))
            if e.lo > e.hi:
                raise SemanticError("empty range: lower bound is greater than upper bound", e.pos, len(e.name))
            return e
        if isinstance(e, Compare):
            return self.compare(e, schema)
        raise TypeError(f"unknown node {e!r}")

    def compare(self, e: Compare, schema):
        t = self.field_type(e.name, schema, e.pos)
        op, n = e.op, len(e.name)

        if op in ("~", "!~"):
            if t != "str":
                raise SemanticError(f"regex match needs a text field, '{e.name}' is {t}", e.pos, n)
            if e.kind == "regex":
                pattern, flags = e.value
            elif e.kind == "str":
                pattern, flags = e.value, ""
            else:
                raise SemanticError("right side of ~ must be a /regex/ or a string", e.pos, n)
            try:
                e.regex = re.compile(pattern, re.IGNORECASE if "i" in flags else 0)
            except re.error as ex:
                raise SemanticError(f"invalid regular expression /{pattern}/: {ex.msg}", e.pos, n) from None
            e.value, e.kind = (pattern, flags), "regex"
            return e

        if e.kind == "regex":
            raise SemanticError(f"a /regex/ can only be used with ~ or !~ (got '{op}')", e.pos, n)
        if op == "contains":
            if t != "str" or e.kind != "str":
                raise SemanticError("'contains' needs a text field and a text value", e.pos, n)
            return e
        if op in ORDER_OPS and t == "str":
            raise SemanticError(f"'{op}' needs a numeric or time field, '{e.name}' is text", e.pos, n)
        if e.kind == "mixed":
            raise SemanticError("all values in an 'in [...]' list must have the same type", e.pos, n)

        want = KIND_FOR_TYPE[t]
        if e.kind != want:
            if t == "str" and e.kind == "num":  # e.g. user = 1001  -> compare as text
                e.value = [str(v) for v in e.value] if op == "in" else str(e.value)
                e.kind = "str"
            else:
                raise SemanticError(f"type mismatch: field '{e.name}' is {t} but the value is {KIND_NAME[e.kind]}",
                                    e.pos, n)
        if op == "in":
            e.value = frozenset(e.value)
        return e

    # ------------------------------------------------------------- stages
    def stage(self, s, schema):
        if isinstance(s, Where):
            s.expr = self.expr(s.expr, schema)
            return schema
        if isinstance(s, Count):
            for b in s.by:
                self.field_type(b, schema, s.pos)
            out = {b: schema[b] for b in s.by}
            out["count"] = "int"
            return out
        if isinstance(s, Sort):
            self.field_type(s.name, schema, s.pos)
            return schema
        if isinstance(s, Head):
            return schema
        if isinstance(s, Fields):
            for name in s.names:
                self.field_type(name, schema, s.pos)
            return {name: schema[name] for name in s.names}
        raise TypeError(f"unknown stage {s!r}")