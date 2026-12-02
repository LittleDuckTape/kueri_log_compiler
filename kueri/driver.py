"""Compiler driver: runs the phases in order and executes the resulting plan.

    source --lexer--> tokens --parser--> AST --semantic--> typed AST
           --optimizer--> optimised AST --codegen--> bytecode --VM--> results
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from itertools import islice

from . import codegen, interp
from .lexer import tokenize
from .nodes import Count, Fields, Head, Query, Sort, Where
from .optimizer import optimize
from .parser import Parser
from .semantic import Analyzer


@dataclass
class Plan:
    source: str
    tokens: list
    ast: Query                 # as parsed (before analysis), for display
    typed: Query               # after semantic analysis (+ sugar lowering)
    out_schema: dict
    filter_opt: object = None  # optimised filter expression
    filter_prog: codegen.Program | None = None
    stage_progs: list = field(default_factory=list)  # Program for each Where stage, else None
    optimized: bool = True


def compile_query(src: str, schema: dict, optimized: bool = True) -> Plan:
    tokens = tokenize(src)
    ast = Parser(tokens).parse_query()
    shown = copy.deepcopy(ast)
    typed, out_schema = Analyzer(schema).analyze(ast)
    plan = Plan(src, tokens, shown, typed, out_schema, optimized=optimized)

    if typed.filter is not None:
        expr = optimize(typed.filter) if optimized else _lower_only(typed.filter)
        plan.filter_opt = expr
        plan.filter_prog = codegen.compile_expr(expr)
    for st in typed.stages:
        if isinstance(st, Where):
            expr = optimize(st.expr) if optimized else _lower_only(st.expr)
            plan.stage_progs.append(codegen.compile_expr(expr))
        else:
            plan.stage_progs.append(None)
    return plan


def _lower_only(e):
    from .optimizer import lower
    return lower(e)


def _predicate(prog, expr, engine):
    if engine == "tree":
        return lambda r: interp.evaluate(expr, r)
    return lambda r: codegen.run(prog, r)


def execute(plan: Plan, records, engine: str = "vm"):
    """Lazily run the plan over an iterable of records. engine: 'vm' or 'tree'."""
    it = iter(records)
    if plan.typed.filter is not None:
        pred = _predicate(plan.filter_prog, plan.typed.filter, engine)
        it = filter(pred, it)
    for st, prog in zip(plan.typed.stages, plan.stage_progs):
        if isinstance(st, Where):
            it = filter(_predicate(prog, st.expr, engine), it)
        elif isinstance(st, Count):
            it = iter(_count(it, st.by))
        elif isinstance(st, Sort):
            it = iter(_sort(it, st.name, st.desc))
        elif isinstance(st, Head):
            it = islice(it, st.n)  # streaming: stops reading input early
        elif isinstance(st, Fields):
            names = st.names
            it = ({n: r.get(n) for n in names} for r in it)
    return it


def _count(records, by):
    """Hash aggregation: O(N) time, O(G) memory for G groups."""
    if not by:
        return [{"count": sum(1 for _ in records)}]
    groups = {}
    for r in records:
        key = tuple(r.get(b) for b in by)
        if None in key:
            continue
        groups[key] = groups.get(key, 0) + 1
    return [dict(zip(by, key), count=c) for key, c in groups.items()]


def _sort(records, name, desc):
    rows = list(records)
    present = [r for r in rows if r.get(name) is not None]
    missing = [r for r in rows if r.get(name) is None]
    present.sort(key=lambda r: r[name], reverse=desc)  # Timsort, O(N log N), stable
    return present + missing


def is_tabular(plan: Plan) -> bool:
    return any(isinstance(s, (Count, Fields)) for s in plan.typed.stages)