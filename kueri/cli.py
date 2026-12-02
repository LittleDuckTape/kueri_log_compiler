"""Command-line interface.

    python -m kueri 'event = failed_password | top 5 src_ip' samples/auth.log
    python -m kueri --explain 'status >= 400 AND path ~ /wp-login/' samples/access.log
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime

from .adapters import FORMATS, open_records
from .driver import compile_query, execute, is_tabular
from .errors import KueriError
from .nodes import dump, fmt, fmt_stage


def _cell(v) -> str:
    if v is None:
        return "-"
    if isinstance(v, datetime):
        return v.isoformat(sep=" ")
    s = str(v)
    return s if len(s) <= 60 else s[:57] + "..."


def print_table(rows, columns, out):
    if not rows:
        out.write("(no results)\n")
        return
    cells = [[_cell(r.get(c)) for c in columns] for r in rows]
    widths = [max(len(c), *(len(row[i]) for row in cells)) for i, c in enumerate(columns)]
    out.write("  ".join(c.ljust(w) for c, w in zip(columns, widths)).rstrip() + "\n")
    out.write("  ".join("-" * w for w in widths) + "\n")
    for row in cells:
        out.write("  ".join(v.ljust(w) for v, w in zip(row, widths)).rstrip() + "\n")


def explain(plan, out, show_tokens, show_ast, show_code):
    if show_tokens:
        out.write("== 1. tokens (lexer) ==\n")
        out.write("  " + " ".join(repr(t) for t in plan.tokens) + "\n\n")
    if show_ast:
        out.write("== 2. syntax tree (parser) ==\n")
        out.write(dump(plan.ast, label="__root__") + "\n\n")
    if show_code:
        if plan.typed.filter is not None:
            out.write("== 3. filter after semantic analysis ==\n")
            out.write("  " + fmt(plan.typed.filter) + "\n\n")
            out.write(f"== 4. filter after optimisation{'' if plan.optimized else ' (disabled)'} ==\n")
            out.write("  " + fmt(plan.filter_opt) + "\n\n")
            out.write("== 5. bytecode (code generator) ==\n")
            out.write(plan.filter_prog.disassemble() + "\n\n")
        if plan.typed.stages:
            out.write("== pipeline ==\n")
            for i, (st, prog) in enumerate(zip(plan.typed.stages, plan.stage_progs), 1):
                out.write(f"  stage {i}: {fmt_stage(st)}\n")
                if prog is not None:
                    out.write(prog.disassemble() + "\n")
            out.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="kueri", description="Kueri: a compiled query language for log files")
    ap.add_argument("query", help="the query, e.g. 'event = failed_password | top 10 src_ip'")
    ap.add_argument("files", nargs="*", help="log files (.gz ok)")
    ap.add_argument("-f", "--format", default="auto", choices=["auto", *FORMATS], help="log format")
    ap.add_argument("--year", type=int, default=2026, help="year for syslog timestamps (they have none)")
    ap.add_argument("--tokens", action="store_true", help="print the token stream")
    ap.add_argument("--ast", action="store_true", help="print the syntax tree")
    ap.add_argument("--bytecode", action="store_true", help="print optimised expression and bytecode")
    ap.add_argument("--explain", action="store_true", help="print every compiler phase")
    ap.add_argument("--engine", choices=["vm", "tree"], default="vm",
                    help="vm = compiled bytecode (default), tree = naive AST interpreter")
    ap.add_argument("--no-opt", action="store_true", help="disable the optimiser")
    ap.add_argument("--stats", action="store_true", help="print timing information")
    args = ap.parse_args(argv)
    out = sys.stdout

    try:
        if args.files:
            fmt_name, schema, records = open_records(args.files, args.format, args.year)
        else:
            fmt_name = args.format if args.format != "auto" else "auth"
            schema, records = FORMATS[fmt_name][0], iter(())
        t0 = time.perf_counter()
        plan = compile_query(args.query, schema, optimized=not args.no_opt)
        t_compile = time.perf_counter() - t0
    except KueriError as e:
        print(e.render(args.query), file=sys.stderr)
        return 2

    if args.explain or args.tokens or args.ast or args.bytecode:
        explain(plan, out, args.explain or args.tokens, args.explain or args.ast, args.explain or args.bytecode)
    if not args.files:
        if not (args.explain or args.tokens or args.ast or args.bytecode):
            print("no log files given (query compiled OK)", file=sys.stderr)
        return 0

    counter = {"n": 0}

    def counted(it):
        for r in it:
            counter["n"] += 1
            yield r

    t1 = time.perf_counter()
    results = list(execute(plan, counted(records), engine=args.engine))
    t_run = time.perf_counter() - t1

    if is_tabular(plan):
        print_table(results, [c for c in plan.out_schema if not c.startswith("_")], out)
    else:
        for r in results:
            out.write(r["_raw"] + "\n")
        if not results:
            out.write("(no results)\n")

    if args.stats:
        rate = counter["n"] / t_run if t_run else 0
        print(f"\n[{fmt_name}] {counter['n']:,} lines read, {len(results):,} results | "
              f"compile {t_compile * 1000:.2f} ms, run {t_run:.3f} s ({rate:,.0f} lines/s, engine={args.engine})",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())