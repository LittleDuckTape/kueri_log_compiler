# Kueri — a compiled query language for log forensics

Kueri is a small domain-specific language for searching server logs (SSH `auth.log`,
Apache/Nginx access logs, or any text file). Queries go through a full compiler
pipeline — lexer, parser, semantic analysis, optimiser, code generator — and run on
a bytecode virtual machine.

Final project for **Compilation Techniques (COMP6062001)**, BINUS University.

```text
$ python -m kueri 'event = failed_password | top 5 src_ip' samples/auth.log
src_ip          count
--------------  -----
203.0.113.77    691
192.0.2.32      45
...
```

## Quick start

Requires Python 3.10+ and no third-party packages (pytest only for tests).

```bash
# 1. generate sample logs (a week of activity with a planted brute-force attack)
python tools/gen_logs.py auth   --lines 50000 -o samples/auth.log
python tools/gen_logs.py apache --lines 50000 -o samples/access.log

# 2. query them
python -m kueri 'event = failed_password | top 5 src_ip' samples/auth.log
python -m kueri 'src_ip = 203.0.113.77 AND (event = accepted OR event = sudo)' samples/auth.log
python -m kueri 'path ~ /union|select|sleep/i | count by src_ip' samples/access.log

# 3. look inside the compiler
python -m kueri --explain 'NOT NOT (status = 404 OR status = 403) AND path ~ /wp-login/' samples/access.log

# 4. tests and benchmark
python -m pytest -q
python tools/bench.py --sizes 10000 100000 300000
```

CLI flags: `--tokens`, `--ast`, `--bytecode`, `--explain` (all phases), `--engine vm|tree`,
`--no-opt`, `--stats`, `-f auto|auth|apache|raw`.

## The language

```text
failed root                               # bare words: full-text search (implicit AND)
"invalid user"                            # quoted phrase
/Failed password for (root|admin)/i       # regex on the whole line
event = failed_password AND port > 50000  # typed field comparisons
user in [root, admin, backup]             # set membership
time in [2026-11-28 .. 2026-11-29]        # inclusive range (dates cover the whole day)
path ~ /\.env|wp-login/  ·  msg contains "session"  ·  NOT ...  ·  ( ... )
... | where count > 20 | count by src_ip | sort count desc | head 10 | fields user, src_ip
... | top 10 src_ip                       # sugar for count by + sort desc + head
```

### Grammar (EBNF)

```ebnf
query      = [ expr ] { "|" stage } EOF ;
stage      = "where" expr | "count" [ "by" idents ] | "sort" IDENT [ "asc" | "desc" ]
           | ("head" | "limit") NUMBER | "fields" idents | "top" NUMBER idents ;
expr       = or_expr ;
or_expr    = and_expr { "OR" and_expr } ;
and_expr   = not_expr { [ "AND" ] not_expr } ;
not_expr   = "NOT" not_expr | primary ;
primary    = "(" expr ")" | comparison | STRING | REGEX | IDENT | NUMBER ;
comparison = IDENT cmp_op literal
           | IDENT "in" "[" literal ( ".." literal | { "," literal } ) "]" ;
cmp_op     = "=" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "~" | "!~" | "contains" ;
literal    = STRING | NUMBER | TIME | REGEX | IDENT ;
```

## Compiler architecture

| Phase | File | Algorithm | Complexity |
|---|---|---|---|
| Lexer | `kueri/lexer.py` | hand-written direct-coded DFA, maximal munch | O(n) |
| Parser | `kueri/parser.py` | LL(1) recursive descent + Pratt (operator precedence) | O(n) |
| Semantic | `kueri/semantic.py` | schema-driven type checking, regex compilation, sugar lowering | O(AST) |
| Optimiser | `kueri/optimizer.py` | lowering, flattening, constant folding, NOT-pushing, contradiction detection, OR→set merge, cost-based reordering | O(AST) |
| Code gen | `kueri/codegen.py` | post-order traversal + jump back-patching → stack bytecode | O(AST) |
| VM | `kueri/codegen.py` | stack machine with field-test superinstructions, short-circuit jumps | O(code) per record |
| Aggregation | `kueri/driver.py` | hash aggregation O(N), Timsort O(N log N), streaming `head` | |
| Adapters | `kueri/adapters.py` | auth.log / Apache combined / raw parsers | O(line) |
| Baseline | `kueri/interp.py` | naive tree-walking interpreter (benchmark + test oracle) | |

## Status (milestone 1)

Done: full pipeline end to end, error messages with caret and "did you mean",
3 log formats, synthetic data generator, 65 unit + differential tests, benchmark.

Next: regex → NFA → DFA engine of our own (replace Python `re`), lazy field
extraction to cut log-parsing cost, real datasets (LogHub OpenSSH / Apache),
more stages (`sessionize`, `timeline`), selectivity-based optimiser.

## Credits

Python standard library only (`re` is used for log adapters and, for now, regex
literals). The initial prototype was scaffolded with AI assistance (Claude); see
the Generative AI declaration in the report.