"""Code generation (AST -> bytecode) and the bytecode virtual machine.

Target: a small stack machine. Every leaf of a filter is "test field against a
constant", so leaves compile to one *superinstruction* (TEST_EQ field, k ...)
that pushes a boolean. AND / OR compile to conditional jumps, which gives
short-circuit evaluation for free:

    a AND b AND c          0  <a>
                           1  JUMP_IF_FALSE_OR_POP -> 5
                           2  <b>
                           3  JUMP_IF_FALSE_OR_POP -> 5
                           4  <c>
                           5  (end)            result = top of stack

Code generation is one post-order traversal plus back-patching of jump targets:
O(size of AST). Running a program on one record is O(len(code)) in the worst
case; short-circuiting usually executes far fewer instructions.
"""

from __future__ import annotations

from dataclasses import dataclass

from .nodes import And, Compare, Const, Not, Or, Search, lit

# opcodes (plain ints keep the VM dispatch cheap)
(TEST_EQ, TEST_NE, TEST_LT, TEST_LE, TEST_GT, TEST_GE, TEST_RE, TEST_NRE,
 TEST_IN, TEST_CONTAINS, SEARCH, PUSH, NOT, JUMP_IF_FALSE_OR_POP, JUMP_IF_TRUE_OR_POP) = range(15)

OPNAMES = ["TEST_EQ", "TEST_NE", "TEST_LT", "TEST_LE", "TEST_GT", "TEST_GE", "TEST_RE", "TEST_NRE",
           "TEST_IN", "TEST_CONTAINS", "SEARCH", "PUSH", "NOT", "JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"]
TEST_FOR = {"=": TEST_EQ, "!=": TEST_NE, "<": TEST_LT, "<=": TEST_LE, ">": TEST_GT, ">=": TEST_GE,
            "~": TEST_RE, "!~": TEST_NRE, "in": TEST_IN, "contains": TEST_CONTAINS}


@dataclass
class Program:
    code: list    # list of (opcode, a, b)
    consts: list  # constant pool

    def disassemble(self) -> str:
        rows = []
        for pc, (op, a, b) in enumerate(self.code):
            name = OPNAMES[op]
            if op in (JUMP_IF_FALSE_OR_POP, JUMP_IF_TRUE_OR_POP):
                arg = f"-> {a}"
            elif op == SEARCH:
                arg = f"k{b} = {lit(self.consts[b])}"
            elif op == PUSH:
                arg = str(a)
            elif op == NOT:
                arg = ""
            else:
                k = self.consts[b]
                shown = f"/{k.pattern}/" if hasattr(k, "pattern") else lit(k)
                arg = f"{a}, k{b} = {shown}"
            rows.append(f"  {pc:>3}  {name:<22}{arg}")
        rows.append(f"  {len(self.code):>3}  (end)")
        return "\n".join(rows)


class CodeGen:
    def __init__(self):
        self.code: list[list] = []
        self.consts: list = []

    def const(self, v) -> int:
        self.consts.append(v)
        return len(self.consts) - 1

    def emit(self, op, a=None, b=None) -> int:
        self.code.append([op, a, b])
        return len(self.code) - 1

    def gen(self, e):
        if isinstance(e, Const):
            self.emit(PUSH, e.value)
        elif isinstance(e, Search):
            self.emit(SEARCH, None, self.const(e.text.lower()))
        elif isinstance(e, Compare):
            if e.op in ("~", "!~"):
                k = self.const(e.regex)
            elif e.op == "contains":
                k = self.const(e.value.lower())
            else:
                k = self.const(e.value)
            self.emit(TEST_FOR[e.op], e.name, k)
        elif isinstance(e, Not):
            self.gen(e.expr)
            self.emit(NOT)
        elif isinstance(e, (And, Or)):
            jump = JUMP_IF_FALSE_OR_POP if isinstance(e, And) else JUMP_IF_TRUE_OR_POP
            patches = []
            for i, x in enumerate(e.items):
                self.gen(x)
                if i < len(e.items) - 1:
                    patches.append(self.emit(jump))
            end = len(self.code)
            for p in patches:  # back-patch jump targets
                self.code[p][1] = end
        else:
            raise TypeError(f"cannot compile {e!r}")


def compile_expr(e) -> Program:
    g = CodeGen()
    g.gen(e)
    return Program([tuple(ins) for ins in g.code], g.consts)


# ------------------------------------------------------------------------ VM
def run(prog: Program, rec: dict) -> bool:
    code, k = prog.code, prog.consts
    stack = []
    push = stack.append
    pc, n = 0, len(code)
    while pc < n:
        op, a, b = code[pc]
        pc += 1
        if op <= TEST_GE:                       # =, !=, <, <=, >, >=
            v = rec.get(a)
            if v is None:
                push(op == TEST_NE)
            elif op == TEST_EQ:
                push(v == k[b])
            elif op == TEST_NE:
                push(v != k[b])
            elif op == TEST_LT:
                push(v < k[b])
            elif op == TEST_LE:
                push(v <= k[b])
            elif op == TEST_GT:
                push(v > k[b])
            else:
                push(v >= k[b])
        elif op == TEST_RE:
            v = rec.get(a)
            push(v is not None and k[b].search(v) is not None)
        elif op == TEST_NRE:
            v = rec.get(a)
            push(v is None or k[b].search(v) is None)
        elif op == TEST_IN:
            v = rec.get(a)
            push(v is not None and v in k[b])
        elif op == TEST_CONTAINS:
            v = rec.get(a)
            push(v is not None and k[b] in v.lower())
        elif op == SEARCH:
            low = rec.get("_lraw")
            if low is None:
                low = rec["_lraw"] = rec["_raw"].lower()  # lower-case once per record
            push(k[b] in low)
        elif op == JUMP_IF_FALSE_OR_POP:
            if stack[-1]:
                stack.pop()
            else:
                pc = a
        elif op == JUMP_IF_TRUE_OR_POP:
            if stack[-1]:
                pc = a
            else:
                stack.pop()
        elif op == NOT:
            stack[-1] = not stack[-1]
        else:  # PUSH
            push(a)
    return stack[-1]