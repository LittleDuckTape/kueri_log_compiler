"""Syntax analysis: tokens -> AST.

Algorithm: top-down, predictive (LL(1)) recursive descent for the pipeline
structure, with a Pratt parser (top-down operator precedence) for boolean
expressions. One token of lookahead decides every production, so parsing is
O(n) in the number of tokens. Recursion depth is bounded by the nesting depth
of parentheses / NOTs in the query.

Grammar (EBNF)
--------------
    query      = [ expr ] { "|" stage } EOF ;
    stage      = "where" expr
               | "count" [ "by" ident { "," ident } ]
               | "sort" ident [ "asc" | "desc" ]
               | ( "head" | "limit" ) NUMBER
               | "fields" ident { "," ident }
               | "top" NUMBER ident { "," ident } ;
    expr       = or_expr ;
    or_expr    = and_expr { "OR" and_expr } ;
    and_expr   = not_expr { [ "AND" ] not_expr } ;      (* juxtaposition = AND *)
    not_expr   = "NOT" not_expr | primary ;
    primary    = "(" expr ")" | comparison | STRING | REGEX | IDENT | NUMBER ;
    comparison = IDENT cmp_op literal
               | IDENT "in" "[" literal ( ".." literal | { "," literal } ) "]" ;
    cmp_op     = "=" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "~" | "!~" | "contains" ;
    literal    = STRING | NUMBER | TIME | REGEX | IDENT ;

Binding powers (Pratt):  OR = 1  <  AND = 2  <  NOT = 3   (left-associative)
"""

from __future__ import annotations

import difflib
from datetime import timedelta

from .errors import ParseError
from .lexer import T, Token, describe, tokenize
from .nodes import (And, Compare, Count, Fields, Head, Not, Or, Query, Range,
                    Search, Sort, Top, Where)

CMP_OPS = {
    T.EQ: "=", T.NE: "!=", T.LT: "<", T.LE: "<=", T.GT: ">", T.GE: ">=",
    T.MATCH: "~", T.NMATCH: "!~", T.CONTAINS: "contains", T.IN: "in",
}
BP_OR, BP_AND, BP_NOT = 1, 2, 3
# tokens that can begin a primary -> two primaries side by side mean AND
STARTS_PRIMARY = {T.IDENT, T.STRING, T.REGEX, T.LPAREN, T.NOT, T.NUMBER}
LITERAL_KIND = {T.STRING: "str", T.IDENT: "str", T.NUMBER: "num", T.TIME: "time", T.REGEX: "regex"}
STAGES = ["where", "count", "sort", "head", "limit", "fields", "top"]


class Parser:
    def __init__(self, tokens: list[Token]):
        self.toks = tokens
        self.k = 0

    # ------------------------------------------------------------ helpers
    def peek(self, ahead=0) -> Token:
        return self.toks[min(self.k + ahead, len(self.toks) - 1)]

    def advance(self) -> Token:
        tok = self.toks[self.k]
        if tok.type is not T.EOF:
            self.k += 1
        return tok

    def expect(self, ttype: T, what: str) -> Token:
        tok = self.peek()
        if tok.type is not ttype:
            raise ParseError(f"expected {what} but found {describe(tok)}", tok.pos, len(tok.text))
        return self.advance()

    def is_word(self, word: str) -> bool:
        t = self.peek()
        return t.type is T.IDENT and t.value.lower() == word

    # -------------------------------------------------------------- query
    def parse_query(self) -> Query:
        filt = None
        if self.peek().type not in (T.PIPE, T.EOF):
            filt = self.parse_expr(0)
        stages = []
        while self.peek().type is T.PIPE:
            self.advance()
            stages.append(self.parse_stage())
        tok = self.peek()
        if tok.type is not T.EOF:
            raise ParseError(f"unexpected {describe(tok)}", tok.pos, len(tok.text))
        return Query(filt, stages)

    # ---------------------------------------------------- Pratt expressions
    def parse_expr(self, min_bp: int):
        left = self.parse_prefix()
        while True:
            tok = self.peek()
            if tok.type is T.OR:
                bp, explicit, cls = BP_OR, True, Or
            elif tok.type is T.AND:
                bp, explicit, cls = BP_AND, True, And
            elif tok.type in STARTS_PRIMARY:
                bp, explicit, cls = BP_AND, False, And  # implicit AND
            else:
                break
            if bp <= min_bp:  # left-associative: equal power stops here
                break
            if explicit:
                self.advance()
            right = self.parse_expr(bp)
            left = cls([left, right], pos=getattr(left, "pos", -1))
        return left

    def parse_prefix(self):
        tok = self.advance()
        if tok.type is T.NOT:
            return Not(self.parse_expr(BP_NOT), pos=tok.pos)
        if tok.type is T.LPAREN:
            e = self.parse_expr(0)
            self.expect(T.RPAREN, "')'")
            return e
        if tok.type is T.STRING:
            return Search(tok.value, pos=tok.pos)
        if tok.type is T.NUMBER:
            return Search(tok.text, pos=tok.pos)
        if tok.type is T.REGEX:
            return Compare("~", "_raw", tok.value, "regex", pos=tok.pos)
        if tok.type is T.IDENT:
            if self.peek().type in CMP_OPS:
                return self.parse_comparison(tok)
            return Search(tok.value, pos=tok.pos)  # bare word
        raise ParseError(f"expected a search term, comparison or '(' but found {describe(tok)}",
                         tok.pos, len(tok.text))

    def parse_comparison(self, name_tok: Token):
        op_tok = self.advance()
        op = CMP_OPS[op_tok.type]
        name, pos = name_tok.value, name_tok.pos

        if op == "in":
            self.expect(T.LBRACK, "'[' after 'in'")
            first = self.parse_literal()
            if self.peek().type is T.DOTDOT:  # range: field in [lo .. hi]
                self.advance()
                last = self.parse_literal()
                self.expect(T.RBRACK, "']'")
                if first[1] != last[1]:
                    raise ParseError("range bounds must have the same type", pos, len(name))
                hi = last[0]
                # a date-only upper bound means "until the end of that day"
                if last[1] == "time" and len(last[2]) == 10:
                    hi = hi + timedelta(days=1, microseconds=-1)
                return Range(name, first[0], hi, first[1], pos=pos)
            items = [first]
            while self.peek().type is T.COMMA:
                self.advance()
                items.append(self.parse_literal())
            self.expect(T.RBRACK, "',' or ']'")
            kinds = {k for _, k, _ in items}
            kind = kinds.pop() if len(kinds) == 1 else "mixed"
            return Compare("in", name, [v for v, _, _ in items], kind, pos=pos)

        value, kind, _ = self.parse_literal()
        return Compare(op, name, value, kind, pos=pos)

    def parse_literal(self):
        tok = self.peek()
        kind = LITERAL_KIND.get(tok.type)
        if kind is None:
            raise ParseError(f"expected a value but found {describe(tok)}", tok.pos, len(tok.text))
        self.advance()
        return tok.value, kind, tok.text

    # ------------------------------------------------------------- stages
    def ident_list(self, what: str) -> list[str]:
        names = [self.expect(T.IDENT, what).value]
        while self.peek().type is T.COMMA:
            self.advance()
            names.append(self.expect(T.IDENT, what).value)
        return names

    def positive_int(self, what: str) -> int:
        tok = self.expect(T.NUMBER, what)
        if not isinstance(tok.value, int) or tok.value <= 0:
            raise ParseError(f"{what} must be a positive whole number", tok.pos, len(tok.text))
        return tok.value

    def parse_stage(self):
        tok = self.peek()
        if tok.type is not T.IDENT:
            raise ParseError(f"expected a pipeline stage ({', '.join(STAGES)}) but found {describe(tok)}",
                             tok.pos, len(tok.text))
        self.advance()
        word = tok.value.lower()
        if word == "where":
            return Where(self.parse_expr(0), pos=tok.pos)
        if word == "count":
            by = []
            if self.is_word("by"):
                self.advance()
                by = self.ident_list("a field name")
            return Count(by, pos=tok.pos)
        if word == "sort":
            name = self.expect(T.IDENT, "a field name to sort by").value
            desc = False
            if self.is_word("desc") or self.is_word("asc"):
                desc = self.advance().value.lower() == "desc"
            return Sort(name, desc, pos=tok.pos)
        if word in ("head", "limit"):
            return Head(self.positive_int("row count"), pos=tok.pos)
        if word == "fields":
            return Fields(self.ident_list("a field name"), pos=tok.pos)
        if word == "top":
            n = self.positive_int("row count")
            return Top(n, self.ident_list("a field name"), pos=tok.pos)
        close = difflib.get_close_matches(word, STAGES, n=1)
        hint = f" — did you mean '{close[0]}'?" if close else f" (expected one of: {', '.join(STAGES)})"
        raise ParseError(f"unknown stage '{tok.value}'{hint}", tok.pos, len(tok.text))


def parse(src: str) -> Query:
    return Parser(tokenize(src)).parse_query()