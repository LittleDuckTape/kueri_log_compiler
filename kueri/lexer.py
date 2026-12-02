"""Lexical analysis: query text -> list of tokens.

Algorithm: a hand-written, *direct-coded* DFA scanner with maximal munch.
Instead of a transition table, each DFA state is a branch of code; the first
character of a lexeme picks the start transition and the scanner keeps
consuming while the next character keeps it in an accepting state.

    start --[A-Za-z_]--> IDENT  --[A-Za-z0-9_.-]*--> accept (keyword lookup)
    start --[0-9]------> INT    --'.'digit--> FLOAT --'.'digit.'.'digit--> IPv4
                         INT(4 digits) --'-'digit--> TIME  (ISO-8601 literal)
    start --["']-------> STRING --any but quote/escape--> ... --quote--> accept
    start --'/'--------> REGEX  --any but '/' (\\/ escapes)--> '/' [i]? accept
    start --[=!<>~.]---> one- or two-character operator (longest match wins)

Every character is examined a constant number of times, so lexing a query of
length n is O(n) time and O(n) space for the token list.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum, auto

from .errors import LexError


class T(Enum):
    IDENT = auto()
    STRING = auto()
    NUMBER = auto()
    REGEX = auto()
    TIME = auto()
    # hard keywords
    AND = auto()
    OR = auto()
    NOT = auto()
    IN = auto()
    CONTAINS = auto()
    # operators / punctuation
    EQ = auto()
    NE = auto()
    LT = auto()
    LE = auto()
    GT = auto()
    GE = auto()
    MATCH = auto()
    NMATCH = auto()
    LPAREN = auto()
    RPAREN = auto()
    LBRACK = auto()
    RBRACK = auto()
    COMMA = auto()
    PIPE = auto()
    DOTDOT = auto()
    EOF = auto()


KEYWORDS = {
    "and": T.AND,
    "or": T.OR,
    "not": T.NOT,
    "in": T.IN,
    "contains": T.CONTAINS,
}

TWO_CHAR = {"==": T.EQ, "!=": T.NE, "<=": T.LE, ">=": T.GE, "!~": T.NMATCH, "..": T.DOTDOT}
ONE_CHAR = {
    "=": T.EQ, "<": T.LT, ">": T.GT, "~": T.MATCH,
    "(": T.LPAREN, ")": T.RPAREN, "[": T.LBRACK, "]": T.RBRACK,
    ",": T.COMMA, "|": T.PIPE,
}

_IDENT_START = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_IDENT_CONT = _IDENT_START | set("0123456789-.")
_DIGITS = set("0123456789")
_STRING_ESCAPES = {"n": "\n", "t": "\t", "\\": "\\", '"': '"', "'": "'"}


@dataclass(frozen=True)
class Token:
    type: T
    value: object
    pos: int
    text: str

    def __repr__(self):
        return f"{self.type.name}({self.text!r})@{self.pos}"


def describe(tok: Token) -> str:
    """Human-readable token description for error messages."""
    if tok.type is T.EOF:
        return "end of query"
    return f"'{tok.text}'"


class Lexer:
    def __init__(self, src: str):
        self.src = src
        self.i = 0
        self.n = len(src)

    def tokens(self) -> list[Token]:
        out = []
        while True:
            tok = self.next_token()
            out.append(tok)
            if tok.type is T.EOF:
                return out

    # ------------------------------------------------------------------ DFA
    def next_token(self) -> Token:
        s, n = self.src, self.n
        while self.i < n and s[self.i].isspace():
            self.i += 1
        if self.i >= n:
            return Token(T.EOF, None, self.i, "")

        start = self.i
        c = s[start]
        if c in _IDENT_START:
            return self._ident(start)
        if c in _DIGITS:
            return self._number(start)
        if c in "\"'":
            return self._string(start, c)
        if c == "/":
            return self._regex(start)
        two = s[start:start + 2]
        if two in TWO_CHAR:  # maximal munch: prefer the 2-char operator
            self.i += 2
            return Token(TWO_CHAR[two], None, start, two)
        if c in ONE_CHAR:
            self.i += 1
            return Token(ONE_CHAR[c], None, start, c)
        raise LexError(f"unexpected character {c!r}", start)

    def _ident(self, start: int) -> Token:
        s, j = self.src, start + 1
        while j < self.n and s[j] in _IDENT_CONT:
            # stop before '..' so `a..b` still lexes as a range
            if s[j] == "." and s.startswith("..", j):
                break
            j += 1
        self.i = j
        text = s[start:j]
        kw = KEYWORDS.get(text.lower())
        if kw is not None:
            return Token(kw, text.lower(), start, text)
        return Token(T.IDENT, text, start, text)

    def _number(self, start: int) -> Token:
        s, n = self.src, self.n
        j = start
        while j < n and s[j] in _DIGITS:
            j += 1

        # YYYY-MM-DD[THH:MM[:SS]]  -> TIME literal
        if j - start == 4 and j + 1 < n and s[j] == "-" and s[j + 1] in _DIGITS:
            while j < n and (s[j] in _DIGITS or s[j] in "-:T"):
                j += 1
            text = s[start:j]
            try:
                value = datetime.fromisoformat(text)
            except ValueError:
                raise LexError(f"invalid time literal '{text}' (use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS)",
                               start, j - start) from None
            self.i = j
            return Token(T.TIME, value, start, text)

        dots = 0
        while j + 1 < n and s[j] == "." and s[j + 1] in _DIGITS:
            dots += 1
            j += 1
            while j < n and s[j] in _DIGITS:
                j += 1
        if j < n and (s[j] in _IDENT_START):
            raise LexError("malformed number", start, j - start + 1)
        text = s[start:j]
        self.i = j
        if dots == 0:
            return Token(T.NUMBER, int(text), start, text)
        if dots == 1:
            return Token(T.NUMBER, float(text), start, text)
        if dots == 3 and all(int(p) <= 255 for p in text.split(".")):
            return Token(T.STRING, text, start, text)  # bare IPv4 address
        raise LexError(f"malformed number or IP address '{text}'", start, j - start)

    def _string(self, start: int, quote: str) -> Token:
        s, n = self.src, self.n
        j = start + 1
        buf = []
        while j < n and s[j] != quote:
            if s[j] == "\\" and j + 1 < n:
                buf.append(_STRING_ESCAPES.get(s[j + 1], "\\" + s[j + 1]))
                j += 2
            else:
                buf.append(s[j])
                j += 1
        if j >= n:
            raise LexError("unterminated string", start, n - start)
        self.i = j + 1
        return Token(T.STRING, "".join(buf), start, s[start:j + 1])

    def _regex(self, start: int) -> Token:
        s, n = self.src, self.n
        j = start + 1
        buf = []
        while j < n and s[j] != "/":
            if s[j] == "\\" and j + 1 < n and s[j + 1] == "/":
                buf.append("/")
                j += 2
            else:
                buf.append(s[j])
                j += 1
        if j >= n:
            raise LexError("unterminated regular expression", start, n - start)
        j += 1
        flags = ""
        while j < n and s[j] == "i":
            flags += s[j]
            j += 1
        self.i = j
        return Token(T.REGEX, ("".join(buf), flags), start, s[start:j])


def tokenize(src: str) -> list[Token]:
    return Lexer(src).tokens()