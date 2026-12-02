"""Lexer, parser and semantic-analysis tests."""

from datetime import datetime

import pytest

from kueri.adapters import APACHE_SCHEMA, AUTH_SCHEMA
from kueri.errors import LexError, ParseError, SemanticError
from kueri.lexer import T, tokenize
from kueri.nodes import And, Compare, Count, Head, Not, Or, Range, Search, Sort, fmt
from kueri.parser import parse
from kueri.semantic import Analyzer


def types(src):
    return [t.type for t in tokenize(src)]


# ---------------------------------------------------------------------- lexer
def test_operators_maximal_munch():
    assert types("a<=1 b>=2 c!=3 d!~/x/ e==4") == [
        T.IDENT, T.LE, T.NUMBER, T.IDENT, T.GE, T.NUMBER, T.IDENT, T.NE, T.NUMBER,
        T.IDENT, T.NMATCH, T.REGEX, T.IDENT, T.EQ, T.NUMBER, T.EOF]


def test_literals():
    toks = tokenize('"a \\"q\\"" 42 3.5 10.0.0.1 2026-11-28T02:10 /fail(ed)?/i')
    assert toks[0].value == 'a "q"'
    assert toks[1].value == 42 and toks[2].value == 3.5
    assert toks[3].type is T.STRING and toks[3].value == "10.0.0.1"
    assert toks[4].type is T.TIME and toks[4].value == datetime(2026, 11, 28, 2, 10)
    assert toks[5].type is T.REGEX and toks[5].value == ("fail(ed)?", "i")


def test_keywords_case_insensitive_and_hostnames():
    assert types("a and B OR not c") == [T.IDENT, T.AND, T.IDENT, T.OR, T.NOT, T.IDENT, T.EOF]
    assert tokenize("host = web-01")[2].value == "web-01"


def test_range_dots_not_swallowed():
    assert types("x in [1..5]") == [T.IDENT, T.IN, T.LBRACK, T.NUMBER, T.DOTDOT, T.NUMBER, T.RBRACK, T.EOF]


@pytest.mark.parametrize("src", ['"open', "/open", "x = 1.2.3", "a $ b", "2026-13-45", "12abc"])
def test_lex_errors(src):
    with pytest.raises(LexError):
        tokenize(src)


# --------------------------------------------------------------------- parser
def test_precedence_and_binds_tighter_than_or():
    q = parse("a = 1 OR b = 2 AND c = 3")
    assert isinstance(q.filter, Or)
    assert isinstance(q.filter.items[1], And)


def test_not_binds_tighter_than_and():
    q = parse("NOT a = 1 AND b = 2")
    assert isinstance(q.filter, And) and isinstance(q.filter.items[0], Not)


def test_parentheses_override():
    q = parse("(a = 1 OR b = 2) AND c = 3")
    assert isinstance(q.filter, And) and isinstance(q.filter.items[0], Or)


def test_implicit_and_and_bare_words():
    q = parse('failed root "invalid user"')
    assert fmt(q.filter) == "(('failed' AND 'root') AND 'invalid user')"


def test_regex_alone_matches_raw_line():
    q = parse("/Failed password/")
    assert q.filter == Compare("~", "_raw", ("Failed password", ""), "regex")


def test_range_date_upper_bound_is_end_of_day():
    q = parse("time in [2026-11-01 .. 2026-11-07]")
    assert isinstance(q.filter, Range)
    assert q.filter.hi == datetime(2026, 11, 7, 23, 59, 59, 999999)


def test_pipeline_stages():
    q = parse("x = 1 | count by a, b | sort count desc | head 5")
    assert [type(s) for s in q.stages] == [Count, Sort, Head]
    assert q.stages[0].by == ["a", "b"] and q.stages[1].desc and q.stages[2].n == 5


@pytest.mark.parametrize("src", ["a = 1 AND", "(a = 1", "a = ", "| frobnicate", "a = 1 )", "| head -3",
                                 "| head 0", "a in [1, 2"])
def test_parse_errors(src):
    with pytest.raises((ParseError, LexError)):
        parse(src)


def test_error_points_at_token():
    with pytest.raises(ParseError) as ei:
        parse("a = 1 | cuont")
    assert ei.value.pos == 8 and "count" in ei.value.msg


# ------------------------------------------------------------------- semantic
def check(src, schema=AUTH_SCHEMA):
    return Analyzer(schema).analyze(parse(src))


def test_unknown_field_suggests():
    with pytest.raises(SemanticError, match="did you mean 'src_ip'"):
        check("srcip = 1.2.3.4")


@pytest.mark.parametrize("src", [
    'port > "high"', "user < 5", "time = 5", "user ~ /a(b/", "port ~ /1/",
    "event = /x/", "port in [1, two]", "port in [9 .. 1]", "user in [1 .. 5]",
])
def test_type_errors(src):
    with pytest.raises(SemanticError):
        check(src)


def test_number_coerced_to_text_for_str_field():
    q, _ = check("user = 1001")
    assert q.filter.value == "1001" and q.filter.kind == "str"


def test_schema_flows_through_pipeline():
    _, schema = check("event = accepted | count by user, src_ip")
    assert schema == {"user": "str", "src_ip": "str", "count": "int"}
    with pytest.raises(SemanticError):
        check("event = accepted | count by user | where port > 5")
    with pytest.raises(SemanticError):
        check("| count by user | where 'x'")


def test_top_is_desugared():
    q, _ = check("| top 3 src_ip", APACHE_SCHEMA)
    assert [type(s) for s in q.stages] == [Count, Sort, Head]


def test_search_is_always_valid_on_events():
    q, _ = check("anything at all")
    assert fmt(q.filter) == "(('anything' AND 'at') AND 'all')"  # parser builds binary nodes