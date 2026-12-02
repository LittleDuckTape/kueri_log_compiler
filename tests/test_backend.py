"""Optimiser, code generator, VM and end-to-end tests.

The key test is differential: on generated logs, the optimised bytecode must
return exactly the same records as the naive tree-walking interpreter.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from gen_logs import gen_apache, gen_auth  # noqa: E402

from kueri.adapters import APACHE_SCHEMA, AUTH_SCHEMA, parse_apache, parse_auth  # noqa: E402
from kueri.codegen import JUMP_IF_FALSE_OR_POP, TEST_IN  # noqa: E402
from kueri.driver import compile_query, execute  # noqa: E402
from kueri.nodes import fmt  # noqa: E402


def opt(src, schema=APACHE_SCHEMA):
    return fmt(compile_query(src, schema).filter_opt)


# ------------------------------------------------------------------ optimiser
def test_double_negation_and_inversion():
    assert opt("NOT NOT status = 200") == "status = 200"
    assert opt("NOT status = 200") == "status != 200"
    assert opt("NOT path ~ /x/") == "path !~ /x/"
    assert opt("NOT status < 200") == "NOT status < 200"  # unsafe to invert (missing fields)


def test_flatten_dedupe_and_merge():
    assert opt("status = 1 OR (status = 2 OR status = 3) OR status = 2") == "status in [1, 2, 3]"
    assert opt("method = GET AND method = GET") == "method = 'GET'"


def test_contradiction_folds_to_false():
    assert opt("status = 200 AND status = 404") == "FALSE"
    assert opt("status = 200 AND status in [404, 500]") == "FALSE"


def test_range_lowering_and_cost_reordering():
    out = opt("path ~ /admin/ AND bytes in [10 .. 20] AND method = POST")
    assert out == "(bytes >= 10 AND bytes <= 20 AND method = 'POST' AND path ~ /admin/)"


def test_codegen_short_circuit_jumps():
    plan = compile_query("status = 404 OR status = 403 AND method = GET", APACHE_SCHEMA)
    ops = [ins[0] for ins in plan.filter_prog.code]
    assert JUMP_IF_FALSE_OR_POP in ops
    plan2 = compile_query("status = 1 OR status = 2 OR status = 3", APACHE_SCHEMA)
    assert [ins[0] for ins in plan2.filter_prog.code] == [TEST_IN]


# ----------------------------------------------------------------- end to end
@pytest.fixture(scope="module")
def auth_records():
    return list(parse_auth(gen_auth(6000, seed=3)))


@pytest.fixture(scope="module")
def apache_records():
    return list(parse_apache(gen_apache(6000, seed=5)))


AUTH_QUERIES = [
    "event = failed_password",
    "failed root",
    "NOT event = failed_password AND NOT event = conn_closed",
    "user = root OR user = admin OR user = backup",
    "(event = invalid_user OR event = failed_password) AND src_ip !~ /^10\\./",
    "time in [2026-11-28 .. 2026-11-28] AND port > 50000",
    "NOT NOT (event = accepted) AND NOT port < 45000",
    "msg contains 'session OPENED' OR program = sudo",
    "user != root AND event = failed_password",
    "event = accepted AND event = sudo",
    "pid >= 10000 AND pid <= 20000 OR /COMMAND=.*wget/",
]
APACHE_QUERIES = [
    "status >= 400",
    "status = 404 OR status = 403 OR status = 500",
    "path ~ /(union|select|drop|sleep)/i AND NOT status = 404",
    "method = POST AND bytes in [1000 .. 5000]",
    "user_agent contains sqlmap OR user_agent ~ /zgrab/",
    "NOT (status = 200 OR status = 304)",
]


@pytest.mark.parametrize("q", AUTH_QUERIES)
def test_differential_auth(q, auth_records):
    _same_results(q, AUTH_SCHEMA, auth_records)


@pytest.mark.parametrize("q", APACHE_QUERIES)
def test_differential_apache(q, apache_records):
    _same_results(q, APACHE_SCHEMA, apache_records)


def _same_results(q, schema, records):
    fresh = [dict(r) for r in records]
    tree = list(execute(compile_query(q, schema, optimized=False), fresh, engine="tree"))
    vm_noopt = list(execute(compile_query(q, schema, optimized=False), fresh, engine="vm"))
    vm = list(execute(compile_query(q, schema), fresh, engine="vm"))
    assert [r["_raw"] for r in vm] == [r["_raw"] for r in tree] == [r["_raw"] for r in vm_noopt]


def test_finds_the_planted_attacker(auth_records):
    rows = list(execute(compile_query("event = failed_password | top 1 src_ip", AUTH_SCHEMA), auth_records))
    assert rows[0]["src_ip"] == "203.0.113.77"
    hits = list(execute(compile_query("src_ip = 203.0.113.77 AND event = accepted | fields user", AUTH_SCHEMA),
                        auth_records))
    assert hits == [{"user": "backup"}]


def test_finds_sqli(apache_records):
    rows = list(execute(compile_query("path ~ /union|drop|sleep/i | count by src_ip", APACHE_SCHEMA),
                        apache_records))
    assert rows == [{"src_ip": "192.0.2.66", "count": rows[0]["count"]}]


def test_adapters_parse_fields():
    rec = next(parse_auth(["Nov 28 02:28:58 web-01 sshd[16838]: Accepted password for backup "
                           "from 203.0.113.77 port 50022 ssh2"]))
    assert (rec["event"], rec["user"], rec["src_ip"], rec["port"], rec["pid"]) == \
        ("accepted", "backup", "203.0.113.77", 50022, 16838)
    rec = next(parse_apache(['1.2.3.4 - - [29/Nov/2026:14:05:00 +0700] "GET /a?b=1 HTTP/1.1" 500 42 "-" "x"']))
    assert (rec["status"], rec["bytes"], rec["path"], rec["time"].hour) == (500, 42, "/a?b=1", 14)