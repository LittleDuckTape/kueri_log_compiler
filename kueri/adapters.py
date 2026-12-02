"""Log adapters: turn raw log lines into typed records (dicts) + a schema.

Supported formats
  auth    Linux /var/log/auth.log (syslog + sshd/sudo/cron messages)
  apache  Apache / Nginx "combined" access log
  raw     anything else: only the `_raw` field (full-text search and regex)

Every record keeps the original line in `_raw`. Fields that do not apply to a
line are None.
"""

from __future__ import annotations

import gzip
import re
from datetime import datetime

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# ------------------------------------------------------------------ auth.log
AUTH_SCHEMA = {
    "time": "time", "host": "str", "program": "str", "pid": "int", "msg": "str",
    "event": "str", "user": "str", "src_ip": "str", "port": "int", "_raw": "str",
}
_AUTH_LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d) (?P<host>\S+) "
    r"(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$")
_IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
_AUTH_EVENTS = [
    ("failed_password", re.compile(rf"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from {_IP} port (?P<port>\d+)")),
    ("accepted", re.compile(rf"Accepted (?:password|publickey) for (?P<user>\S+) from {_IP} port (?P<port>\d+)")),
    ("invalid_user", re.compile(rf"Invalid user (?P<user>\S*) from {_IP}(?: port (?P<port>\d+))?")),
    ("auth_failure", re.compile(r"authentication failure;.*rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")),
    ("break_in_attempt", re.compile(rf"\[{_IP}\] failed - POSSIBLE BREAK-IN ATTEMPT")),
    ("conn_closed", re.compile(rf"Connection closed by (?:(?:invalid|authenticating) user (?P<user>\S+) )?{_IP}(?: port (?P<port>\d+))?")),
    ("disconnect", re.compile(rf"(?:Received disconnect|Disconnected) from (?:(?:invalid |authenticating )?user (?P<user>\S+) )?{_IP}(?: port (?P<port>\d+))?")),
    ("session_opened", re.compile(r"session opened for user (?P<user>\S+)")),
    ("session_closed", re.compile(r"session closed for user (?P<user>\S+)")),
]
_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=")


def parse_auth(lines, year=2026):
    keys = list(AUTH_SCHEMA)
    for raw in lines:
        raw = raw.rstrip("\r\n")
        if not raw:
            continue
        rec = dict.fromkeys(keys)
        rec["_raw"] = raw
        m = _AUTH_LINE.match(raw)
        if m:
            try:
                h, mi, s = m["hms"].split(":")
                rec["time"] = datetime(year, MONTHS[m["mon"]], int(m["day"]), int(h), int(mi), int(s))
            except (KeyError, ValueError):
                pass
            prog, msg = m["prog"], m["msg"]
            rec["host"], rec["program"], rec["msg"] = m["host"], prog, msg
            if m["pid"]:
                rec["pid"] = int(m["pid"])
            if prog == "sudo":
                sm = _SUDO.match(msg)
                if sm:
                    rec["event"], rec["user"] = "sudo", sm["user"]
            if rec["event"] is None:
                for name, rx in _AUTH_EVENTS:
                    em = rx.search(msg)
                    if em:
                        g = em.groupdict()
                        rec["event"] = name
                        rec["user"] = g.get("user") or None
                        rec["src_ip"] = g.get("ip")
                        if g.get("port"):
                            rec["port"] = int(g["port"])
                        break
        yield rec


# ---------------------------------------------------------------- apache log
APACHE_SCHEMA = {
    "src_ip": "str", "user": "str", "time": "time", "method": "str", "path": "str",
    "protocol": "str", "status": "int", "bytes": "int", "referer": "str", "user_agent": "str", "_raw": "str",
}
_APACHE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


def _apache_time(ts):
    # 30/Nov/2026:13:02:11 +0700   (manual parse: ~10x faster than strptime)
    return datetime(int(ts[7:11]), MONTHS[ts[3:6]], int(ts[0:2]), int(ts[12:14]), int(ts[15:17]), int(ts[18:20]))


def parse_apache(lines, year=None):
    keys = list(APACHE_SCHEMA)
    for raw in lines:
        raw = raw.rstrip("\r\n")
        if not raw:
            continue
        rec = dict.fromkeys(keys)
        rec["_raw"] = raw
        m = _APACHE.match(raw)
        if m:
            rec["src_ip"] = m["ip"]
            rec["user"] = None if m["user"] == "-" else m["user"]
            try:
                rec["time"] = _apache_time(m["ts"])
            except (KeyError, ValueError):
                pass
            rec["method"], rec["path"], rec["protocol"] = m["method"], m["path"], m["proto"]
            rec["status"] = int(m["status"])
            rec["bytes"] = 0 if m["bytes"] == "-" else int(m["bytes"])
            rec["referer"], rec["user_agent"] = m["ref"], m["ua"]
        yield rec


# ----------------------------------------------------------------------- raw
RAW_SCHEMA = {"_raw": "str"}


def parse_raw(lines, year=None):
    for raw in lines:
        raw = raw.rstrip("\r\n")
        if raw:
            yield {"_raw": raw}


FORMATS = {
    "auth": (AUTH_SCHEMA, parse_auth),
    "apache": (APACHE_SCHEMA, parse_apache),
    "raw": (RAW_SCHEMA, parse_raw),
}


def _open(path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def detect_format(path) -> str:
    with _open(path) as f:
        for line in f:
            if line.strip():
                if _APACHE.match(line):
                    return "apache"
                if _AUTH_LINE.match(line):
                    return "auth"
                return "raw"
    return "raw"


def read_lines(paths):
    for p in paths:
        with _open(p) as f:
            yield from f


def open_records(paths, fmt="auto", year=2026):
    """Return (format name, schema, record iterator) for the given files."""
    if fmt == "auto":
        fmt = detect_format(paths[0])
    schema, parser = FORMATS[fmt]
    return fmt, schema, parser(read_lines(paths), year)