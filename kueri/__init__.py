"""Kueri — a compiled query language for searching log files."""

from .driver import compile_query, execute  # noqa: F401
from .errors import KueriError  # noqa: F401

__version__ = "0.1.0"