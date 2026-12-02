"""Error types for every compiler phase.

Each error carries the character offset in the query so the CLI can draw a
caret under the offending token, e.g.

    semantic error: unknown field 'srcip' — did you mean 'src_ip'?
      srcip = 10.0.0.1
      ^^^^^
"""


class KueriError(Exception):
    phase = "error"

    def __init__(self, msg, pos=None, length=1):
        super().__init__(msg)
        self.msg = msg
        self.pos = pos
        self.length = max(1, length)

    def render(self, src=None):
        head = f"{self.phase} error: {self.msg}"
        if self.pos is None or self.pos < 0 or src is None:
            return head
        return f"{head}\n  {src}\n  {' ' * self.pos}{'^' * self.length}"


class LexError(KueriError):
    phase = "lexical"


class ParseError(KueriError):
    phase = "syntax"


class SemanticError(KueriError):
    phase = "semantic"