"""Proven leading Perl documentation/data regions for heuristic extraction.

Only the file prologue, including standalone unversioned package declarations,
is considered. Later POD,
heredocs and quote-like operators require a real Perl lexer and stay untouched.
This view cannot establish call or execution absence.
"""
from __future__ import annotations

from dataclasses import dataclass
import re


_PACKAGE = re.compile(
    r"[ \t]*package[ \t]+[A-Za-z_][A-Za-z0-9_]*"
    r"(?:::[A-Za-z_][A-Za-z0-9_]*)*[ \t]*;[ \t]*"
)


_COMMAND = re.compile(r"^=[A-Za-z][A-Za-z0-9_]*(?:[ \t]|$)")


@dataclass(frozen=True)
class PerlPrologueView:
    text: str
    reasons: tuple[str, ...] = ()


def leading_perl_view(content: str) -> PerlPrologueView:
    """Blank leading POD and leading end/data markers without moving lines.

    A standalone unversioned package declaration preserves admission. Any other
    first real statement ends admission permanently: a later '=pod' or
    '__END__' may be inside a quote, so it is never guessed to be documentation.
    An ambiguous cut spelling keeps raw source and explicitly reports refusal.
    """
    out = list(content)
    in_pod = False
    offset = 0
    lines = content.split("\n")
    for index, raw_line in enumerate(lines):
        line = raw_line.removesuffix("\r")
        end = offset + len(raw_line) + (index + 1 < len(lines))
        if in_pod:
            if line.startswith("=cut"):
                if len(line) == 4 or line[4] in " \t":
                    in_pod = False
                else:
                    return PerlPrologueView(content, ("perl-pod-cut-spelling-unmodelled",))
            for pos in range(offset, end):
                if out[pos] not in "\r\n":
                    out[pos] = " "
        elif not line.strip() or line.lstrip(" \t").startswith("#"):
            pass
        elif _PACKAGE.fullmatch(line):
            pass
        elif line in ("__DATA__", "__END__"):
            for pos in range(offset, len(out)):
                if out[pos] not in "\r\n":
                    out[pos] = " "
            return PerlPrologueView("".join(out))
        elif _COMMAND.match(line) and not line.startswith("=cut"):
            in_pod = True
            for pos in range(offset, end):
                if out[pos] not in "\r\n":
                    out[pos] = " "
        else:
            break
        offset = end
    reasons = ("perl-leading-pod-to-eof",) if in_pod else ()
    return PerlPrologueView("".join(out), reasons)
