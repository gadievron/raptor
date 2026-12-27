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
    r"[ \t]*package[ \t]+[A-Za-z_][A-Za-z0-9_]*+"
    r"(?:::[A-Za-z_][A-Za-z0-9_]*+)*+[ \t]*;[ \t]*"
)


_COMMAND = re.compile(r"^=[A-Za-z][A-Za-z0-9_]*(?:[ \t]|$)")


@dataclass(frozen=True)
class PerlPrologueView:
    text: str
    reasons: tuple[str, ...] = ()


def _leading_perl_view(content: str) -> PerlPrologueView:
    """Blank leading POD and leading end/data markers without moving lines.

    A standalone unversioned package declaration preserves admission. Any other
    first real statement ends admission permanently: a later '=pod' or
    '__END__' may be inside a quote, so it is never guessed to be documentation.
    An ambiguous cut spelling keeps raw source and explicitly reports refusal.
    """
    out = list(content)
    in_pod = False
    offset = 0
    lines = content.split("\n")  # line-model: preserve raw CR bytes for POD masking offsets; logical POD checks remove one terminal CR below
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


@dataclass(frozen=True)
class PerlLexicalLimits:
    """Finite fallback work; exhaustion preserves the unclassified suffix."""

    source_chars: int = 4 * 1024 * 1024
    regions: int = 4096
    nesting: int = 64


_QUOTE_OPERATOR = re.compile(r"(?:qq|qw|qx|qr|tr|q|m|s|y)\b")
_PAIRED = {"(": ")", "[": "]", "{": "}", "<": ">"}


def lexical_perl_view(
    content: str, *, limits: PerlLexicalLimits = PerlLexicalLimits(),
) -> PerlPrologueView:
    """Blank proven nonexecuting lexical regions, preserving physical offsets.

    This is deliberately smaller than Perl's lexer. Single quotes and explicit
    ``q``/``qw`` expressions are data. Interpolating strings, executable regex
    constructs, heredocs and ambiguous operators retain their raw suffix with
    an explicit loss. Completed regions before a refusal remain proven data.
    No result establishes call, execution or symbol absence.
    """
    if (any(type(value) is not int or value < 1
            for value in (limits.source_chars, limits.regions, limits.nesting))
            or len(content) > limits.source_chars):
        return PerlPrologueView(content, ("perl-lexical-source-budget",))
    leading = _leading_perl_view(content)
    if leading.reasons:
        return leading
    text = leading.text
    out = list(text)
    length = len(text)
    pos = 0
    regions = 0
    end: int | None

    def blank(start: int, end: int) -> None:
        for index in range(start, end):
            if out[index] not in "\r\n":
                out[index] = " "

    def finish(reason: str) -> PerlPrologueView:
        return PerlPrologueView("".join(out), (reason,))

    def quoted_end(start: int, opener: str) -> tuple[int | None, str]:
        closer = _PAIRED.get(opener, opener)
        paired = opener in _PAIRED
        depth = 1
        cursor = start + 1
        while cursor < length:
            char = text[cursor]
            if char == "\\":
                cursor += 2
                continue
            if paired and char == opener:
                depth += 1
                if depth > limits.nesting:
                    return None, "perl-lexical-nesting-budget"
            elif char == closer:
                depth -= 1
                if depth == 0:
                    return cursor + 1, ""
            cursor += 1
        return None, "perl-lexical-unterminated-quote"

    while pos < length:
        char = text[pos]
        if pos == 0 or text[pos - 1] == "\n":
            line_end = text.find("\n", pos)
            line_end = length if line_end < 0 else line_end + 1
            line = text[pos:line_end].rstrip("\r\n")
            if line in ("__DATA__", "__END__"):
                blank(pos, length)
                return PerlPrologueView("".join(out))
            if _COMMAND.match(line) and not line.startswith("=cut"):
                cursor = line_end
                while cursor < length:
                    end = text.find("\n", cursor)
                    end = length if end < 0 else end + 1
                    pod_line = text[cursor:end].rstrip("\r\n")
                    if pod_line.startswith("=cut"):
                        if len(pod_line) > 4 and pod_line[4] not in " \t":
                            return finish("perl-pod-cut-spelling-unmodelled")
                        blank(pos, end)
                        pos = end
                        break
                    cursor = end
                else:
                    blank(pos, length)
                    return finish("perl-lexical-pod-to-eof")
                regions += 1
                if regions > limits.regions:
                    return finish("perl-lexical-region-budget")
                continue
        if char == "#":
            end = text.find("\n", pos)
            end = length if end < 0 else end
            blank(pos, end)
            pos = end
            continue
        if char in ('"', '`'):
            return finish("perl-interpolating-quote-unmodelled")
        if text.startswith("<<", pos):
            return finish("perl-heredoc-or-shift-unmodelled")
        if char == "/":
            return finish("perl-regex-or-division-unmodelled")
        if char == "'":
            # Perl's legacy package separator is not a string opener.
            if pos and (text[pos - 1].isalnum() or text[pos - 1] in "_:$@%"):
                pos += 1
                continue
            end, reason = quoted_end(pos, char)
            if end is None:
                return finish(reason)
            blank(pos, end)
            regions += 1
            pos = end
        elif char.isalpha() and (pos == 0 or not (
                text[pos - 1].isalnum() or text[pos - 1] in "_:$@%&>")):
            operator = _QUOTE_OPERATOR.match(text, pos)
            if operator is None:
                pos += 1
                continue
            delimiter = operator.end()
            while delimiter < length and text[delimiter] in " \t":
                delimiter += 1
            if (delimiter >= length or text[delimiter].isalnum()
                    or text[delimiter] == "_" or text[delimiter].isspace()):
                pos = operator.end()
                continue
            previous = pos - 1
            while previous >= 0 and text[previous].isspace():
                previous -= 1
            # A declaration name or method may spell q/qw. Admit only an
            # expression position whose immediate punctuation is unambiguous.
            if previous >= 0 and text[previous] not in "=([,;!?:{":
                return finish("perl-quote-operator-context-unmodelled")
            if (text[delimiter] not in "([{<!/#|\'\""
                    or text[delimiter] == "#" and delimiter != operator.end()):
                return finish("perl-quote-delimiter-unmodelled")
            if operator.group() not in ("q", "qw"):
                return finish("perl-executable-quote-operator-unmodelled")
            end, reason = quoted_end(delimiter, text[delimiter])
            if end is None:
                return finish(reason)
            blank(pos, end)
            regions += 1
            pos = end
        else:
            pos += 1
        if regions > limits.regions:
            return finish("perl-lexical-region-budget")
    return PerlPrologueView("".join(out))
