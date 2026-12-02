"""Bounded literal-region view for heuristic shell function extraction.

This is not a shell parser or a suppression witness. The view preserves text
positions while hiding proven literal text; unsupported interpolation returns
raw text with a limitation rather than claiming executable substitutions absent.
"""
from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass


@dataclass(frozen=True)
class ShellLiteralView:
    text: str
    reasons: tuple[str, ...] = ()


def _blank(out: list[str], start: int, end: int) -> None:
    for offset in range(start, end):
        if out[offset] not in "\r\n":
            out[offset] = " "


def literal_shell_view(content: str) -> ShellLiteralView:
    """Hide literal quotes and quoted heredocs, keeping newline positions.

    Quoted delimiter forms ``<<'EOF'``, ``<<\"EOF\"`` and ``<<\\EOF``
    are supported, including ``<<-`` tab stripping. A bounded delimiter/pending
    queue refuses unusual forms. No shell, expansion, import or target runs.
    """
    out = list(content)
    pending: list[tuple[str, bool]] = []
    quote: str | None = None
    reasons: set[str] = set()
    offset = 0
    source_lines = content.split("\n")
    for index, source_line in enumerate(source_lines):
        line = source_line + ("\n" if index + 1 < len(source_lines) else "")
        if not line:
            continue
        body = source_line.removesuffix("\r")
        end = offset + len(line)
        if pending:
            delimiter, strip_tabs = pending[0]
            candidate = body.lstrip("\t") if strip_tabs else body
            _blank(out, offset, end)
            if candidate == delimiter:
                pending.pop(0)
            offset = end
            continue
        pos = 0
        queued: list[tuple[str, bool]] = []
        while pos < len(line):
            ch = line[pos]
            absolute = offset + pos
            if quote:
                if quote == '"' and (line.startswith("$(", pos) or ch == "`"):
                    return ShellLiteralView(content, ("shell-command-substitution-unmodelled",))
                if ch == "\\" and quote == '"':
                    _blank(out, absolute, min(absolute + 2, end))
                    pos += 2
                    continue
                _blank(out, absolute, absolute + 1)
                if ch == quote:
                    quote = None
                pos += 1
                continue
            if ch == "\\":
                _blank(out, absolute, min(absolute + 2, end))
                pos += 2
                continue
            if line.startswith("$'", pos):
                return ShellLiteralView(content, ("shell-ansi-c-quote-unmodelled",))
            if line.startswith("$(", pos) or ch == "`":
                return ShellLiteralView(content, ("shell-command-substitution-unmodelled",))
            if ch in "'\"":
                quote = ch
                _blank(out, absolute, absolute + 1)
                pos += 1
                continue
            if ch == "#" and (pos == 0 or line[pos - 1].isspace()
                              or line[pos - 1] in ";|&(){}") and line[max(0, pos - 2):pos] != "${":
                _blank(out, absolute, end)
                break
            if line.startswith("<<", pos):
                if line.startswith("<<<", pos):
                    return ShellLiteralView(content, ("shell-here-string-unmodelled",))
                cursor = pos + 2
                strip_tabs = cursor < len(line) and line[cursor] == "-"
                cursor += int(strip_tabs)
                while cursor < len(line) and line[cursor] in " \t":
                    cursor += 1
                if cursor >= len(body):
                    return ShellLiteralView(content, ("shell-heredoc-delimiter-unmodelled",))
                token_start = cursor
                marker = line[cursor]
                if marker in "'\"":
                    cursor += 1
                    begin = cursor
                    limit = min(len(body), cursor + 257)
                    while cursor < limit and line[cursor] != marker:
                        if marker == '"' and line[cursor] in "\\$`":
                            return ShellLiteralView(content, ("shell-heredoc-delimiter-unmodelled",))
                        cursor += 1
                    if cursor >= limit or line[cursor] != marker:
                        return ShellLiteralView(content, ("shell-heredoc-delimiter-unmodelled",))
                    delimiter = line[begin:cursor]
                    cursor += 1
                elif marker == "\\":
                    cursor += 1
                    begin = cursor
                    while cursor < len(body) and (line[cursor].isascii()
                            and (line[cursor].isalnum() or line[cursor] == "_")) and cursor - begin <= 256:
                        cursor += 1
                    delimiter = line[begin:cursor]
                    if not delimiter or len(delimiter) > 256:
                        return ShellLiteralView(content, ("shell-heredoc-delimiter-unmodelled",))
                else:
                    # Interpolating heredocs can execute command substitutions.
                    # Keep the entire raw view visible and explicitly partial.
                    return ShellLiteralView(content, ("shell-interpolating-heredoc-unmodelled",))
                if cursor < len(body) and not (line[cursor].isspace() or line[cursor] in ";|&()<>"):
                    return ShellLiteralView(content, ("shell-heredoc-delimiter-unmodelled",))
                queued.append((delimiter, bool(strip_tabs)))
                if len(queued) > 16:
                    return ShellLiteralView(content, ("shell-heredoc-queue-limit",))
                _blank(out, offset + token_start, offset + cursor)
                pos = cursor
                continue
            pos += 1
        pending.extend(queued)
        offset = end
    if quote:
        reasons.add("shell-unterminated-quote")
    if pending:
        reasons.add("shell-unterminated-heredoc")
    return ShellLiteralView("".join(out), tuple(sorted(reasons)))


def shell_brace_ends(view: str, starts: list[int]) -> dict[int, int | None]:
    """Find all header body endings in one brace-event pass, not per header.

    ``starts`` contains zero-based line positions. Ordinary quote/comment state
    is retained even when an unsupported form caused a raw-view fallback.
    The view remains heuristic;
    literal masking does not supply shell control-flow or execution authority.
    """
    stack: list[int] = []
    openings: list[int] = []
    closing: dict[int, int] = {}
    line_starts = [0]
    line = 1
    quote: str | None = None
    escaped = False
    comment = False
    for pos, character in enumerate(view):
        if character == "\n":
            line_starts.append(pos + 1)
            line += 1
            comment = False
            escaped = False
            continue
        if comment:
            continue
        if escaped:
            escaped = False
            continue
        if quote:
            if character == quote:
                quote = None
            elif character == "\\" and quote == '"':
                escaped = True
            continue
        if character == "\\":
            escaped = True
        elif character in "'\"":
            quote = character
        elif (character == "#" and (pos == 0 or view[pos - 1].isspace()
                or view[pos - 1] in ";|&(){}") and view[max(0, pos - 2):pos] != "${"):
            comment = True
        elif character == "{":
            openings.append(pos)
            stack.append(pos)
        elif character == "}" and stack:
            closing[stack.pop()] = line
    result = {}
    for start in starts:
        index = bisect_left(openings, line_starts[start])
        result[start] = closing.get(openings[index]) if index < len(openings) else None
    return result
