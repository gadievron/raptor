"""Bounded literal-region view for heuristic shell function extraction.

This is not a shell parser or a suppression witness. The view preserves text
positions while hiding proven literal text; unsupported interpolation returns
the uncertain suffix with a limitation rather than claiming executable substitutions
absent. Completed literal regions before that suffix remain hidden.
"""
from __future__ import annotations

from dataclasses import dataclass
import re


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
    quote_start = 0
    reasons: set[str] = set()

    def refuse(reason: str, start: int) -> ShellLiteralView:
        # Earlier complete regions have independent literal ownership. Only
        # the current ambiguous line/quote and its suffix return to raw text.
        return ShellLiteralView("".join(out[:start]) + content[start:], (reason,))

    offset = 0
    source_lines = content.split("\n")  # line-model: preserve original CR bytes for mask offsets; delimiter checks remove one terminal CR below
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
                    return refuse("shell-command-substitution-unmodelled", quote_start if quote else offset)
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
                return refuse("shell-ansi-c-quote-unmodelled", offset)
            if line.startswith("$(", pos) or ch == "`":
                return refuse("shell-command-substitution-unmodelled", quote_start if quote else offset)
            if ch in "'\"":
                quote = ch
                quote_start = absolute
                _blank(out, absolute, absolute + 1)
                pos += 1
                continue
            if ch == "#" and (pos == 0 or line[pos - 1].isspace()
                              or line[pos - 1] in ";|&(){}") and line[max(0, pos - 2):pos] != "${":
                _blank(out, absolute, end)
                break
            if line.startswith("<<", pos):
                if line.startswith("<<<", pos):
                    return refuse("shell-here-string-unmodelled", offset)
                cursor = pos + 2
                strip_tabs = cursor < len(line) and line[cursor] == "-"
                cursor += int(strip_tabs)
                while cursor < len(line) and line[cursor] in " \t":
                    cursor += 1
                if cursor >= len(body):
                    return refuse("shell-heredoc-delimiter-unmodelled", offset)
                token_start = cursor
                marker = line[cursor]
                if marker in "'\"":
                    cursor += 1
                    begin = cursor
                    limit = min(len(body), cursor + 257)
                    while cursor < limit and line[cursor] != marker:
                        if marker == '"' and line[cursor] in "\\$`":
                            return refuse("shell-heredoc-delimiter-unmodelled", offset)
                        cursor += 1
                    if cursor >= limit or line[cursor] != marker:
                        return refuse("shell-heredoc-delimiter-unmodelled", offset)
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
                        return refuse("shell-heredoc-delimiter-unmodelled", offset)
                else:
                    # Interpolating heredocs can execute command substitutions.
                    # Keep this line and its suffix raw and explicitly partial.
                    return refuse("shell-interpolating-heredoc-unmodelled", offset)
                if cursor < len(body) and not (line[cursor].isspace() or line[cursor] in ";|&()<>"):
                    return refuse("shell-heredoc-delimiter-unmodelled", offset)
                queued.append((delimiter, bool(strip_tabs)))
                if len(queued) > 16:
                    return refuse("shell-heredoc-queue-limit", offset)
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


# Header matching here keeps the compatibility wrapper useful to direct
# callers. ShellExtractor supplies exact header-end offsets to the same engine.
_POSIX_HEADER = re.compile(r"^[ \t]*([A-Za-z_][\w.-]*)[ \t]*\([ \t]*\)")
_BASH_HEADER = re.compile(r"^[ \t]*function[ \t]+([A-Za-z_][\w.-]*)[ \t]*(?:\([ \t]*\))?")
_BODY_NESTING_CAP = 4096
_BODY_SCAN_LINE_CAP = 4000


def shell_body_ends(
    view: str, headers: list[tuple[int, int]], *, original: str | None = None,
) -> tuple[dict[int, int | None], tuple[str, ...]]:
    """Match bodies beginning immediately after their own physical headers.

    ``headers`` contains zero-based header lines and absolute character offsets
    just after ``name()`` or ``function name``. Only brace and subshell bodies
    are modelled. A later function's opening brace cannot supply a missing body.
    One shared event pass bounds work; it does not establish shell semantics.
    """
    if original is not None and len(original) != len(view):
        return ({header_line: None for header_line, _ in headers},
                ("shell-source-view-mismatch",))
    brace_stack: list[tuple[int, int]] = []
    paren_stack: list[tuple[int, int]] = []
    closing: dict[int, int] = {}
    reasons: set[str] = set()
    line = 1
    quote: str | None = None
    escaped = False
    comment = False
    case_epoch = 0
    source_slashes = 0
    source_quote_escaped = False
    for pos, character in enumerate(view):
        previous_escaped_quote = source_quote_escaped
        if original is not None:
            raw = original[pos]
            source_quote_escaped = raw in "\"'" and source_slashes % 2 == 1
            source_slashes = source_slashes + 1 if raw == "\\" else 0
        if character == "\n":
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
        elif (view.startswith("case", pos)
              and (pos == 0 or not (view[pos - 1].isalnum() or view[pos - 1] == "_"))
              and (pos + 4 == len(view) or not (view[pos + 4].isalnum() or view[pos + 4] == "_"))):
            # Case patterns can contain ')' or '}' as literal tokens. Without
            # a command parser, every open body crossing them stays unknown.
            case_epoch += 1
        elif (character in "{}" and original is not None
              and previous_escaped_quote and pos >= 2
              and view[pos - 2:pos] == "  "):
            # The literal view proved and hid this escaped quote. An adjacent
            # brace continues that ordinary word rather than opening a group.
            continue
        elif character in "{(":
            if len(brace_stack) + len(paren_stack) >= _BODY_NESTING_CAP:
                reasons.add("shell-body-nesting-limit")
                break
            if character == "{":
                brace_stack.append((pos, case_epoch))
            else:
                paren_stack.append((pos, case_epoch))
        elif character == "}" and brace_stack:
            opening, epoch = brace_stack.pop()
            if epoch == case_epoch:
                closing[opening] = line
        elif character == ")" and paren_stack:
            opening, epoch = paren_stack.pop()
            if epoch == case_epoch:
                closing[opening] = line
    ordered = sorted(headers, key=lambda header: header[1])
    result: dict[int, int | None] = {}
    for index, (header_line, after_header) in enumerate(ordered):
        boundary = ordered[index + 1][1] if index + 1 < len(ordered) else len(view)
        pos = after_header
        while pos < boundary and view[pos] in " \t\r\n":
            pos += 1
        if pos >= boundary or view[pos] not in "{(":
            result[header_line] = None
            reasons.add("shell-function-body-unmodelled")
        else:
            end_line = closing.get(pos)
            result[header_line] = end_line
            if (end_line is not None
                    and end_line > header_line + _BODY_SCAN_LINE_CAP):
                result[header_line] = None
                reasons.add("shell-function-scan-limit")
            if result[header_line] is None:
                reasons.add("shell-function-body-unresolved")
    return result, tuple(sorted(reasons))


def _shell_brace_ends(view: str, starts: list[int]) -> dict[int, int | None]:
    """Compatibility entry point for physical brace or subshell body spans."""
    lines = view.split("\n")  # line-model: raw character offsets into the shell view retain CR bytes; header matching is prefix-only
    offsets = []
    offset = 0
    for line in lines:
        offsets.append(offset)
        offset += len(line) + 1
    headers = []
    result: dict[int, int | None] = {}
    for start in starts:
        if not 0 <= start < len(lines):
            result[start] = None
            continue
        match = _BASH_HEADER.match(lines[start]) or _POSIX_HEADER.match(lines[start])
        if match is None:
            result[start] = None
        else:
            headers.append((start, offsets[start] + match.end()))
    endings, _ = shell_body_ends(view, headers)
    result.update(endings)
    return result
