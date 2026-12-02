"""Bounded physical Objective-C method headers from a non-code-blanked view.

This recogniser supplies review/display observations only. It is not an
Objective-C grammar, a declaration-availability proof or a dispatch resolver.
The caller supplies the same-length ``blank_c_noncode`` view and may supply
plain-C header offsets from that view to make physical ownership boundaries
explicit. Offsets are character offsets, never original-source byte identities.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
import re
from collections.abc import Sequence


@dataclass(frozen=True, slots=True)
class ObjCHeaderLimits:
    source_chars: int = 16 * 1024 * 1024
    header_chars: int = 65536
    nesting: int = 64
    methods: int = 20000
    events: int = 40000
    identifier_chars: int = 256
    selector_chars: int = 512
    output_chars: int = 4 * 1024 * 1024
    physical_lines: int = 262144


@dataclass(frozen=True, slots=True)
class ObjCMethodHeader:
    name: str
    selector: str
    kind: str  # '-' (instance) or '+' (class), not dispatch authority
    header_start: int
    line_start: int
    brace_offset: int
    container_display: str = ""
    selector_truncated: bool = False


@dataclass(frozen=True, slots=True)
class ObjCHeaderResult:
    headers: tuple[ObjCMethodHeader, ...] = ()
    losses: tuple[str, ...] = ()


_EVENT = re.compile(
    r"^[ \t]*(?:(?P<sign>[-+])|@(?P<directive>end|implementation|interface|protocol)\b)",
    re.MULTILINE,
)
_IDENTIFIER = re.compile(r"[^\W\d]\w*", re.UNICODE)
_IMPLEMENTATION = re.compile(
    r"[ \t]+([^\W\d]\w*+)(?:[ \t]*\([ \t]*(?:([^\W\d]\w*+)[ \t]*)?\))?[ \t\r]*$",
    re.UNICODE,
)
_ATTRIBUTES = frozenset({
    "__attribute__", "NS_SWIFT_NAME", "NS_REQUIRES_SUPER", "NS_RETURNS_RETAINED",
    "NS_RETURNS_NOT_RETAINED", "NS_DESIGNATED_INITIALIZER", "NS_UNAVAILABLE",
})
_TRUNCATION = " … [truncated]"


def _space(code: str, pos: int, end: int) -> int:
    while pos < end and code[pos].isspace():
        pos += 1
    return pos


def _parentheses(code: str, pos: int, end: int,
                 limits: ObjCHeaderLimits) -> tuple[int | None, str | None]:
    if pos >= end or code[pos] != "(":
        return None, "objc-header-type-unmodelled"
    depth = 0
    start = pos
    while pos < end:
        char = code[pos]
        if char == "(":
            depth += 1
            if depth > limits.nesting:
                return None, "objc-header-nesting-limit"
        elif char == ")":
            depth -= 1
            if depth == 0:
                if not code[start + 1:pos].strip():
                    return None, "objc-header-type-unmodelled"
                return pos + 1, None
        pos += 1
    return None, "objc-header-unclosed-type"


def _identifier(code: str, pos: int, end: int,
                limits: ObjCHeaderLimits) -> tuple[str | None, int]:
    match = _IDENTIFIER.match(code, pos, end)
    if match is None or match.end() - pos > limits.identifier_chars:
        return None, pos
    return match.group(), match.end()


def _parse(code: str, start: int, end: int, limits: ObjCHeaderLimits
           ) -> tuple[tuple[str, str, int] | None, str | None]:
    """Consume a header rather than searching a later suffix for a body."""
    initial_pos = _space(code, start + 1, end)
    pos: int | None
    pos, loss = _parentheses(code, initial_pos, end, limits)
    if pos is None:
        return None, loss
    pos = _space(code, pos, end)
    name, pos = _identifier(code, pos, end, limits)
    if name is None:
        return None, "objc-header-name-unmodelled"
    components = [name]
    has_arguments = False
    pos = _space(code, pos, end)
    keyword = name
    while pos < end:
        char = code[pos]
        if char == "{":
            return (name, "".join(components), pos), None
        if char == ";":
            return None, None  # declaration, not a physical method body
        if char == ":":
            if not has_arguments:
                components = [name + ":"]
                has_arguments = True
            else:
                components.append(keyword + ":")
            pos = _space(code, pos + 1, end)
            # Old-style untyped Objective-C parameters are still physical
            # headers. Typed parameters may contain nested block prototypes.
            if pos < end and code[pos] == "(":
                pos, loss = _parentheses(code, pos, end, limits)
                if pos is None:
                    return None, loss
                pos = _space(code, pos, end)
            # Argument spelling is not an output identity. Consume its full
            # bounded header token without truncating it into a false name.
            argument = _IDENTIFIER.match(code, pos, end)
            if argument is None:
                return None, "objc-header-argument-unmodelled"
            pos = argument.end()
            pos = _space(code, pos, end)
            if code.startswith(",", pos, end):
                pos = _space(code, pos + 1, end)
                if not code.startswith("...", pos, end):
                    return None, "objc-header-variadic-unmodelled"
                pos = _space(code, pos + 3, end)
            continue
        token, after = _identifier(code, pos, end, limits)
        if token is None:
            return None, "objc-header-tail-unmodelled"
        after = _space(code, after, end)
        if after < end and code[after] == ":" and has_arguments:
            keyword, pos = token, after
            continue
        if token not in _ATTRIBUTES:
            # In particular, do not borrow ``void c_function() {`` from
            # beneath a malformed or unfinished method declaration.
            return None, "objc-header-tail-unmodelled"
        pos = after
        if pos < end and code[pos] == "(":
            pos, loss = _parentheses(code, pos, end, limits)
            if pos is None:
                return None, loss
            pos = _space(code, pos, end)
    return None, "objc-header-boundary"


def recognise_objc_headers(code: str, *, c_function_starts: Sequence[int] = (),
                           limits: ObjCHeaderLimits | None = None) -> ObjCHeaderResult:
    """Return immutable physical headers and explicit bounded-parser losses.

    ``code`` must be a same-length comment/literal-blanked view. The optional
    plain-C boundaries must be sorted character offsets from that same view.
    Every candidate interval ends at the next method/directive/C boundary, so
    malformed-header floods cannot each rescan the remaining file. Known
    positive headers survive later refusal; losses never establish absence.
    """
    limits = limits or ObjCHeaderLimits()
    values = (limits.source_chars, limits.header_chars, limits.nesting,
              limits.methods, limits.events, limits.identifier_chars,
              limits.selector_chars, limits.output_chars, limits.physical_lines)
    if any(type(value) is not int or value < 1 for value in values):
        return ObjCHeaderResult(losses=("objc-header-invalid-limits",))
    if len(code) > limits.source_chars:
        return ObjCHeaderResult(losses=("objc-header-source-limit",))
    if code.count("\n") + 1 > limits.physical_lines:
        return ObjCHeaderResult(losses=("objc-header-line-limit",))
    if (len(c_function_starts) > limits.events
            or any(type(pos) is not int or not 0 <= pos <= len(code) for pos in c_function_starts)
            or any(left > right for left, right in zip(c_function_starts, c_function_starts[1:]))):
        return ObjCHeaderResult(losses=("objc-header-invalid-boundaries",))
    events: list[tuple[re.Match[str], int]] = []
    line = 1
    previous = 0
    scan_end = len(code)
    event_limit = False
    for event in _EVENT.finditer(code):
        if len(events) >= limits.events:
            scan_end = event.start()
            event_limit = True
            break
        line += code.count("\n", previous, event.start())
        previous = event.start()
        events.append((event, line))
    headers: list[ObjCMethodHeader] = []
    losses: set[str] = {"objc-header-event-limit"} if event_limit else set()
    container = ""
    output_chars = 0
    for index, (event, line) in enumerate(events):
        directive = event.group("directive")
        if directive:
            container = ""
            if directive == "implementation":
                end = code.find("\n", event.end(), min(len(code), event.end() + 1024))
                end = len(code) if end < 0 and len(code) <= event.end() + 1024 else end
                match = _IMPLEMENTATION.fullmatch(code, event.end(), end) if end >= 0 else None
                if match is not None:
                    container = match.group(1)
                    if "(" in match.group():
                        container += " (" + (match.group(2) or "") + ")"
                    if len(container) > limits.identifier_chars:
                        container = ""
                        losses.add("objc-container-display-limit")
                else:
                    losses.add("objc-container-unmodelled")
            continue
        if len(headers) >= limits.methods:
            losses.add("objc-header-method-limit")
            break
        start = event.start("sign")
        boundary = events[index + 1][0].start() if index + 1 < len(events) else scan_end
        next_c = bisect.bisect_right(c_function_starts, start)
        if next_c < len(c_function_starts):
            boundary = min(boundary, c_function_starts[next_c])
        end = min(boundary, start + limits.header_chars)
        parsed, loss = _parse(code, start, end, limits)
        if parsed is None:
            if loss:
                losses.add("objc-header-work-limit" if end < boundary else loss)
            continue
        name, selector, brace = parsed
        truncated = len(selector) > limits.selector_chars
        if truncated:
            selector = selector[:max(0, limits.selector_chars - len(_TRUNCATION))] + _TRUNCATION
            selector = selector[:limits.selector_chars]
            losses.add("objc-selector-display-limit")
        size = len(name) + len(selector) + len(container)
        if output_chars + size > limits.output_chars:
            losses.add("objc-header-output-limit")
            break
        output_chars += size
        headers.append(ObjCMethodHeader(name, selector, event.group("sign"), start,
                                        line, brace, container, truncated))
    return ObjCHeaderResult(tuple(headers), tuple(sorted(losses)))
