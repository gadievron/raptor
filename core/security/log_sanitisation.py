r"""Log-output sanitisation for untrusted strings.

When RAPTOR logs a string that may contain attacker-influenced content —
scanned-repo filenames in argv, subprocess stderr / ASAN bug-type, CONNECT
hosts from the egress proxy's clients, SARIF/finding metadata — raw ANSI
escape sequences and other non-printable characters can:

  - Inject terminal escapes when an operator is watching live log output:
    colour flips, window-title spoofing, cursor-movement that overwrites
    prior lines with forged "all-clear" entries.
  - Corrupt line-oriented or JSON-structured log files (raw newlines,
    control bytes inside what the reader expects is one record).
  - Hide evidence from post-incident review by re-rendering log text.

`escape_nonprintable()` replaces such characters with `\xHH` so downstream
log consumers see inert, reviewable text. `has_nonprintable()` is the
predicate form for callers that prefer to reject the input outright (e.g.
the egress proxy's CONNECT-target parser fails-closed with a 400 Bad
Request rather than logging an escaped version of the bad target).

Python's `str.isprintable()` is the classifier — True for all ASCII
0x20-0x7E plus every Unicode codepoint whose general category is not
Cc/Cf/Cn/Co/Cs/Zl/Zp. ESC (0x1b), NUL, CR, LF, BEL, C1 controls
(0x80-0x9F), and Unicode line/paragraph separators are all rejected.

The label-preserving excerpting contract
----------------------------------------
For MIXED-AUTHORITY text artifacts — a trusted writer's label/marker
lines interleaved with untrusted quoted content (the dispatch
child-tail log is the canonical member) — escaping is necessary but
not sufficient. `escape_nonprintable(preserve_newlines=True)` passes
printable newlines through, so untrusted content can contain lines
SHAPED like the writer's own labels, and a windowed excerpt can drop
the genuine label while keeping the forged one. Three rules:

  1. Authority travels out-of-band. Facts the trusted side knows
     (exit status, ran/failed, timeout) are structured record fields;
     consumers re-emit them from parsed state, never recover them
     from artifact bytes.
  2. Tail windows re-attach the head. An excerpt of a mixed-authority
     artifact keeps the writer-authored line 1 plus an explicit
     elision marker — never a bare ``[-N:]`` over the whole document.
  3. In-band markers must be forgery-evident: either nonce-stamped
     (the dark_verify harness sentinel / merge_fence record-nonce
     precedents) or with untrusted body lines quoted/indented so
     marker-shaped lines cannot sit at column 0.

Single-field tail slices into structured records (a wholly-untrusted
``stderr_tail`` value) are NOT the class: there is no co-resident
authority to drop. Per-record log-line escaping keeps its documented,
weaker guarantee — only that no control byte reaches the TTY.
"""

from __future__ import annotations


_STRUCTURAL_WHITESPACE = frozenset(('\n', '\t'))


def escape_nonprintable(s: str, *, preserve_newlines: bool = False) -> str:
    r"""Return `s` with each non-printable character replaced by `\xHH`.

    Use this on any string that may contain attacker-influenced content
    before emitting it through `logging` (f-strings in log calls are the
    typical injection site) or writing it to a human-readable log file.

    Printable characters — including ASCII space and Unicode letters
    with legitimate non-ASCII categories — pass through unchanged.

    When `preserve_newlines` is True, ``\n`` and ``\t`` are kept as-is
    (they are structural in source code and multi-line prose). All other
    non-printable characters are still escaped.
    """
    # Printable plain strings need neither escaping nor reconstruction.
    # Keep subclasses and unusual flag values on the legacy path so
    # their iteration/truthiness behaviour remains unchanged.
    if type(s) is str and type(preserve_newlines) is bool and s.isprintable():
        return s
    if preserve_newlines:
        return "".join(
            c if c.isprintable() or c in _STRUCTURAL_WHITESPACE else _escape_char(c)
            for c in s
        )
    return "".join(
        c if c.isprintable() else _escape_char(c)
        for c in s
    )


def sanitise_for_terminal(
    s: str, *, max_len: int = 256, marker: str | None = None,
    preserve_newlines: bool = False,
) -> str:
    """Escape non-printables AND bound length — for attacker-influenced
    strings interpolated into operator-facing terminal output (e.g. the
    sandbox live-escalation stderr banners).

    `escape_nonprintable` alone is not enough there: printable content
    is unbounded (a hostile target can pick a 100 KB "hostname" or path
    to flood the operator's terminal, or to stuff instructions into a
    banner an LLM harness may later read), so the escaped string is
    truncated at `max_len` with an explicit elision marker rather than
    silently.

    ``marker`` overrides the default ``...[+N chars]`` elision marker
    (e.g. ``"…"`` for compact artifact fields whose readers pin the
    marker style). It must stay EXPLICIT — an empty marker would be
    silent truncation, which this helper exists to prevent — so empty
    strings are rejected.

    ``preserve_newlines`` passes through to :func:`escape_nonprintable`
    for multi-line prose surfaces (source excerpts, commit messages)
    where ``\n``/``\t`` are structural, not hostile.
    """
    if marker is not None and not marker:
        msg = "marker must be a non-empty string (silent truncation)"
        raise ValueError(msg)
    out = escape_nonprintable(s, preserve_newlines=preserve_newlines)
    if len(out) > max_len:
        out = out[:max_len] + (
            f"...[+{len(out) - max_len} chars]" if marker is None else marker
        )
    return out


def sanitise_exception_message(exc: BaseException, *, max_len: int = 256) -> str:
    """Escape and bound an exception message without letting formatting fail.

    Custom exceptions can raise from __str__ or return a non-string. Keep
    diagnostics best-effort with a fixed fallback, without trying repr or
    another rendering of the same object. Cancellation still propagates.
    """
    try:
        message = str(exc)
    except Exception:
        return sanitise_for_terminal("exception message unavailable", max_len=max_len)
    return sanitise_for_terminal(message, max_len=max_len)


#: Default bound for one untrusted value EMBEDDED inside a trusted
#: message skeleton (:func:`sanitise_excerpt`). Churn-prone limit —
#: rationale in both directions:
#:
#: * Not smaller: the longest values these messages legitimately embed
#:   — dotted schema paths, enum spellings, part filenames — run to
#:   ~100 characters, and existing per-filename terminal bounds already
#:   use 120; a tighter cap would elide legitimate values the reader
#:   needs whole to act on the message.
#: * Not larger: a message skeleton embeds up to two excerpts and the
#:   composed string may itself be bounded downstream (a quarantine
#:   reason record, a terminal line) — wider per-value slack lets two
#:   excerpts overflow that outer bound and elide the TRUSTED skeleton
#:   tail (e.g. an "(already contributed by ...)" attribution) instead
#:   of the untrusted excerpt.
EXCERPT_MAX_LEN = 120


def sanitise_excerpt(value: object, *, max_len: int = EXCERPT_MAX_LEN) -> str:
    """Escape + bound one attacker-influenced value for embedding inside
    a trusted message skeleton.

    The excerpt form of the :func:`sanitise_for_terminal` contract —
    same operation (escape non-printables, then truncate the escaped
    string with an explicit elision marker), different default bound
    and placement: :func:`sanitise_for_terminal` bounds a whole line at
    the moment it reaches a terminal, while this bounds a single
    untrusted VALUE at the moment it is interpolated into a message
    (lint errors, quarantine reasons, receipt fields). Messages built
    this way are safe on every downstream channel — terminal output,
    durable JSON records, and agent briefs that quote those records —
    because the untrusted content inside them is already inert and
    bounded at composition.

    Accepts any value (``str()`` applied first) so composition sites
    can pass producer-supplied JSON scalars directly.
    """
    return sanitise_for_terminal(str(value), max_len=max_len)


def _escape_char(c: str) -> str:
    o = ord(c)
    if o <= 0xFF:
        return f"\\x{o:02x}"
    if o <= 0xFFFF:
        return f"\\u{o:04x}"
    return f"\\U{o:08x}"


def has_nonprintable(s: str) -> bool:
    """Return True if any character of `s` is non-printable.

    Predicate form of `escape_nonprintable()` — callers use this to
    decide whether to reject input outright (fail-closed) rather than
    sanitising and continuing. The egress proxy's CONNECT parser uses
    this: a hostname with ESC in it is almost certainly hostile, and
    rejecting is a stronger signal than accepting a sanitised version.
    """
    return any(not c.isprintable() for c in s)
