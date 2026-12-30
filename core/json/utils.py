"""JSON utilities — load, save, and comment-stripping.

Centralises the json.loads(path.read_text()) and json.dump(f, indent=2)
patterns used across 60+ files, with consistent error handling and
serialization of Path/datetime objects.

The optional accelerated backend is MeteorJSON. The private ``_orjson`` name
is retained for existing backend controls; it never falls back to upstream orjson.
"""

from collections.abc import Iterator
import json
import logging
import math
import os
import types
from datetime import datetime
from pathlib import Path
from typing import Any

from core.atomic_fs import write_text_atomically
from core.source.gated import ReadBudgetExceededError
from core.source.gated import read_text_gated as _read_text_gated_impl

logger = logging.getLogger(__name__)

_orjson: types.ModuleType | None
try:
    import meteorjson as _orjson  # type: ignore[no-redef]
except ImportError:
    _orjson = None



def _parse_finite_float(token: str) -> float:
    """Keep exponent overflow out of strict readers' numeric results."""
    number = float(token)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number rejected")
    return number


def _loads(
    text: str | bytes | bytearray,
    *,
    parse_constant=None,
    allow_non_finite: bool = False,
) -> Any:
    """Parse JSON text, using MeteorJSON when available for speed.

    Historical orjson 3.11 observation: big integers became floats on that
    backend path. Exact arbitrary-precision integer identity remains a
    stdlib-only contract; accelerated parsing retains this conservative limit.
    orjson parses integer literals outside ``[-2**63, 2**64 - 1]`` as
    lossy IEEE-754 floats where stdlib ``json`` returns exact
    arbitrary-precision ints (probed on orjson 3.11:
    ``18446744073709551619`` → ``1.8446744073709552e+19``). orjson
    raises nothing for these, so there is no rejection to intercept,
    and detecting the loss would need a digit pre-scan of every input
    or a post-parse tree walk — a tax on every call to guard a value
    class no RAPTOR artifact carries as identity (ids here are string
    hashes/UUIDs; numeric fields are line numbers, counts, scores,
    epoch-second timestamps — all far inside 64 bits). The divergence
    is therefore documented and pinned by regression test
    (``test_utils.TestOrjsonBigIntDivergence``) instead of guarded.

    Callers that DO need exact >64-bit integers must not go through
    this fast path — use stdlib ``json`` directly or the stdlib-only
    ``core.json.bounded`` helpers.
    """
    if _orjson is not None and not allow_non_finite:
        # Fast path. NOTE: silently coerces ints outside the 64-bit
        # range to float — see the docstring before routing any
        # big-int-identity data through here.
        return _orjson.loads(text)
    return json.loads(text, parse_constant=parse_constant,
                      parse_float=None if allow_non_finite else _parse_finite_float)


#: Default byte budget every ``load_json`` / ``load_json_with_comments``
#: call pays unless the site sets its own. 256 MiB — the run-artifact
#: class (``core.coverage.record.RUN_ARTIFACT_MAX_BYTES`` aliases this
#: constant): generous enough that no legitimate RAPTOR artifact is
#: refused — the core/sarif chokepoint caps its own SARIF reads
#: tighter at 100 MiB, the SARIF reads outside that chokepoint take
#: exactly this default, and checklists, context maps, reports and
#: caches measure far smaller — while a planted multi-GiB
#: file — sparse plants cost the attacker no disk — is refused at the
#: fstat gate without ever being read. Trade-off, both directions:
#: LOWER would start refusing plausible large artifacts (huge-repo
#: SARIF/CodeQL exports approach the 100 MiB class) and turn the
#: default into a per-site tuning exercise; HIGHER stops bounding the
#: reader's memory in any useful way (a 1 GiB parse OOM-kills the
#: pipelines this budget exists to keep alive). Sites with a known
#: smaller artifact class should pass their own tighter ``max_bytes``;
#: the rare adjudicated huge-trusted-artifact reader uses
#: :func:`load_json_unbounded` with an inline justification.
DEFAULT_JSON_MAX_BYTES: int = 256 * 1024 * 1024


class _DefaultBudget:
    """Sentinel type: 'use :data:`DEFAULT_JSON_MAX_BYTES`'.

    A distinct type (not ``None``) so the default budget is resolved
    at CALL time from the module constant — tests can tighten the
    default via monkeypatch, and ``max_bytes=None`` keeps its
    explicit unbounded meaning for adjudicated pass-through plumbing.
    """


_USE_DEFAULT_BUDGET = _DefaultBudget()


class JsonBudgetExceededError(ReadBudgetExceededError):
    """JSON input exceeds its byte budget.

    Raised (never returned) so an over-budget payload can't be
    mistaken for an empty-but-valid document. The message always
    names the observed size and the budget.

    Subclasses :class:`core.source.gated.ReadBudgetExceededError`
    (itself a ``ValueError``) so call sites with an existing
    ``except ValueError`` / ``except json.JSONDecodeError``
    malformed-input path degrade the same way for over-budget input
    without new plumbing — while callers that want to report the
    refusal distinctly can catch the subclass. Defined here (not in
    ``core.json.bounded``, which re-exports it) so both the bounded
    helpers and :func:`loads` can raise it without an import cycle.
    """


def _orjson_default(obj: Any) -> Any:
    if isinstance(obj, Path):
        return str(obj)
    return str(obj)


#: Default read/write ceiling for ``re-database.json`` and its
#: sibling RE artifacts (domain-model, analysed-results reports).
#: Both directions of the trade-off matter here: the previous 64MiB
#: bound refused LEGITIMATE --decompile-all output (an import of a
#: large binary writes ~5KB/function of decompilation — tens of
#: thousands of functions cross 64MiB easily, so the importer wrote
#: an artifact its own consumers then rejected, and recovery was a
#: full re-import); the ceiling nonetheless STAYS — raised, not
#: removed — because whole-document json loading amplifies 4-8x in
#: memory, so an unbounded read of a corrupted or bloated cache is a
#: memory-exhaustion primitive. 512MiB ≈ 100k functions at the
#: observed density; targets beyond that need a storage-format change
#: (sharded / sqlite), not a bigger constant.
RE_DATABASE_MAX_BYTES_DEFAULT = 512 * 1024 * 1024


def _resolve_re_database_max_bytes() -> int:
    """Effective RE-database ceiling, with the operator env override.

    ``RAPTOR_REDB_MAX_BYTES`` exists for operators on large-memory
    hosts who accept the whole-document parse peak. Strictly
    validated: a positive integer, or the default — garbage, zero,
    and negative values warn and fall back rather than crashing or
    silently reading as unlimited.
    """
    raw = os.environ.get("RAPTOR_REDB_MAX_BYTES", "")
    if not raw:
        return RE_DATABASE_MAX_BYTES_DEFAULT
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value <= 0:
        logger.warning(
            "RAPTOR_REDB_MAX_BYTES=%r is not a positive integer — "
            "using the %d-byte default",
            raw, RE_DATABASE_MAX_BYTES_DEFAULT,
        )
        return RE_DATABASE_MAX_BYTES_DEFAULT
    if value > 64 * 1024 * 1024 * 1024:
        # Accepted by design (the override IS the large-memory escape
        # hatch), but a >64GiB whole-document parse budget is almost
        # certainly a typo'd unit — say so loudly rather than fail.
        logger.warning(
            "RAPTOR_REDB_MAX_BYTES=%d exceeds 64GiB — accepting, but "
            "a whole-document JSON parse at this size can exhaust "
            "memory (4-8x amplification); check the value's unit",
            value,
        )
    return value


#: Resolved once at import so every reader AND the write-side guards
#: see the same effective value for the process lifetime — consumers
#: import THIS name (never copy the value) so the sites cannot drift
#: apart again. NOTE for test authors: some consumers bind this name
#: at their own module import (e.g. the ghidra context-injection
#: reader and the binary-study CLI), others at call time — override
#: the CONSUMER's module attribute in tests, not this one, when
#: exercising a specific site's bound.
RE_DATABASE_MAX_BYTES = _resolve_re_database_max_bytes()


def _reject_non_finite(token: str) -> Any:
    """`parse_constant` callback rejecting JSON5-ish ``NaN``/``Infinity``.

    Stdlib `json` accepts the literal tokens ``NaN``, ``Infinity``, and
    ``-Infinity`` by default — strictly an extension to RFC 8259, but
    enabled out of the box. Once those land in a Python float, every
    downstream `int(...)` / range check has to defend against
    ``OverflowError`` and ``ValueError`` (``int(float('inf'))`` raises
    ``OverflowError``; ``int(float('nan'))`` raises ``ValueError``;
    comparisons against NaN are silently False), and forgetting that
    branch leaks an unrelated exception type to a caller whose
    ``except (OSError, ValueError)`` doesn't cover it.

    Reject at parse time so corrupt or hostile config files surface
    as a clean ``json.JSONDecodeError`` (the existing handler) rather
    than as an arbitrary downstream crash.
    """
    msg = f"non-finite JSON constant rejected: {token}"
    raise ValueError(msg)


def _read_text_gated(
    p: Path,
    max_bytes: int | None,
    *,
    follow_symlinks: bool = True,
    descriptor_validator=None,
) -> str:
    """Open-then-fstat read for :func:`load_json`.

    The implementation is the promoted
    :func:`core.source.gated.read_text_gated` (single body — this
    module's loaders and non-JSON strict readers consume the same
    gates: fd-checked regularity, ``O_NONBLOCK`` FIFO refusal, fstat
    budget check re-checked after a capped read). Budget refusals are
    raised as :class:`JsonBudgetExceededError` so this module's
    strict/lenient branches and every external catcher keep their
    contract; all other shapes (``ValueError`` for non-regular files,
    ``OSError``, ``UnicodeDecodeError``) pass through unchanged.
    ``follow_symlinks=False`` adds ``O_NOFOLLOW``, refusing a
    final-component symlink with ``ELOOP`` (an ``OSError``, so it
    rides the same strict/lenient contract).
    """
    descriptor_options = ({} if descriptor_validator is None else
                          {"descriptor_validator": descriptor_validator})
    return _read_text_gated_impl(
        p, max_bytes, follow_symlinks=follow_symlinks,
        budget_error=JsonBudgetExceededError,
        **descriptor_options,
    )


def load_json(
    path: str | Path,
    strict: bool = False,
    *,
    allow_non_finite: bool = False,
    max_bytes: int | None | _DefaultBudget = _USE_DEFAULT_BUDGET,
    follow_symlinks: bool = True,
    original_record_out: Path | None = None,
    original_record_required: bool = False,
) -> Any | None:
    r"""Load a JSON file.

    ``original_record_out`` is an internal strict-record run binding, not
    authority supplied by metadata. ``original_record_required`` carries an
    already observed selected file: disappearance then raises rather than
    becoming optional absence. It has no effect on unowned callers.
    Its actual original scope admits the
    opened file before payload; read/custody/retirement faults propagate even
    with strict=False. Parsing/BOM policy remains below. Only finite original
    metadata schema budgets up to256MiB are supported by that path. Its
    oversize/custody/read/retirement refusal propagates even with strict=False.

    Returns None if the file does not exist. If the file exists but is
    malformed or unreadable, behaviour depends on ``strict``:

    - strict=False (default): return None (for optional/best-effort files)
    - strict=True: raise the underlying exception (for required files)

    Reads with ``utf-8-sig`` to transparently handle UTF-8 BOM
    (`\ufeff` at the start of the file). Pre-fix utf-8 read passed
    the BOM straight to the JSON parser which rejected it with
    "Expecting value: line 1 column 1 (char 0)" — Windows-edited
    config files, files round-tripped through some text editors,
    and many JSON exports from Office tools all carry a BOM.
    `utf-8-sig` is a strict superset of `utf-8`: identical for
    BOM-less files, transparent for BOM-prefixed ones.

    ``allow_non_finite`` (keyword-only): opt in to accepting
    ``NaN``, ``Infinity``, ``-Infinity`` literals at parse time. Off by
    default — see ``_reject_non_finite`` for the threat model.
    Callers reading reports from upstream analysers that legitimately
    emit non-finite numeric scores (LLM confidence layers, certain
    fuzzers) opt in here so the parse doesn't reject the whole file
    on one NaN cell. Caller is then responsible for handling
    non-finite values downstream (treat-as-zero, skip, etc).

    ``max_bytes`` (keyword-only): byte budget for the file. The size
    is checked via ``stat()`` BEFORE any read, so an oversize file is
    rejected without ever being loaded into memory. An oversize file
    follows the malformed-file contract: ``strict=True`` raises
    ``ValueError``, ``strict=False`` warns and returns ``None``.
    Every call pays :data:`DEFAULT_JSON_MAX_BYTES` by default —
    run-dir artifacts live beside scanned-tree output, so the
    unbounded read must be the exception a caller spells out, never
    the default a caller forgets. Pass a tighter budget where the
    artifact class is known. ``None`` means unbounded and is reserved
    for :func:`load_json_unbounded` and adjudicated pass-through
    plumbing — every runtime spelling of either needs an inline
    ``json-unbounded:`` justification (enforced by
    ``.github/tests/test_load_json_budget_closure.py``).

    ``follow_symlinks`` (keyword-only): ``False`` opens with
    ``O_NOFOLLOW``, so a final-component symlink is refused with
    ``ELOOP`` and follows the malformed-file contract
    (``strict=True`` raises the ``OSError``, ``strict=False`` warns
    and returns ``None``). For trust-bearing files that are always
    written as regular files — a link in their place is a plant, not
    a configuration. The legacy (unowned) existence precheck still resolves links, so
    a DANGLING final-component link reads as "missing" (``None`` in
    both modes). Default ``True``: config loaders legitimately read
    through links.

    Backend note: parsing prefers orjson when installed; integer
    literals outside ``[-2**63, 2**64 - 1]`` then come back as lossy
    floats instead of exact ints (see :func:`_loads`). Callers that
    consume >64-bit integers as identity must use the stdlib-only
    ``core.json.bounded`` helpers instead.
    """
    if isinstance(max_bytes, _DefaultBudget):
        max_bytes = DEFAULT_JSON_MAX_BYTES
    if original_record_out is not None:
        # A run binding is not caller-issued authority: require the actual
        # live original verification scope even for optional absence.
        from core.audit._record_input import _original_input_owner
        _original_input_owner(original_record_out)
    p = Path(path)
    if original_record_out is None:
        if not p.exists():
            return None
    else:
        from core.audit._record_input import original_record_path_status
        if type(original_record_required) is not bool:
            raise ValueError("original metadata presence policy must be a bool")
        if not original_record_required and original_record_path_status(
                p, out_dir=original_record_out,
                follow_symlinks=follow_symlinks) is None:
            return None
    parse_constant = None if allow_non_finite else _reject_non_finite
    if original_record_out is not None:
        from core.audit._record_input import read_original_record_bytes
        # Native/custody/read/retirement failures stay OUTSIDE the lenient
        # parse boundary. They must not become absent optional metadata.
        raw = read_original_record_bytes(
            p, out_dir=original_record_out, max_bytes=max_bytes,
            nofollow=not follow_symlinks,
        )
        if strict:
            return _loads(
                raw.decode("utf-8-sig"), parse_constant=parse_constant,
                allow_non_finite=allow_non_finite,
            )
        try:
            return _loads(
                raw.decode("utf-8-sig"), parse_constant=parse_constant,
                allow_non_finite=allow_non_finite,
            )
        except (json.JSONDecodeError, ValueError, RecursionError) as e:
            logger.warning("load_json: failed to parse %s: %s", p, e)
            return None
    if strict:
        return _loads(
            _read_text_gated(p, max_bytes, follow_symlinks=follow_symlinks),
            parse_constant=parse_constant,
            allow_non_finite=allow_non_finite,
        )
    try:
        return _loads(
            _read_text_gated(p, max_bytes, follow_symlinks=follow_symlinks),
            parse_constant=parse_constant,
            allow_non_finite=allow_non_finite,
        )
    except (json.JSONDecodeError, ValueError, OSError, RecursionError) as e:
        # Pre-fix this returned None silently. Operators investigating
        # "why is my config not loading" had no signal — the file
        # existed, the function returned None, downstream code
        # crashed on missing data without any breadcrumb pointing
        # at the parse failure. Log at warning so a developer
        # debugging "missing data" sees the JSON error and the file
        # path; not error so legitimate optional/best-effort callers
        # don't trigger alarm.
        #
        # RecursionError is included because deeply-nested JSON
        # (>~500 levels) blows the Python recursion limit during
        # json.loads — caller should see the same warn-and-None
        # path as a JSONDecodeError rather than an uncaught crash.
        logger.warning("load_json: failed to parse %s: %s", p, e)
        return None


def load_json_unbounded(
    path: str | Path,
    strict: bool = False,
    *,
    allow_non_finite: bool = False,
) -> Any | None:
    """:func:`load_json` with the byte budget explicitly waived.

    The named opt-out of the capped-by-default read contract, for
    adjudicated readers of huge TRUSTED artifacts only — a file this
    process's own trust domain produced, whose legitimate size can
    exceed :data:`DEFAULT_JSON_MAX_BYTES`. Never for anything another
    principal can influence (target repos, importable archives,
    shared tmp): an unbounded read of a plantable file is exactly the
    OOM lever the default budget exists to remove.

    Every runtime call site must carry an inline justification
    comment on the call's first line::

        data = load_json_unbounded(path)  # json-unbounded: <why>

    enforced by ``.github/tests/test_load_json_budget_closure.py``
    over the runtime-source universe. Prefer ``load_json(...,
    max_bytes=<explicit larger cap>)`` when any bound can be named.
    """
    return load_json(  # json-unbounded: this IS the named opt-out
        path, strict, allow_non_finite=allow_non_finite, max_bytes=None,
    )


def loads(
    data: str | bytes | bytearray,
    *,
    max_bytes: int | None = None,
    allow_non_finite: bool = False,
    object_pairs_hook=None,
) -> Any:
    """Parse in-memory JSON text with an optional size gate.

    The string-level counterpart of :func:`load_json` for non-file
    sources — subprocess stdout, HTTP bodies, artifact lines — with
    the same backend (MeteorJSON when installed; see :func:`_loads` for
    the big-int divergence) and the same non-finite hardening.

    An optional ``object_pairs_hook`` validates or transforms object fields.
    Supplying it uses the stdlib decoder so the callback runs even when
    orjson is installed; default backend selection is unchanged.

    Strict contract: in-memory sources have no missing-file soft
    path, so every failure raises — ``JsonBudgetExceededError``
    (a ``ValueError`` subclass) when the input exceeds ``max_bytes``,
    ``json.JSONDecodeError`` / ``ValueError`` on malformed input or a
    rejected non-finite constant, ``RecursionError`` on pathological
    nesting. The budget gate runs BEFORE the parse: for ``bytes`` it
    is exact; for ``str`` it counts characters (a lower bound on the
    UTF-8 byte length — the string is already materialised, so the
    gate's job is bounding parse cost, which scales with length).

    A single leading UTF-8 BOM is stripped (both ``str`` and
    ``bytes``), mirroring ``load_json``'s ``utf-8-sig`` tolerance —
    the backends otherwise disagree on BOM-prefixed input. Bytes are
    expected to be UTF-8.
    """
    if max_bytes is not None and len(data) > max_bytes:
        unit = "bytes" if isinstance(data, (bytes, bytearray)) else "characters"
        msg = (
            f"JSON input is {len(data)} {unit} — exceeds the "
            f"{max_bytes}-byte budget; refusing to parse"
        )
        logger.warning("%s", msg)
        raise JsonBudgetExceededError(msg)
    if isinstance(data, (bytes, bytearray)):
        if data[:3] == b"\xef\xbb\xbf":
            data = data[3:]
    elif data[:1] == "\ufeff":
        data = data[1:]
    parse_constant = None if allow_non_finite else _reject_non_finite
    if object_pairs_hook is not None:
        return json.loads(data, object_pairs_hook=object_pairs_hook,
                          parse_constant=parse_constant,
                          parse_float=None if allow_non_finite else _parse_finite_float)
    return _loads(
        data, parse_constant=parse_constant, allow_non_finite=allow_non_finite,
    )


def _strip_json_comments(text: str) -> str:
    r"""Strip ``//`` and ``#`` comments from JSON text, respecting strings.

    Handles full-line comments, inline trailing comments, and comment
    characters inside quoted strings (e.g. ``"url": "https://x.com"``
    or ``"color": "#fff"``).

    `in_string` state persists across line boundaries. Pre-fix the
    state was reset per line, so a multi-line string (legal in JSON5
    via `\\\n` line continuations and accepted by tolerant parsers
    like simdjson; common in human-edited config) lost track of the
    in-string context at line breaks. A `//` or `#` inside the
    spanning string was then incorrectly treated as a comment start
    and the rest of that line was stripped — corrupting the value.
    """
    result = []
    in_string = False  # persists across lines
    for line in text.split('\n'):  # line-model: config text; a surviving \r is JSON whitespace and comment cuts drop it
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == '\\' and in_string:
                i += 2
                continue
            if ch == '"':
                in_string = not in_string
            elif not in_string:
                if ch == '/' and line[i:i + 2] == '//':
                    line = line[:i]
                    break
                if ch == '#':
                    line = line[:i]
                    break
            i += 1
        result.append(line)
    return '\n'.join(result)


def load_json_with_comments(
    path: str | Path,
    *,
    max_bytes: int | None | _DefaultBudget = _USE_DEFAULT_BUDGET,
    object_pairs_hook=None,
    _descriptor_validator=None,
    on_error=None,
) -> Any | None:
    """Load a JSON file that may contain ``//`` or ``#`` comments.

    Strips full-line and inline comments before parsing, while
    preserving comment characters inside quoted strings. Used for
    config files (e.g. ``tuning.json``, ``models.json``). Returns
    None on missing file or parse error.

    ``object_pairs_hook`` optionally validates object fields (for example,
    rejecting duplicates). When supplied, parsing uses the stdlib decoder
    so the hook runs even when orjson is installed.

    Refusal semantics mirror :func:`load_json` (non-strict form),
    checked BEFORE any read:

    - Regular files only: a FIFO stats as 0 bytes (passing any size
      gate) and then BLOCKS the reader forever — a plantable hang
      for every consumer of files in another principal's write
      grant. Symlink-to-regular still resolves (stat follows);
      symlink-to-FIFO is refused with the FIFO.
    - ``max_bytes`` (keyword-only): byte budget; an oversize file is
      refused without ever being loaded into memory. Defaults to
      :data:`DEFAULT_JSON_MAX_BYTES` (same capped-by-default contract
      as :func:`load_json`); ``None`` means unbounded and needs the
      same inline ``json-unbounded:`` justification.

    Both refusals warn and return ``None`` — the same contract as a
    parse failure, which every caller already tolerates.

    ``on_error`` is called with the exception of a file that exists but
    cannot be read or parsed, instead of the warning. What it raises
    reaches the caller.
    """
    if isinstance(max_bytes, _DefaultBudget):
        max_bytes = DEFAULT_JSON_MAX_BYTES
    p = Path(path)
    if on_error is None and not p.exists():
        return None
    try:
        # Gated read on the OPEN fd (shared with load_json): the
        # earlier hand-rolled gate here stat'ed BY NAME and then
        # read BY NAME — a file swapped for a FIFO between the two
        # calls hung the consumer forever (the FIFO has no writer),
        # and a file grown after the stat was buffered and parsed
        # whole, past any max_bytes budget (no post-read re-check).
        # ``_read_text_gated`` fstats the fd it reads, refuses
        # non-regular files without blocking (O_NONBLOCK), re-checks
        # the budget after a capped read, and decodes utf-8-sig (BOM
        # tolerance for config files round-tripped through Windows
        # editors). Its ValueError/OSError refusals land in the
        # warn-and-return-None handler below — the same contract as
        # a parse failure, which every caller already tolerates.
        descriptor_options = ({} if _descriptor_validator is None else
                              {"descriptor_validator": _descriptor_validator})
        text = _read_text_gated(p, max_bytes, **descriptor_options)
        stripped = _strip_json_comments(text)
        if not stripped.strip():
            return None
        if object_pairs_hook is not None:
            return json.loads(stripped, object_pairs_hook=object_pairs_hook,
                              parse_constant=_reject_non_finite,
                              parse_float=_parse_finite_float)
        return _loads(stripped, parse_constant=_reject_non_finite)
    except (json.JSONDecodeError, ValueError, OSError, RecursionError) as e:
        if on_error is None:
            logger.warning("load_json_with_comments: failed to parse %s: %s", p, e)
        elif not isinstance(e, (FileNotFoundError, NotADirectoryError)):
            on_error(e)
        return None


class _RaptorEncoder(json.JSONEncoder):
    """JSON encoder that handles Path and datetime objects."""

    def default(self, obj):
        if isinstance(obj, Path):
            return str(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        # Fallback: stringify unknown types (matches the default=str pattern
        # used by several callers before centralisation)
        try:
            return super().default(obj)
        except TypeError:
            return str(obj)


def _reject_non_finite_floats(data: Any) -> None:
    """Raise ``ValueError`` if *data* contains a NaN/Infinity float.

    Parity guard for the orjson save path: the stdlib branch passes
    ``allow_nan=False`` so ``json.dumps`` raises on non-finite floats,
    but orjson has no equivalent strict knob — it silently serialises
    NaN/Infinity as ``null``. Whether a write raised or quietly
    corrupted a numeric field then depended on which JSON library
    happened to be installed. Pre-scan (iterative, so deep structures
    can't blow the recursion limit) and raise the same exception type
    with the stdlib's message so both paths behave identically.

    Values inside containers the encoder stringifies wholesale
    (arbitrary objects via ``default=``) are out of scope on both
    paths — the stdlib encoder never sees them as floats either.

    Self-referential containers raise the stdlib's circular-reference
    ``ValueError`` here rather than looping: a container re-entered
    while still on the active descent path would otherwise be re-pushed
    forever, hanging the save. Tracking is enter/exit (ids leave the
    active set once a container's children are drained), so shared
    non-cyclic references — the shapes the stdlib encoder serialises
    happily — never trip it; only true cycles do, matching the stdlib
    branch in both directions.
    """
    active: set[int] = set()
    _EXIT = object()
    stack: list[Any] = [data]
    while stack:
        obj = stack.pop()
        if obj is _EXIT:
            active.discard(stack.pop())
            continue
        # bool is an int, never a float — no special-casing needed.
        if isinstance(obj, float):
            if not math.isfinite(obj):
                msg = (
                    "Out of range float values are not JSON compliant: "
                    f"{obj!r}"
                )
                raise ValueError(msg)
        # set/frozenset are NOT descended: both encoder arms stringify
        # them wholesale (orjson via default=, the stdlib via
        # _RaptorEncoder.default), so a non-finite float inside one
        # never reaches float encoding on either path — descending here
        # made the orjson arm raise where the stdlib arm serialised.
        # Tuples stay: both arms encode them as arrays.
        elif isinstance(obj, (dict, list, tuple)):
            if id(obj) in active:
                raise ValueError("Circular reference detected")
            active.add(id(obj))
            stack.append(id(obj))
            stack.append(_EXIT)
            if isinstance(obj, dict):
                stack.extend(obj.keys())
                stack.extend(obj.values())
            else:
                stack.extend(obj)


def dumps_canonical(data: Any) -> str:
    """Serialise *data* to the repo's canonical JSON byte form.

    THE ONLY ``dumps`` that MAC / hash / content-address call sites may
    use (enforced by ``.github/scripts/check_canonical_json.py``).
    Always stdlib ``json`` — never orjson, never configurable — with
    the exact option pin::

        json.dumps(data, sort_keys=True, separators=(",", ":"),
                   default=str)

    Large hash inputs can consume iterencode_canonical instead; it yields
    the same frozen bytes without joining the complete document.

    This byte-matches the review-journal MAC canonical form
    (``core/coverage/journal_mac.row_sha256``): key order and
    whitespace never vary, arbitrary objects stringify via
    ``default=str``, and non-ASCII escapes via the ``ensure_ascii``
    default. Tokens minted at version N are verified at version N+1,
    so this form is frozen FOREVER — byte drift here flips every
    previously-minted artifact to "tampered" and invalidates every
    digest-keyed cache built on it.

    Deliberately NOT pinned: ``allow_nan``. The stdlib default (emit
    the non-RFC ``NaN`` / ``Infinity`` tokens) is part of the frozen
    byte contract — journal-MAC rows minted over payloads containing
    a non-finite float must verify forever, so this helper must keep
    producing the same bytes for them. New callers should reject
    non-finite floats before canonicalising rather than rely on that
    token form.

    orjson is never eligible here: it emits raw UTF-8 where the
    stdlib escapes (``caf\\u00e9`` vs ``café``), refuses int keys and
    >64-bit ints the stdlib accepts, and has no custom-separator
    support — any of which silently forks the canonical bytes on
    hosts where orjson happens to be installed.
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def iterencode_canonical(data: Any) -> Iterator[bytes]:
    """Yield the frozen canonical JSON bytes without joining the document.

    Concatenated bytes exactly match dumps_canonical(data).encode("ascii").
    Chunks are at most 64 KiB. The stdlib encoder can still materialize one
    escaped string value or a dictionary's sorted items, so peak allocation
    depends on those values rather than being a constant-memory guarantee.
    It follows the Python iterator's recursion limit; failed streams are
    incomplete and must not be used as identities.
    """
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), default=str)
    for part in encoder.iterencode(data):
        if len(part) <= 64 * 1024:
            yield part.encode("ascii")
        else:
            for offset in range(0, len(part), 64 * 1024):
                yield part[offset:offset + 64 * 1024].encode("ascii")


def dumps_display(
    data: Any,
    *,
    indent: int | None = 2,
    sort_keys: bool = False,
) -> str:
    """Serialise *data* for human / LLM eyes (terminal output, log
    lines, prompt embeds, LLM tool-return strings, report snippets).

    Display contract: the returned string is READ, never re-parsed
    programmatically, never hashed, never byte-compared. Callers that
    need stable bytes want :func:`dumps_canonical` (MAC/hash lanes) or
    :func:`save_json` (artifact files) instead. Because no consumer
    depends on exact bytes, this helper is free to use orjson when
    installed (measured 5-7x faster on pretty dumps of real RAPTOR
    artifacts) and to differ cosmetically between the two encoders
    (compact-mode separators, non-finite float rendering).

    ``ensure_ascii=False`` on the stdlib branch — prompts and reports
    should show readable UTF-8, not ``\\uXXXX`` escapes (orjson always
    emits raw UTF-8, so the branches agree).

    Path / datetime / arbitrary objects stringify via the same
    encoder hooks as :func:`save_json`. Inputs orjson cannot encode
    (int keys beyond ``OPT_NON_STR_KEYS``, ints outside 64 bits,
    structures past its depth limit) fall back to the stdlib branch
    rather than raising — a display helper must be total on anything
    the repo can throw at it.

    Args:
        indent: 2 (default, pretty) or ``None`` (single line) or any
            other stdlib indent. orjson only accelerates ``2``/``None``;
            other indents take the stdlib branch.
        sort_keys: sort object keys for stable-looking output
            (cosmetic only — never rely on the bytes).
    """
    if _orjson is not None and indent in (2, None):
        opt = _orjson.OPT_NON_STR_KEYS
        if indent == 2:
            opt |= _orjson.OPT_INDENT_2
        if sort_keys:
            opt |= _orjson.OPT_SORT_KEYS
        try:
            return _orjson.dumps(
                data, option=opt, default=_orjson_default,
            ).decode("utf-8")
        except TypeError:
            # orjson-only refusals (>64-bit ints, exotic keys, depth
            # limit) — the stdlib branch below handles them all.
            pass
    return json.dumps(
        data,
        indent=indent,
        sort_keys=sort_keys,
        ensure_ascii=False,
        cls=_RaptorEncoder,
    )


def dumps_artifact(
    data: Any,
    *,
    indent: int | None = 2,
    sort_keys: bool = False,
    ensure_ascii: bool = False,
) -> str:
    """Serialise *data* as artifact JSON — :func:`save_json` without
    the file write.

    For callers that need the serialised string rather than a file:
    embedding a JSON document inside a larger artifact, writing through
    an already-open file object, string-returning ``to_json()``
    serializers, or writers that add their own framing. The artifact
    contract matches ``save_json``: the output is stable *JSON* (any
    reader parses it back to the same data), but the exact bytes are
    NOT contractual — hash / byte-compare consumers must use
    :func:`dumps_canonical` instead (enforced by
    ``.github/scripts/check_canonical_json.py``).

    Non-finite floats (NaN, Infinity) raise ``ValueError`` on BOTH
    encoder paths, exactly like ``save_json``: the stdlib branch via
    ``allow_nan=False``, the orjson branch via the same pre-scan
    (orjson would otherwise silently emit ``null``). Path / datetime /
    arbitrary objects stringify via the same encoder hooks as
    ``save_json``.

    No trailing newline — callers writing whole files add ``"\\n"``
    themselves (or use ``save_json``, which owns the newline AND the
    atomic tempfile+rename write).

    Args:
        indent: 2 (default — the repo's artifact form) or ``None``
            (compact — no inter-token whitespace; both encoder arms
            agree on ``(",", ":")`` separators) or any other stdlib
            indent. orjson accelerates ``2`` and ``None``; every other
            indent takes the stdlib branch. Compact matters wherever a
            byte-budgeted reader caps the artifact: indented
            serialization can exceed budgets a compact encoding of the
            same data fits.
        sort_keys: sort object keys. Cosmetic on this surface (stable
            operator diffs) — never a byte contract. Only supported
            for str-keyed objects: with non-str keys the sort order
            differs between encoders (orjson sorts the stringified
            keys, the stdlib sorts the raw values), and MIXED-type
            keys raise ``TypeError`` on the stdlib branch only.
        ensure_ascii: ``True`` forces the stdlib branch (orjson cannot
            escape non-ASCII) — for writers that pin ASCII-safe output
            by intent, e.g. the sandbox security-telemetry files.
    """
    if _orjson is not None and indent in (2, None) and not ensure_ascii:
        _reject_non_finite_floats(data)
        opt = _orjson.OPT_NON_STR_KEYS
        if indent == 2:
            opt |= _orjson.OPT_INDENT_2
        if sort_keys:
            opt |= _orjson.OPT_SORT_KEYS
        try:
            return _orjson.dumps(
                data, option=opt, default=_orjson_default,
            ).decode("utf-8")
        except TypeError:
            # orjson-only refusals (>64-bit ints, exotic keys, depth
            # limit) — the stdlib branch below handles them all.
            pass
    return json.dumps(
        data,
        indent=indent,
        # indent=None means COMPACT. The stdlib's indent=None default
        # separators are (", ", ": ") — spaced, not compact, and
        # disagreeing with orjson's compact form. Pin (",", ":") so
        # both arms emit whitespace-free output: byte-budgeted readers
        # cap on serialized size, and a spaced encoding wastes budget
        # a compact encoding of the same data does not.
        separators=(",", ":") if indent is None else None,
        sort_keys=sort_keys,
        ensure_ascii=ensure_ascii,
        cls=_RaptorEncoder,
        allow_nan=False,
    )


def _json_chunks(data: Any, *, sort_keys: bool) -> Iterator[bytes]:
    """Encode artifact JSON without materializing the complete output string."""
    encoder = _RaptorEncoder(indent=2, sort_keys=sort_keys, ensure_ascii=False, allow_nan=False)
    parts, characters = [], 0
    for part in encoder.iterencode(data):
        parts.append(part)
        characters += len(part)
        if characters >= 64 * 1024:
            yield "".join(parts).encode("utf-8")
            parts.clear()
            characters = 0
    parts.append("\n")
    yield "".join(parts).encode("utf-8")


def save_json(
    path: str | Path,
    data: Any,
    mode: int | None = None,
    *,
    sort_keys: bool = False,
    stream: bool = False,
    _descriptor_scope=None,
) -> None:
    """Save data as pretty-printed JSON. Handles Path/datetime serialization.

    Non-finite floats (NaN, Infinity) raise ``ValueError`` on BOTH
    encoder paths: the stdlib branch via ``allow_nan=False``, the
    orjson branch via a pre-scan (orjson would otherwise silently
    write ``null``).

    Delegates to :func:`core.atomic_fs.write_text_atomically` — the shared
    primitive owns the tempfile + fsync + rename + parent-dir fsync dance,
    plus O_EXCL/O_NOFOLLOW tempfile hardening.

    Atomic write: threat models, checklists, run reports, project state —
    every JSON produced through this helper is an operator-facing artefact
    where a torn write (interrupt, power loss, sigkill) surfaces as
    "path exists but fails to parse" on the next read.

    Args:
        path: Destination file path. The parent directory is created if
              missing (by ``write_text_atomically``).
        data: Object to serialise. Path, datetime, and other non-JSON
              types are stringified via the encoder's default hook.
        mode: Optional POSIX file permission bits (e.g. 0o600). When set,
              the mode is installed on the tempfile before rename — no
              chmod-after-rename window.
        stream: encode incrementally with the stdlib encoder and a bounded
              output buffer, preserving atomic writes and error handling.
              Memory use is bounded by that buffer plus the largest encoded
              scalar. The default keeps the existing serializer selection.
        sort_keys: sort object keys. Cosmetic (stable operator diffs
              across runs) — never a byte contract; hash/byte-compare
              lanes use :func:`dumps_canonical`. Str-keyed objects
              only (see the same caveat on :func:`dumps_artifact`).
    """
    descriptor_options = ({} if _descriptor_scope is None else
                          {"_descriptor_scope": _descriptor_scope})
    if stream:
        from core.atomic_fs import write_bytes_atomically
        write_bytes_atomically(
            path, _json_chunks(data, sort_keys=sort_keys), mode=mode,
            tmp_prefix=".~savejson-", **descriptor_options,
        )
        return
    if _orjson is not None:
        _reject_non_finite_floats(data)
        opt = _orjson.OPT_INDENT_2 | _orjson.OPT_NON_STR_KEYS
        if sort_keys:
            opt |= _orjson.OPT_SORT_KEYS
        try:
            content = _orjson.dumps(
                data, option=opt, default=_orjson_default,
            ).decode("utf-8") + "\n"
        except TypeError:
            # orjson-only refusals (>64-bit ints, exotic keys, depth
            # limit) — the stdlib branch below handles them all.
            content = _stdlib_artifact_dumps(data, sort_keys=sort_keys)
    else:
        content = _stdlib_artifact_dumps(data, sort_keys=sort_keys)
    write_text_atomically(path, content, mode=mode, tmp_prefix=".~savejson-", **descriptor_options)


def _stdlib_artifact_dumps(data: Any, *, sort_keys: bool) -> str:
    """stdlib arm of ``save_json`` (shared by the orjson-refusal
    fallback): indent=2, newline-terminated, non-finite floats raise.

    ``ensure_ascii=False`` for branch parity: orjson always emits raw
    UTF-8, so the stdlib arm must too — otherwise the same save_json
    call writes ``café`` on hosts with orjson and ``caf\\u00e9``
    without it. Both forms parse identically; artifact bytes are not
    contractual (hash lanes pin :func:`dumps_canonical`), so aligning
    on readable UTF-8 is safe and makes the encoder invisible.
    """
    return json.dumps(
        data, indent=2, sort_keys=sort_keys, ensure_ascii=False,
        cls=_RaptorEncoder, allow_nan=False,
    ) + "\n"
