"""Function-level reachability resolver.

Answers "is qualified-function ``X.Y.Z`` actually called from this
project?" using the call-graph data captured by
:mod:`core.inventory.call_graph` and stored in the inventory
artefact.

The resolver is language-agnostic. The first-cut data producer
(``call_graph.extract_call_graph_python``) is Python-only, so
non-Python files contribute neither evidence-for nor evidence-
against — they're skipped as "no data". Other-language consumers
get added when a producer for that language ships.

## Verdict semantics

  * ``CALLED`` — at least one call site in non-test project code
    demonstrably resolves to the queried qualified name via its
    file's import map.
  * ``NOT_CALLED`` — no call site resolves to the qualified name,
    AND no file with a tail-name candidate has an indirection flag
    (``getattr`` / ``importlib.import_module`` / ``__import__`` /
    wildcard import) that could plausibly mask such a call.
  * ``UNCERTAIN`` — no call site resolves, but at least one file
    that could plausibly call this function uses indirection. We
    refuse to claim NOT_CALLED in that case.

Consumers translate UNCERTAIN to "do not downgrade severity" — it's
the safe choice for security work, where false-confidence in
non-reachability is the worst outcome.

## Out of scope (UNCERTAIN by design — documented, not "fix
later")

  * Decorator-driven dispatch, plugin registries, dynamic
    ``setattr`` injection.
  * Method dispatch on subclassed instances (e.g. subclass
    ``requests.Session``, override ``get``). This is *module-
    function* reachability, not method-resolution-order
    reachability.
  * String-based reflective dispatch beyond ``getattr`` /
    ``importlib`` / ``__import__`` (eval / exec / pickle / RPC).
  * Cross-package re-exports the resolver hasn't been told about.
    A package that re-exports ``requests.utils.extract_zipped_paths``
    as ``mypkg.helpers.ezp`` won't be matched on the
    ``mypkg.helpers.ezp`` qualified name unless the inventory
    captures the re-export — and at first cut, it doesn't.
  * Cross-file string-literal ``getattr`` dispatch. ``file_a.py``
    holds ``getattr(obj, "foo")(...)`` where ``obj`` is an instance
    of a class in ``file_b.py``. The masking signal is per-file,
    and ``file_a.py`` is not in the static reverse closure of
    ``file_b.py::Klass.foo`` (the getattr call site isn't a
    resolved edge), so the dead-island claim against ``Klass.foo``
    can't see ``file_a``'s confounding dispatch. UNCERTAIN-safe
    only when ``Klass.foo`` is reachable through some non-getattr
    edge; pure-getattr-only consumers of an internal API are the
    blind spot.

If the consumer cares about any of those, CodeQL's call-graph
queries are the right tool — at the cost of a ~30s DB build.
This resolver is meant to be sub-second.

## Test-file exclusion

By default, files matching a test path pattern (``tests/``,
``test_*.py``, ``*_test.py``, ``conftest.py``) are NOT counted as
evidence-for. ``mock.patch("requests.get")`` mentions a qualified
name without calling it; counting test-file uses as CALLED would
keep severities pinned high purely because the project has good
test coverage. Pass ``exclude_test_files=False`` to opt out.
"""

from __future__ import annotations

import logging
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Union
from collections.abc import Iterable

from . import _reach_cache
from core.inventory.call_graph import (
    INDIRECTION_BRACKET_DISPATCH,
    INDIRECTION_DUNDER_IMPORT,
    INDIRECTION_DYNAMIC_IMPORT,
    INDIRECTION_EVAL,
    INDIRECTION_MACRO_EXPANSION,
    INDIRECTION_INCOMPLETE_PARSE,
    INDIRECTION_UNRESOLVED_CALL,
    INDIRECTION_FN_POINTER,
    INDIRECTION_GETATTR,
    INDIRECTION_GETATTR_OPAQUE,
    INDIRECTION_IMPORTLIB,
    INDIRECTION_REFLECT,
    INDIRECTION_WILDCARD_IMPORT,
)

logger = logging.getLogger(__name__)


class Verdict(str, Enum):
    """Reachability verdict for a queried qualified name."""
    CALLED = "called"
    NOT_CALLED = "not_called"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True)
class ReachabilityResult:
    """Verdict plus diagnostic detail.

    ``evidence`` lists the (file_path, line) pairs that demonstrate
    a CALLED verdict — empty for NOT_CALLED / UNCERTAIN. Consumers
    can surface these to operators ("called from src/handler.py:42").

    ``uncertain_reasons`` lists ``(file_path, indirection_flag)``
    pairs that explain UNCERTAIN — e.g.
    ``[("src/dynamic.py", "getattr")]`` says we couldn't rule out a
    call because that file uses ``getattr``-by-name dispatch.
    """
    verdict: Verdict
    evidence: tuple[tuple[str, int], ...] = ()
    uncertain_reasons: tuple[tuple[str, str], ...] = ()


# Test-file pattern. Matches paths that look like pytest /
# unittest / nose conventions — covers ``tests/x.py``,
# ``tests/sub/x.py``, ``test_x.py``, ``x_test.py``, ``conftest.py``,
# and the conventional ``tests`` directory at any depth.
_TEST_FILE_PATTERN = re.compile(
    r"(^|/)("
    r"tests?/.*|"
    r"test_[^/]+\.(?:py|c|cc|cpp|go|rs|js|ts)|"
    r"[^/]+_test\.(?:py|c|cc|cpp|go|rs|js|ts)|"
    r"conftest\.py"
    r")$"
)


# Languages whose extractor records ``#include`` headers in the file's
# imports map (``imports["foo"] = "foo.h"``) rather than name bindings.
# A header entry never shadows a same-file function definition, so the
# same-file bare-name fast-path must not treat it as one.
_HEADER_IMPORT_LANGS = frozenset({"c", "cpp"})


# Indirection flags that can mask a static "not called" claim.
# Python flags first; JS flags second. The resolver doesn't
# distinguish — any present flag → file is a confounder when it
# also mentions the target tail name.
_MASKING_FLAGS: set[str] = {
    INDIRECTION_GETATTR,
    INDIRECTION_GETATTR_OPAQUE,
    INDIRECTION_IMPORTLIB,
    INDIRECTION_DUNDER_IMPORT,
    INDIRECTION_WILDCARD_IMPORT,
    INDIRECTION_BRACKET_DISPATCH,
    INDIRECTION_DYNAMIC_IMPORT,
    INDIRECTION_EVAL,
    INDIRECTION_MACRO_EXPANSION,
    INDIRECTION_INCOMPLETE_PARSE,
    INDIRECTION_UNRESOLVED_CALL,
    INDIRECTION_REFLECT,
    INDIRECTION_FN_POINTER,
}

# Subset of ``_MASKING_FLAGS`` whose dispatcher has no recorded tail
# name — the runtime target is genuinely unknown and could be ANY
# function in the file's reverse closure. ``INDIRECTION_GETATTR`` is
# NOT here because a literal ``getattr(obj, "foo")(...)`` records
# ``"foo"`` in ``getattr_targets``; ``_file_masks_target`` checks
# that list and taints only the matching target. Wildcard-import
# (``from x import *``) is also outside this set — both ``function_called``
# and ``_file_masks_target`` route it through ``_wildcard_could_provide``
# to narrow per-target (the entry-reachability path derives the target's
# module from its file path so the heuristic applies there too).
_OPAQUE_MASKING_FLAGS: set[str] = {
    INDIRECTION_GETATTR_OPAQUE,
    INDIRECTION_IMPORTLIB,
    INDIRECTION_DUNDER_IMPORT,
    INDIRECTION_BRACKET_DISPATCH,
    INDIRECTION_DYNAMIC_IMPORT,
    INDIRECTION_EVAL,
    INDIRECTION_MACRO_EXPANSION,
    INDIRECTION_INCOMPLETE_PARSE,
    INDIRECTION_UNRESOLVED_CALL,
    INDIRECTION_REFLECT,
    # C/C++ ``(*fp)(...)`` / known-fn-pointer-var calls: the extractor
    # records the POINTER VARIABLE's name in the chain, never the
    # dispatched target's, so the runtime target is genuinely unknown
    # — a fn-pointer-dispatched static was reading a confident
    # no_path_from_entry. OPAQUE by the set's own definition (no
    # recorded tail name for the target). Residual: the 1-hop
    # ``function_called`` branch still gates non-wildcard masking on
    # a tail-name mention, which a pure ``fp = my_static; ... fp()``
    # file never has — closing that needs address-taken extraction
    # in the call-graph layer.
    INDIRECTION_FN_POINTER,
}


@dataclass(frozen=True)
class _FunctionCalledIndex:
    """Inverse index over ``inventory['files']`` so ``function_called``
    can narrow the per-call file iteration from O(N_files) to
    O(N_candidates_for_target).

    Built once per inventory; ``function_called`` reuses across the
    many (dep × affected_function) queries every SCA function-level
    tier emits. Pre-fix the bare loop scanned all ~30k Grafana files
    for every query — 8 tiers × dozens of deps × multiple affected
    funcs/dep = tens of millions of file-record walks, the dominant
    cost of a 12-min reach stage. Indexed: only the small set of
    files that mention the target gets the per-file check.

    Conservatism: each bucket is over-inclusive, never under. A file
    in a bucket still pays the full per-file branch logic; a file
    NOT in any bucket has zero possible match under the existing
    semantics. False positives only cost cycles, not correctness.

    Buckets use sorted ``Tuple[int, ...]`` rather than ``FrozenSet[int]``
    — for the typical Grafana-shape distribution (64% of tokens hold
    one file, 27% hold 2–5) the tuple cuts per-bucket overhead from
    ~232 bytes (frozenset header + hash table) to ~64 bytes (tuple
    header). The consumer in ``function_called`` only iterates each
    bucket once into a set union; tuple iteration is faster than set
    iteration anyway, so there's no perf cost.
    """

    # token (module head / dotted prefix / func tail / fully-qualified
    # dotted chain / getattr-target name) → file indices that mention
    # it in some role function_called might consult.
    files_by_token: dict[str, tuple[int, ...]]
    # Files with any non-wildcard masking flag — visited regardless
    # of token bucket so the indirection branch can yield UNCERTAIN
    # when ``file_mentions_tail`` matches the query.
    files_with_non_wildcard_masking: tuple[int, ...]
    # Files with a wildcard import — visited so the wildcard branch
    # can yield UNCERTAIN via ``_wildcard_could_provide``.
    files_with_wildcard_import: tuple[int, ...]
    # U4: function name → file paths whose function-like macro bodies
    # invoke it (C/C++). A function reachable only via such a macro reads
    # NOT_CALLED in the static graph (tree-sitter doesn't expand macros);
    # the resolver maps a hit here to UNCERTAIN. Global membership —
    # consulted independent of the per-token candidate buckets, because
    # the macro-defining file may not otherwise mention the target.
    macro_targets: dict[str, tuple[str, ...]] = field(default_factory=dict)
    go_package_values: dict[tuple[str, str], dict[str, frozenset[str]]] = field(default_factory=dict, kw_only=True)


# Keyed on ``id(inventory)``; identity-checked on read so a fresh
# inventory dict reusing the address of a GC'd one doesn't return
# the wrong index. Capped — matches the ``_INDEX_CACHE`` policy
# already used by ``callers_of`` / ``callees_of``.
# OrderedDict + move_to_end-on-hit so eviction drops the least-
# recently-USED entry (same LRU pattern as ``_INDEX_CACHE``) — a plain
# dict's ``next(iter())`` eviction always dropped the FIRST-inserted
# slot regardless of use.
_FN_CALLED_INDEX_CACHE: OrderedDict[
    int, tuple[dict[str, Any], _FunctionCalledIndex],
] = OrderedDict()
_FN_CALLED_INDEX_CACHE_MAX = 8
_FN_CALLED_INDEX_CACHE_LOCK = threading.Lock()

# Inverse index for ``binary_oracle_absent`` / ``binary_call_edge_present``
# lookups — without it, each accessor call walks every file × every item
# of the inventory (O(N_files × N_items)). On a 30k-file inventory with
# thousands of findings that's 100M file-walks per analysis pass; with
# the index each call is hash-lookup-fast (adversarial review P1-C-2).
# Map shape: ``{normalised_path: {name: [item, item, ...]}}``.
# LRU (OrderedDict + move_to_end), same pattern as ``_INDEX_CACHE``.
_BO_ITEM_INDEX_CACHE: OrderedDict[
    int, tuple[dict[str, Any], dict[str, dict[str, list[dict[str, Any]]]]],
] = OrderedDict()
_BO_ITEM_INDEX_CACHE_MAX = 8
_BO_ITEM_INDEX_CACHE_LOCK = threading.Lock()


def _build_bo_item_index(
    inventory: dict[str, Any],
) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Walk the inventory ONCE and build the
    ``{path: {name: [item, ...]}}`` map. List values handle the in-
    file name-collision case (static helpers / overloads / #if-#else
    branches recorded as multiple items)."""
    out: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for file_record in inventory.get("files", []) or []:
        if not isinstance(file_record, dict):
            continue
        rec_path = file_record.get("path")
        if not isinstance(rec_path, str):
            continue
        normalised = rec_path.replace("\\", "/")
        by_name: dict[str, list[dict[str, Any]]] = out.setdefault(
            normalised, {})
        for item in file_record.get("items") or []:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if not isinstance(name, str):
                continue
            by_name.setdefault(name, []).append(item)
    return out


def _get_bo_item_index(
    inventory: dict[str, Any],
) -> dict[str, dict[str, list[dict[str, Any]]]]:
    inv_id = id(inventory)
    with _BO_ITEM_INDEX_CACHE_LOCK:
        cached = _BO_ITEM_INDEX_CACHE.get(inv_id)
        if cached is not None and cached[0] is inventory:
            _BO_ITEM_INDEX_CACHE.move_to_end(inv_id)
            return cached[1]
        if cached is not None:
            _BO_ITEM_INDEX_CACHE.pop(inv_id, None)
    idx = _build_bo_item_index(inventory)
    with _BO_ITEM_INDEX_CACHE_LOCK:
        _BO_ITEM_INDEX_CACHE[inv_id] = (inventory, idx)
        while len(_BO_ITEM_INDEX_CACHE) > _BO_ITEM_INDEX_CACHE_MAX:
            _BO_ITEM_INDEX_CACHE.popitem(last=False)
    return idx


# Dotted-prefix fan-out cap for one import bound. Materialising every
# prefix of a bound with L segments allocates O(L²) characters — one
# planted 80KB import line (20k single-letter segments) cost 1.6GB of
# peak allocation at index build, and the growth is quadratic in the
# line length (hostile-repo OOM of the analysis process). Real module
# paths sit far below 32 segments; a bound past the cap indexes its
# first 32 prefixes + the full bound + the tail AND joins the
# always-considered masking bucket so index narrowing can never hide
# the file from a deeper-prefix lookup (over-inclusive — the per-file
# branch re-derives everything from the file's actual imports/flags,
# so membership only costs cycles, never correctness).
_MAX_IMPORT_BOUND_SEGMENTS = 32


def _regex_source_call_loss(file_record: dict) -> bool:
    """Current regex-only producers cannot establish call-graph absence.

    Physical names/spans are useful review units, but these languages have
    no admitted semantic call-graph producer. A legacy or caller-supplied
    placeholder graph must not upgrade their completeness. Its positive
    observations can still be considered independently below.
    """
    return file_record.get("language") in ("shell", "perl", "objc", "asm")


def _unresolved_call_loss(cg: dict) -> bool:
    """Unrepresented calls are loss evidence, never invented graph edges."""
    return bool(cg.get("unresolved_calls") or cg.get("unresolved_call_observations") or cg.get("unresolved_calls_omitted")
                or cg.get("unresolved_parse_incomplete")
                or "unresolved_call" in (cg.get("indirection") or []))


def _go_package_key(file_record: dict) -> tuple[str, str] | None:
    graph = file_record.get("call_graph") or {}
    package = graph.get("package_name")
    if graph.get("graph_quality_schema") != 1 or not isinstance(package, str) or not package:
        return None
    path = (file_record.get("path") or "").replace("\\", "/")
    return path.rpartition("/")[0], package


def _go_package_value_index(files: list) -> dict:
    """Captured declarations only; directories with equal package names differ."""
    values: dict = {}
    for record in files:
        if not isinstance(record, dict):
            continue
        key = _go_package_key(record)
        if key is None:
            continue
        path = (record.get("path") or "").replace("\\", "/")
        for definition in (record.get("call_graph") or {}).get("definitions", []):
            if definition.get("kind") == "package_value":
                values.setdefault(key, {}).setdefault(definition["name"], set()).add(path)
    return {key: {name: frozenset(paths) for name, paths in names.items()}
            for key, names in values.items()}


def _go_is_package_value(file_record: dict, name: str, values: dict) -> bool:
    graph = file_record.get("call_graph") or {}
    if name in (graph.get("imports") or {}):
        return False  # imports are file-scoped and shadow sibling package values
    origins = values.get(_go_package_key(file_record), {}).get(name, ())
    # _test.go declarations do not enter production builds. Test callers may
    # see both; production callers must retain their independent direct edges.
    path = (file_record.get("path") or "").replace("\\", "/")
    return bool(origins) and (_is_test_file(path)
                             or any(not _is_test_file(origin) for origin in origins))


def _go_package_value_call(file_record: dict, call: dict, values: dict) -> bool:
    chain = call.get("chain") or []
    return bool(call.get("callee_status") == "known" and chain
                and _go_is_package_value(file_record, chain[0], values))


def _build_function_called_index(
    inventory: dict[str, Any],
) -> _FunctionCalledIndex:
    files = inventory.get("files") or []
    files_by_token: dict[str, set[int]] = {}
    non_wildcard: set[int] = set()
    wildcard: set[int] = set()
    macro_targets: dict[str, set[str]] = {}
    go_package_values = _go_package_value_index(files)

    def _add(token: str, i: int) -> None:
        if not token:
            return
        files_by_token.setdefault(token, set()).add(i)

    for i, fr in enumerate(files):
        if not isinstance(fr, dict):
            continue
        if (fr.get("language") in _NAMESPACE_LANGUAGES
                or _go_graph_loss(fr, go_package_values) or _regex_source_call_loss(fr)):
            non_wildcard.add(i)
        cg = fr.get("call_graph")
        if not cg:
            continue
        if _unresolved_call_loss(cg):
            non_wildcard.add(i)
        # Imports: target_module matches `bound == target_module`,
        # `bound == target_dot_func`, or `bound.startswith(
        # target_module + ".")`. Indexing every dotted prefix of
        # ``bound`` covers all three (fan-out capped — see
        # _MAX_IMPORT_BOUND_SEGMENTS).
        for bound in (cg.get("imports") or {}).values():
            if not isinstance(bound, str) or not bound:
                continue
            parts = bound.split(".")
            capped = len(parts) > _MAX_IMPORT_BOUND_SEGMENTS
            n_prefixes = min(len(parts), _MAX_IMPORT_BOUND_SEGMENTS)
            for k in range(1, n_prefixes + 1):
                _add(".".join(parts[:k]), i)
            if capped:
                _add(bound, i)
                # Deeper-prefix lookups would miss the token buckets —
                # keep the file always-considered instead of ever
                # letting narrowing read it as "no possible role".
                non_wildcard.add(i)
            # Tail of the import name is what
            # ``file_mentions_tail`` checks against — index the
            # final segment too so target_func lookups hit it.
            _add(parts[-1], i)
        # Calls: chain tail + fully-qualified dotted chain.
        for call in (cg.get("calls") or []):
            chain = call.get("chain") or []
            if not chain:
                continue
            _add(chain[-1], i)
            if len(chain) >= 2:
                _add(".".join(chain), i)
        # getattr literals.
        for name in (cg.get("getattr_targets") or []):
            _add(name, i)
        # Indirection flags split into the two buckets the resolver
        # treats differently.
        flags = set(cg.get("indirection") or [])
        if (flags & _MASKING_FLAGS) - {INDIRECTION_WILDCARD_IMPORT}:
            non_wildcard.add(i)
        if INDIRECTION_WILDCARD_IMPORT in flags:
            wildcard.add(i)
        # U4: function-like-macro call targets (C/C++).
        mpath = fr.get("path") or ""
        for name in (cg.get("macro_call_targets") or []):
            macro_targets.setdefault(name, set()).add(mpath)

    return _FunctionCalledIndex(
        files_by_token={
            k: tuple(sorted(v)) for k, v in files_by_token.items()
        },
        files_with_non_wildcard_masking=tuple(sorted(non_wildcard)),
        files_with_wildcard_import=tuple(sorted(wildcard)),
        macro_targets={
            k: tuple(sorted(v)) for k, v in macro_targets.items()
        },
        go_package_values=go_package_values,
    )


def _get_function_called_index(
    inventory: dict[str, Any],
) -> _FunctionCalledIndex:
    inv_id = id(inventory)
    with _FN_CALLED_INDEX_CACHE_LOCK:
        cached = _FN_CALLED_INDEX_CACHE.get(inv_id)
        if cached is not None and cached[0] is inventory:
            _FN_CALLED_INDEX_CACHE.move_to_end(inv_id)
            return cached[1]
        if cached is not None:
            _FN_CALLED_INDEX_CACHE.pop(inv_id, None)
    idx = _build_function_called_index(inventory)
    with _FN_CALLED_INDEX_CACHE_LOCK:
        _FN_CALLED_INDEX_CACHE[inv_id] = (inventory, idx)
        while len(_FN_CALLED_INDEX_CACHE) > _FN_CALLED_INDEX_CACHE_MAX:
            _FN_CALLED_INDEX_CACHE.popitem(last=False)
    return idx


def _go_receiver_unbound(file_record, call) -> bool:
    """A Go selector whose source facts cannot bind its root to a package.

    This is negative evidence only. Legacy omission retains legacy semantics,
    never proves that the new lexical scan ran. Malformed explicit markers
    cannot turn uncertain ownership into a definitive import binding.
    """
    chain = call.get("chain")
    return (file_record.get("language") == "go" and isinstance(chain, list)
            and len(chain) >= 2 and call.get("receiver_unbound", False) is not False)


def _go_unbound_receiver_tails(file_record) -> set[str]:
    return {call["chain"][-1] for call in (file_record.get("call_graph") or {}).get("calls", ())
            if _go_receiver_unbound(file_record, call)}


def _js_formal_root_unbound(file_record, call) -> bool:
    """Negative formal-root fact; absence on legacy graphs is not fresh proof."""
    chain = call.get("chain")
    return (file_record.get("language") in ("javascript", "typescript", "tsx")
            and isinstance(chain, list) and bool(chain)
            and call.get("receiver_unbound", False) is not False)


def _java_formal_import_root_unbound(file_record, call) -> bool:
    """A Java formal value cannot prove the identically named type import."""
    chain = call.get("chain")
    return (file_record.get("language") == "java" and isinstance(chain, list)
            and len(chain) >= 2
            and call.get("receiver_unbound", False) is not False)


def _import_root_unproved(file_record, call) -> bool:
    return (_go_receiver_unbound(file_record, call)
            or _js_formal_root_unbound(file_record, call)
            or _java_formal_import_root_unbound(file_record, call))


def _python_scoped_import_vetoes(file_record) -> frozenset[int] | None:
    """Negative-only join of existing Python scoped rows to raw call objects.

    None means an explicit channel is incomplete: only import-rooted routes
    become unproved. Legacy omission retains legacy semantics. Object ids are
    ephemeral lookup keys after the original call-index/row validation, never
    serialised identities or a substitute for source geometry.
    """
    if file_record.get("language") != "python":
        return frozenset()
    cg = file_record.get("call_graph")
    if not isinstance(cg, dict) or not any(key in cg for key in (
            "scoped_import_calls", "scoped_import_receipt", "scoped_import_loss")):
        return frozenset()
    imports = cg.get("imports")
    if not isinstance(imports, dict) or len(imports) > 65536:
        return None
    if not imports:
        return frozenset()  # this proof only vetoes flat import bindings
    calls = cg.get("calls")
    if not isinstance(calls, list) or len(calls) > 65536:
        return None
    from core.inventory.call_graph import (
        _normalise_scoped_import_channel, _scoped_import_rows_match,
    )
    sites, receipt, loss = _normalise_scoped_import_channel(cg)
    if receipt is None or loss or not _scoped_import_rows_match(sites, calls):
        return None
    targets = {site["call_index"]: site["import_target"] for site in sites}
    vetoes = set()
    for position, call in enumerate(calls):
        if not isinstance(call, dict):
            return None
        chain = call.get("chain")
        if (not isinstance(chain, list) or not chain
                or not isinstance(chain[0], str) or chain[0] not in imports):
            continue
        target = targets.get(position)
        # Missing covered identity, explicit empty target, or a nearer scoped
        # import disagreeing with the flat map cannot prove that flat binding.
        expected = (_resolve_callee_chain(chain, imports)
                    if all(isinstance(part, str) for part in chain) else None)
        if (not target or expected is None or expected.qualified_name != target):
            vetoes.add(id(call))
    return frozenset(vetoes)


def _python_eager_default_observations(file_record) -> dict[int, str]:
    """Matched positive default observations for function_called ONLY.

    Empty scoped rows still never establish a named-body caller edge.
    Missing, malformed or incomplete optional data adds no positive fact.
    """
    if file_record.get("language") != "python":
        return {}
    cg = file_record.get("call_graph")
    if not isinstance(cg, dict):
        return {}
    calls, imports = cg.get("calls"), cg.get("imports")
    if not isinstance(calls, list) or len(calls) > 65536 or not isinstance(imports, dict):
        return {}
    from core.inventory.call_graph import (
        _normalise_scoped_import_channel, _scoped_import_rows_match,
        _normalise_python_eager_default_import,
    )
    sites, receipt, loss = _normalise_scoped_import_channel(cg)
    if receipt is None or loss or not _scoped_import_rows_match(sites, calls):
        return {}
    observed = {}
    for site in sites:
        index = site["call_index"]
        call = calls[index]
        if site["import_target"] or not isinstance(call, dict):
            continue
        chain = call.get("chain")
        target = _normalise_python_eager_default_import(
            call.get("python_eager_default_import"), chain, call.get("caller"), call.get("line"))
        if target is None or call.get("receiver_unbound", False) is not False:
            continue
        binding = imports.get(chain[0])
        if (type(binding) is not str or not binding or binding.startswith('.')
                or not all(part.isidentifier() for part in binding.split('.'))):
            continue
        if '.'.join([binding, *chain[1:]]) == target:
            observed[id(call)] = target
    return observed


def _python_import_call_vetoed(file_record, call, vetoes) -> bool:
    if vetoes is not None:
        return id(call) in vetoes
    imports = (file_record.get("call_graph") or {}).get("imports")
    chain = call.get("chain")
    return (file_record.get("language") == "python" and isinstance(imports, dict)
            and isinstance(chain, list) and bool(chain)
            and isinstance(chain[0], str) and chain[0] in imports)


def _unbound_import_tails(file_record, *, python_vetoes=frozenset()) -> set[str]:
    tails: set[str] = set()
    cg = file_record.get("call_graph") or {}
    imports = cg.get("imports")
    for call in cg.get("calls", ()):
        python_veto = _python_import_call_vetoed(file_record, call, python_vetoes)
        if not (_import_root_unproved(file_record, call) or python_veto):
            continue
        chain = call["chain"]
        if not all(isinstance(part, str) and part for part in chain):
            continue
        tails.add(chain[-1])
        if ((_js_formal_root_unbound(file_record, call) or python_veto) and len(chain) == 1
                and isinstance(imports, dict)):
            # A shadowed named-import alias may spell callback while the
            # candidate imported symbol is run. This is potential uncertainty,
            # never an exact binding or a guessed namespace/default export.
            bound = imports.get(chain[0])
            if isinstance(bound, str):
                # Inspect at most the bounded symbol suffix, not an arbitrarily
                # long module prefix already retained by the original producer.
                separator = bound.rfind(".", max(0, len(bound) - 4096))
                if 0 <= separator < len(bound) - 1:
                    tails.add(bound[separator + 1:])
    return tails


def _js_unbound_alias_could_have_tail(file_record, tail: str) -> bool:
    """Query-width comparison when a mapped symbol exceeds stored-tail budget.

    Compare against an existing import string without copying its potentially
    long suffix or scanning its module prefix. This is potential uncertainty,
    never a namespace/default-export binding or an exact call edge.
    """
    cg = file_record.get("call_graph")
    if not isinstance(cg, dict) or not isinstance(tail, str) or not tail:
        return False
    imports = cg.get("imports")
    if not isinstance(imports, dict):
        return False
    for call in cg.get("calls", ()):
        if not isinstance(call, dict) or not _js_formal_root_unbound(file_record, call):
            continue
        chain = call["chain"]
        if len(chain) != 1 or not isinstance(chain[0], str):
            continue
        bound = imports.get(chain[0])
        if not isinstance(bound, str):
            continue
        start = len(bound) - len(tail)
        if start > 0 and bound[start - 1] == "." and bound.endswith(tail):
            return True
    return False


def function_called(
    inventory: dict[str, Any],
    qualified_name: str,
    *,
    exclude_test_files: bool = True,
) -> ReachabilityResult:
    """Determine whether ``qualified_name`` is called by the project
    described by ``inventory``.

    ``inventory`` is the dict shape emitted by
    :func:`core.inventory.build_inventory` — has a top-level
    ``files`` list, each entry potentially carrying a
    ``call_graph`` field (Python files only at first cut).

    ``qualified_name`` is dotted, e.g.
    ``"requests.utils.extract_zipped_paths"``. Bare function name
    (no dots) is treated as a top-level module function in an
    unknown module — useful only for builtins (``"open"``) and
    raises ``ValueError`` because the resolver can't validate
    against an empty import-chain prefix.
    """
    if not qualified_name or "." not in qualified_name:
        msg = (
            "qualified_name must be dotted (module.function); got "
            f"{qualified_name!r}"
        )
        raise ValueError(msg)

    target_parts = qualified_name.split(".")
    target_func = target_parts[-1]
    target_module_parts = target_parts[:-1]
    target_module = ".".join(target_module_parts)

    evidence: list[tuple[str, int]] = []
    uncertain_reasons: list[tuple[str, str]] = []

    target_dot_func = f"{target_module}.{target_func}"
    target_module_dot = target_module + "."

    # Narrow the file iteration to those the inverse index says
    # could possibly match. Buckets:
    #   - ``target_module`` token: file's imports mention it (as a
    #     prefix or full match) — feeds the case-1 import-bound check.
    #   - ``target_func`` token: file has a call whose chain tail
    #     matches, or imports the bare name, or uses the name as a
    #     getattr literal — feeds cases 2, 3, and 4 (file_mentions_tail).
    #   - ``qualified_name`` token: file has a fully-qualified
    #     dotted-chain call exactly matching — feeds case 3 directly.
    #   - non-wildcard masking files: always considered for case 4.
    #   - wildcard-import files: always considered for the wildcard
    #     branch.
    # Files NOT in any of those buckets have no possible role under
    # the existing per-file branches, so dropping them is semantic-
    # preserving.
    files = inventory.get("files") or []
    index = _get_function_called_index(inventory)
    candidate_idx: set[int] = set()
    candidate_idx.update(
        index.files_by_token.get(target_module, ()),
    )
    candidate_idx.update(
        index.files_by_token.get(target_func, ()),
    )
    candidate_idx.update(
        index.files_by_token.get(qualified_name, ()),
    )
    candidate_idx.update(index.files_with_non_wildcard_masking)
    candidate_idx.update(index.files_with_wildcard_import)

    namespace_environment = None
    namespace_physical_names = {}
    for i in sorted(candidate_idx):
        file_record = files[i]
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        if exclude_test_files and _is_test_file(path):
            continue
        if _go_graph_loss(file_record, index.go_package_values):
            uncertain_reasons.append((path, "go_graph_identity_loss"))
            if (file_record.get("call_graph") or {}).get("graph_quality_schema") != 1:
                continue
        if _regex_source_call_loss(file_record):
            uncertain_reasons.append((path, "source_call_graph_unavailable"))
        cg = file_record.get("call_graph")
        if not cg:
            if file_record.get("language") in _NAMESPACE_LANGUAGES:
                uncertain_reasons.append((path, "namespace_lookup_incomplete"))
            continue
        if _unresolved_call_loss(cg):
            uncertain_reasons.append((path, "unresolved_call"))
        if file_record.get("language") in _NAMESPACE_LANGUAGES:
            if namespace_environment is None:
                namespace_environment = _namespace_environment(
                    inventory, _get_or_build_index(inventory, exclude_test_files=exclude_test_files))
                namespace_physical_names = {fn: d["qualified_name"] for records in namespace_environment[1].values()
                                            for fn, d in records}
            if _namespace_global_loss(cg):
                uncertain_reasons.append((path, "namespace_lookup_incomplete"))
            for call in cg.get("calls", []):
                targets, complete = _namespace_call_targets(file_record, call, namespace_environment)
                names = [namespace_physical_names.get(t) if isinstance(t, InternalFunction) else t.qualified_name
                         for t in targets]
                if file_record.get("language") == "php":
                    names = [name.casefold() if name else name for name in names]
                    requested_name = qualified_name.casefold()
                else:
                    requested_name = qualified_name
                if complete and requested_name in names:
                    evidence.append((path, int(call.get("line") or 0)))
                elif not complete and ((call.get("chain") or [])[-1:] == [target_func]
                        or (file_record.get("language") == "php" and call.get("chain")
                            and call["chain"][-1].casefold() == target_func.casefold())):
                    uncertain_reasons.append((path, "namespace_lookup_unresolved"))
            continue
        imports = cg.get("imports") or {}
        calls = cg.get("calls") or []
        if cg.get("graph_quality_schema") == 1:
            if any(call.get("callee_status") == "candidate"
                   and (call.get("chain") or [])[-1:] == [target_func] for call in calls):
                uncertain_reasons.append((path, "go_interface_method_candidate"))
            calls = [call for call in calls if call.get("callee_status") == "known"
                     and not _go_package_value_call(file_record, call, index.go_package_values)]
        flags = set(cg.get("indirection") or [])
        python_vetoes = _python_scoped_import_vetoes(file_record)
        eager_defaults = _python_eager_default_observations(file_record)
        if (target_func in _unbound_import_tails(file_record, python_vetoes=python_vetoes)
                or (len(target_func) >= 4096
                    and _js_unbound_alias_could_have_tail(file_record, target_func))):
            uncertain_reasons.append((path, "receiver_unbound"))

        getattr_targets = set(cg.get("getattr_targets") or [])

        # Fast-path skip: when no import in this file binds to
        # target_module (or its bare-name form), no call chain can
        # resolve to target. The indirection branch below still runs
        # because it depends only on target_func, not target_module.
        # For Go's istio-scale inventory (~770 files × ~3000 deps),
        # this drops _resolves_to invocations from 74M to ~hundreds —
        # the main istio-1.4 scan-perf fix (cProfile flagged
        # _resolves_to + its inner generator at >190s of 410s total).
        #
        # A bound module may also be a dotted ANCESTOR of
        # target_module: ``import numpy as np`` binds ``np`` →
        # ``numpy``, and ``np.linalg.solve(...)`` resolves through
        # ``_resolves_to`` (head ``np`` → ``numpy``, middle
        # ``linalg``) to target_module ``numpy.linalg``. Without the
        # ancestor test the fast-path skipped exactly the files the
        # slow path would have matched, reading aliased package calls
        # as NOT_CALLED.
        target_in_imports = False
        for bound in imports.values():
            if (bound in (target_module, target_dot_func)
                    or bound.startswith(target_module_dot)
                    or target_module.startswith(bound + ".")):
                target_in_imports = True
                break

        file_has_evidence = False
        if target_in_imports:
            for call in calls:
                if eager_defaults.get(id(call)) == qualified_name:
                    file_has_evidence = True
                    evidence.append((path, int(call.get("line", 0) or 0)))
                    continue
                if (_import_root_unproved(file_record, call)
                        or _python_import_call_vetoed(file_record, call, python_vetoes)):
                    continue
                chain = call.get("chain") or []
                if not chain:
                    continue
                if _resolves_to(chain, imports, target_module, target_func):
                    file_has_evidence = True
                    evidence.append((path, int(call.get("line", 0) or 0)))

        # Class-aware receiver_class fast-path: when the chain
        # tail is the target_func AND the call carries a
        # ``receiver_class``, synthesise the qualified name
        # ``<file_package>.<receiver_class>.<tail>`` and compare
        # against the target. This catches Java's implicit-this
        # (``helper()`` inside a class method), Ruby's
        # ``self.helper``, C#'s implicit-this, etc. — bare calls
        # the import-map path can't resolve because their head
        # isn't in imports.
        if not file_has_evidence:
            file_pkg = cg.get("package_name")
            for call in calls:
                if (_import_root_unproved(file_record, call)
                        or _python_import_call_vetoed(file_record, call, python_vetoes)):
                    continue
                chain = call.get("chain") or []
                if not chain or chain[-1] != target_func:
                    continue
                rc = call.get("receiver_class")
                if rc is None:
                    continue
                # Construct the resolved qualified name. For
                # languages with a declared package_name the form
                # is ``<pkg>.<Class>.<method>``. For languages
                # where the file IS the module (Python / JS /
                # Ruby class-less), fall back to path-derived form.
                candidates: list[str] = []
                if file_pkg:
                    candidates.append(f"{file_pkg}.{rc}.{target_func}")
                else:
                    candidates.extend(
                        _path_derived_module(path, rc, target_func),
                    )
                if qualified_name in candidates:
                    file_has_evidence = True
                    evidence.append((path, int(call.get("line", 0) or 0)))

        # Fully-qualified-call fast-path: when the chain itself
        # spells out the qualified name (e.g. C++ ``ns::Util::
        # helper()`` → chain ``["ns", "Util", "helper"]``, or Java
        # ``com.foo.Util.helper()``, or PHP ``\Foo\Bar::method()``),
        # the import map is bypassed entirely in source. The
        # import-map path can't see these; receiver_class isn't
        # set either. Strict equality of the joined dotted form
        # to the target catches them with no false-positive risk:
        # if the chain literally spells the target, it IS the
        # target. Most useful for C/C++ (no symbol-level imports)
        # and any cross-language fully-qualified call shape.
        if not file_has_evidence:
            for call in calls:
                if (_import_root_unproved(file_record, call)
                        or _python_import_call_vetoed(file_record, call, python_vetoes)):
                    continue
                chain = call.get("chain") or []
                if len(chain) >= 2 and ".".join(chain) == qualified_name:
                    file_has_evidence = True
                    evidence.append((path, int(call.get("line", 0) or 0)))

        # Same-file bare-name fast-path. When chain is
        # ``[target_func]`` AND this file's path-derived module
        # matches target_module, treat as a hit. The import-map
        # path can't address this case: a function defined in the
        # same file isn't "imported", so it has no import-map
        # entry for its name to resolve against.
        #
        # Particularly load-bearing for C/C++ (no symbol-level
        # imports for in-file functions) — pre-fix the resolver
        # said NOT_CALLED for every C bare-name same-file call,
        # which cascaded to false-negative reachability for any
        # function called only by another same-file function in
        # a longer reach chain. Also fixes the equivalent Python
        # / JS / Go / Rust gap when a same-file caller uses the
        # bare-name form.
        #
        # Defensive: skip when the bare name is shadowed by an
        # import in THIS file. The import-map path above is
        # authoritative for shadowed bare-name calls (Python
        # shadows the local def with the import at module scope;
        # JS / TS behaves the same with named-import binding).
        if not file_has_evidence:
            file_module = _file_path_to_module(path)
            # Stripped-form alias: a caller holding the legacy
            # collapsed convention queries ``pkg.helper`` for a
            # function defined in ``pkg/__init__.py`` — semantically
            # the same module, so match both spellings.
            if file_module is not None and file_module.endswith(".__init__"):
                stripped_module = file_module[: -len(".__init__")]
            else:
                stripped_module = None
            if target_module in (file_module, stripped_module):
                # The imports-shadowing skip below only applies where
                # the imports map records NAME BINDINGS (Python / JS-
                # style: an import binds the bare name, shadowing a
                # same-file def). The C/C++ extractor records
                # ``#include "foo.h"`` as ``imports["foo"] = "foo.h"``
                # — preprocessor text, not a binding — so a static C
                # function named after an included header (foo.c
                # includes foo.h and defines foo()) must still match
                # its same-file calls. Fail toward CALLED.
                imports_bind_names = (
                    (file_record.get("language") or "").lower()
                    not in _HEADER_IMPORT_LANGS
                )
                for call in calls:
                    if (_import_root_unproved(file_record, call)
                            or _python_import_call_vetoed(file_record, call, python_vetoes)):
                        continue
                    chain = call.get("chain") or []
                    if len(chain) != 1 or chain[0] != target_func:
                        continue
                    if imports_bind_names and chain[0] in imports:
                        continue
                    file_has_evidence = True
                    evidence.append(
                        (path, int(call.get("line", 0) or 0)),
                    )
                    break

        if file_has_evidence:
            continue

        # getattr / importlib / __import__ flags taint a file IFF
        # the file mentions the target tail name (chain tail, import
        # tail, or getattr literal). Wildcard imports are routed
        # through _wildcard_could_provide because they only mask
        # what their source module could plausibly export.
        non_wildcard_flags = (flags & _MASKING_FLAGS) - {
            INDIRECTION_WILDCARD_IMPORT,
        }

        # Lazy-compute file_mentions_tail — required only by the
        # non-wildcard indirection branch. Files without any non-
        # wildcard masking flag (the common case at istio scale,
        # ~770 files × ~3000 deps) skip the genexpr over ``calls``,
        # which was the hot path after the imports-fast-path fix.
        if non_wildcard_flags:
            file_mentions_tail = (
                bool(flags & {INDIRECTION_MACRO_EXPANSION, INDIRECTION_INCOMPLETE_PARSE, INDIRECTION_UNRESOLVED_CALL})
                or target_func in getattr_targets
                or any(
                    (c.get("chain") or [])[-1:] == [target_func]
                    for c in calls
                )
                or any(
                    qualified.split(".")[-1] == target_func
                    for qualified in imports.values()
                )
            )
            if file_mentions_tail:
                uncertain_reasons.extend((path, flag) for flag in sorted(non_wildcard_flags))

        # Wildcard masking has two plausibility signals. The import-
        # root heuristic (_wildcard_could_provide) needs SOME other
        # recorded import from the target's root package — but the
        # extractor drops the wildcard's own source module entirely,
        # so a file whose ONLY import is ``from mymod import *``
        # carries no such witness. Its tell is instead a BARE call to
        # the target's name that neither a recorded import nor a
        # local definition in this file binds: exactly what a
        # wildcard binding of ``target_func`` looks like. Without it
        # the file contributed nothing and the query read NOT_CALLED
        # with empty uncertain_reasons.
        if INDIRECTION_WILDCARD_IMPORT in flags and (
            _wildcard_could_provide(imports, target_module, target_func)
            or (
                target_func not in imports
                and not any(
                    isinstance(it, dict) and it.get("name") == target_func
                    for it in file_record.get("items") or []
                )
                and any(
                    (c.get("chain") or []) == [target_func]
                    for c in calls
                )
            )
        ):
            uncertain_reasons.append((path, INDIRECTION_WILDCARD_IMPORT))

    # U4: function-like-macro masking (C/C++). A function whose only
    # invocation is inside a macro body reads NOT_CALLED — tree-sitter
    # sees the macro name, not the expanded call. Map such targets to
    # UNCERTAIN (never suppress). Global membership: the macro-defining
    # file need not appear in the per-token candidate buckets, so this is
    # checked off the index directly. Skipped when direct evidence exists
    # (CALLED wins anyway) — but harmless either way since CALLED takes
    # precedence over uncertain_reasons below.
    for mpath in index.macro_targets.get(target_func, ()):
        if exclude_test_files and _is_test_file(mpath):
            continue
        uncertain_reasons.append((mpath, "func_like_macro"))

    if evidence:
        return ReachabilityResult(
            verdict=Verdict.CALLED,
            evidence=tuple(evidence),
            uncertain_reasons=tuple(uncertain_reasons),
        )
    if uncertain_reasons:
        return ReachabilityResult(
            verdict=Verdict.UNCERTAIN,
            uncertain_reasons=tuple(uncertain_reasons),
        )
    return ReachabilityResult(verdict=Verdict.NOT_CALLED)


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


def _resolves_to(
    chain: list[str],
    imports: dict[str, str],
    target_module: str,
    target_func: str,
) -> bool:
    """Return True iff ``chain`` (in this file's namespace) refers to
    ``target_module.target_func``.

    Two main shapes:

    1. Bare-name call: ``ezp(...)`` → ``chain == ["ezp"]``. Resolve
       via ``imports[chain[0]]`` and require it equal the full
       ``target_module.target_func``.
    2. Attribute-chain call: ``requests.utils.foo(...)`` →
       ``chain == ["requests", "utils", "foo"]``. Resolve the head
       (``"requests"``) via the import map, then concatenate the
       middle parts with the resolved head and require equality.
    """
    if len(chain) == 1:
        # Bare-name call. Must be in the import map and resolve
        # exactly to the full target.
        bound = imports.get(chain[0])
        if bound is None:
            return False
        return bound == f"{target_module}.{target_func}"

    head = chain[0]
    bound = imports.get(head)
    if bound is None:
        return False
    middle = ".".join(chain[1:-1])
    resolved_module = f"{bound}.{middle}" if middle else bound
    return resolved_module == target_module and chain[-1] == target_func


def _wildcard_could_provide(
    imports: dict[str, str],
    target_module: str,
    target_func: str,
) -> bool:
    """Heuristic: does this file have any import map entry whose
    qualified prefix matches ``target_module``?

    Wildcard imports (``from x.y import *``) don't end up in the
    import map at all, so we can't see whether they would have
    bound ``target_func``. This is best-effort: if any other import
    in this file targets the same module prefix as ``target_module``,
    treat the wildcard as plausible cover. Avoids spamming
    UNCERTAIN for a wildcard from a totally unrelated module.

    Without this, a wildcard import of ``json.*`` would mask
    NOT_CALLED claims about ``requests.utils.foo``, which is
    nonsense.
    """
    # If any other recorded import in this file shares the target
    # module's first component, treat the wildcard as plausible.
    target_root = target_module.split(".", 1)[0]
    for qualified in imports.values():
        if qualified.split(".", 1)[0] == target_root:
            return True
    return False


def _is_test_file(path: str) -> bool:
    """Conventional test-file detection. Matches paths under any
    ``tests/`` or ``test/`` directory, plus ``test_*.py``,
    ``*_test.py``, ``conftest.py``."""
    # Inventories may be produced on another host; module identity already
    # accepts both separators, so the test-evidence role must do the same.
    norm = path.replace("\\", "/")
    return bool(_TEST_FILE_PATTERN.search(norm))


# ---------------------------------------------------------------------------
# Adjacency primitives — 1-hop callers / callees
# ---------------------------------------------------------------------------
#
# ``function_called`` (above) answers "is some call site in the project
# resolved to ``X``?" — a *forward 1-hop* query specialised for external
# targets. Consumers like ``/audit`` need a richer set of primitives:
# given a project-internal function, who calls it and what does it call?
# Given a CVE-affected dep function, walk back to find every caller chain
# in the project.
#
# The primitives below are language-agnostic and operate on the same
# inventory shape ``function_called`` consumes. They share a per-
# inventory adjacency index built lazily on first query and memoised
# weakly so batch queries (every function in the project) amortise.
#
# **Node identity.** A node in the call graph is one of:
#
#   * :class:`InternalFunction` — a project-defined function. Identity:
#     ``(file_path, name, line)``. The line disambiguates same-name
#     overloads / nested defs / methods of different classes that
#     happen to share a name.
#
#   * :class:`ExternalFunction` — a dotted dep-name resolved via the
#     containing file's import map. Identity: ``qualified_name``.
#
# **Method-call policy.** When a call site's chain is rooted in a name
# that *isn't* in the file's import map — e.g. ``self.foo()``,
# ``obj.foo()`` — we can't know which class's ``foo`` was invoked. Two
# directions, two policies:
#
#   * **Caller direction (``callers_of``)**: over-inclusive. We add the
#     enclosing function as a candidate caller of every project
#     ``foo`` we know of. False positives in caller lists show up as
#     visible noise; missing a real caller can lead a downstream
#     consumer to demote a real vulnerability. Bias toward inclusion.
#
#   * **Callee direction (``callees_of``)**: under-inclusive +
#     UNCERTAIN flag. We don't enumerate every possible ``foo`` in the
#     project as a callee; instead we record an indirection-style
#     uncertainty entry on the result. ``/audit``'s context slice
#     would otherwise be flooded with non-callees.
#
# The asymmetry is deliberate. Documented; not "fix later".


@dataclass(frozen=True)
class InternalFunction:
    """A project-defined function with optional parser-owned physical identity.

    ``line`` is the function's ``line_start`` from the inventory's item
    record. Disambiguates two functions with the same name in the same
    file (nested defs, methods of different classes inside one module).
    """

    file_path: str
    name: str
    line: int
    definition_id: str = field(default="", kw_only=True)

    def __str__(self) -> str:
        return f"{self.file_path}:{self.name}@{self.line}"


@dataclass(frozen=True)
class ExternalFunction:
    """A dep-defined function referenced by qualified name."""

    qualified_name: str

    def __str__(self) -> str:
        return self.qualified_name


FunctionId = Union[InternalFunction, ExternalFunction]


@dataclass(frozen=True)
class CallersResult:
    """1-hop callers of a queried target.

    ``definitive`` lists internal functions whose call sites
    statically resolve to the target via the import map.

    ``uncertain`` lists internal functions that *might* call the
    target — typically because their enclosing file has masking
    indirection flags (``getattr`` / wildcard import) AND mentions
    the target's tail name. Consumers SHOULD NOT downgrade severity
    based on an empty ``definitive`` if ``uncertain`` is non-empty.

    ``method_match_overinclusive`` lists internal functions whose
    enclosing function has a call chain rooted in an unresolved
    name (``self.foo()``, ``obj.foo()``) where ``foo`` matches the
    target's tail. These are over-inclusive matches per the
    documented method-call policy.
    """

    unresolved_files: tuple[str, ...] = field(default=(), kw_only=True)
    definitive: tuple[InternalFunction, ...] = ()
    uncertain: tuple[InternalFunction, ...] = ()
    method_match_overinclusive: tuple[InternalFunction, ...] = ()

    @property
    def all_callers(self) -> tuple[InternalFunction, ...]:
        """Union of definitive + uncertain + over-inclusive method
        matches, deduplicated, in stable order. Useful when the
        consumer just wants "everyone who might call this"."""
        seen: set[InternalFunction] = set()
        out: list[InternalFunction] = []
        for group in (self.definitive, self.uncertain,
                      self.method_match_overinclusive):
            for c in group:
                if c not in seen:
                    seen.add(c)
                    out.append(c)
        return tuple(out)


@dataclass(frozen=True)
class CalleesResult:
    """1-hop callees of a queried internal source.

    ``definitive`` lists callees the source's call sites statically
    resolve to — a mix of :class:`InternalFunction` (project-internal
    edges) and :class:`ExternalFunction` (dep-call edges).

    ``uncertain`` lists qualified-name strings the source *mentions*
    but for which the source's file has masking indirection. The
    string form (rather than ``ExternalFunction``) reflects that we
    don't know whether these are real callees.

    ``has_method_dispatch`` is True iff the source contains call
    chains rooted in unresolved names (``self.foo()`` etc.); the
    actual callees can't be enumerated and consumers should treat
    the source's internal callee set as incomplete.
    """

    unresolved_files: tuple[str, ...] = field(default=(), kw_only=True)
    definitive: tuple[FunctionId, ...] = ()
    uncertain: tuple[str, ...] = ()
    has_method_dispatch: bool = False


# ---------------------------------------------------------------------------
# Adjacency index — internal substrate
# ---------------------------------------------------------------------------


@dataclass
class _AdjacencyIndex:
    """Per-inventory derived call-graph indices.

    Built once per ``inventory`` dict (memoised on object identity)
    on first query, then reused. All maps are keyed by frozen,
    hashable :class:`FunctionId` instances so consumers can dedup /
    set-intersect cheaply.

    Fields:

    * ``forward[src] -> {callees}`` — mixed Internal+External nodes
      reachable in 1 hop from ``src`` (which is always Internal).
    * ``reverse[dst] -> {callers}`` — Internal callers of ``dst``,
      where ``dst`` may be Internal or External.
    * ``uncertain_callers[dst] -> {callers}`` — internal functions
      flagged uncertain for ``dst`` (file has masking indirection +
      mentions the target tail).
    * ``method_match[tail] -> {callers}`` — internal functions whose
      bodies contain unresolved ``...foo()`` chains where the tail
      is ``foo``. Used to fill in ``method_match_overinclusive`` on
      lookup against any internal target named ``foo``.
    * ``uncertain_callees[src] -> {qualified_or_local_strings}`` —
      see :class:`CalleesResult`.
    * ``has_method_dispatch[src]`` — True iff ``src``'s body uses
      unresolved-head method calls.
    * ``definitions[(file_path, name)] -> {InternalFunction, ...}``
      — every project-defined function indexed by its file+name
      tuple. Multiple entries means name overloading within one
      file (same-name nested defs). Used by callers_of when the
      target is Internal: we need to find every InternalFunction
      whose body has a call resolving to the target.
    """

    unresolved_files: set[str] = field(default_factory=set, kw_only=True)
    forward: dict[InternalFunction, set[FunctionId]] = field(default_factory=dict)
    reverse: dict[FunctionId, set[InternalFunction]] = field(default_factory=dict)
    # Uncertain callers are a PER-FILE property: a file-level masking
    # flag taints every internal function in that file as a possible
    # caller for any target the file mentions by tail. Stored
    # factored — tail → masked file paths, and per masked file its
    # (flag_label, functions) record — and joined lazily in
    # :meth:`uncertain_caller_pairs` (callers_of is the only
    # consumer). The eager tails × functions tuple expansion this
    # replaces was quadratic per masked file: ONE planted file with
    # 2000 mentioned tails × 2000 defs materialised 4M tuples / 520MB
    # / 65s at index build.
    uncertain_tail_paths: dict[str, set[str]] = field(default_factory=dict)
    masked_file_callers: dict[
        str, tuple[str, tuple[InternalFunction, ...]],
    ] = field(default_factory=dict)
    # ``method_match[tail]`` entries pair a candidate caller with an
    # optional receiver-class name. The receiver class is set when
    # the call site is a ``self.foo()`` / ``cls.foo()`` inside a
    # class body; ``None`` means "unknown receiver, stay over-
    # inclusive". ``callers_of`` narrows entries by class hierarchy
    # before returning method_match_overinclusive.
    method_match: dict[
        str, set[tuple[InternalFunction, str | None]],
    ] = field(default_factory=dict)
    uncertain_callees: dict[InternalFunction, set[str]] = field(default_factory=dict)
    has_method_dispatch: dict[InternalFunction, bool] = field(default_factory=dict)
    definitions: dict[tuple[str, str], set[InternalFunction]] = (
        field(default_factory=dict)
    )
    if TYPE_CHECKING:
        _namespace_environment: tuple[dict, tuple[dict, dict, set, dict, dict]] = field(init=False)

    # ``method → owning class name`` (None when method is module-
    # level rather than inside a class body). Lets ``callers_of``
    # narrow method_match by class hierarchy.
    class_of_method: dict[InternalFunction, str] = field(default_factory=dict)
    # ``(file, class_name) → tuple of base class names`` as they
    # appeared in the source. Used to compute the receiver's
    # ancestor chain at query time, scoped to same-file classes.
    class_bases: dict[tuple[str, str], tuple[str, ...]] = field(
        default_factory=dict,
    )
    # ``(class_name, method_name)`` pairs for methods declared in a class that
    # extends/implements something — i.e. potential polymorphic-dispatch
    # OVERRIDES. Class Hierarchy Analysis (type-free): a member call the import
    # map can't resolve (``obj.m()``) might dispatch to such an override at
    # runtime, so when its tail is one of these AND appears in method_match
    # (some unresolved ``x.m()`` exists), function_called yields UNCERTAIN
    # rather than NOT_CALLED — never suppress what virtual dispatch could reach.
    # Surface-only; precise typed resolution stays CodeQL's (Tier 2) job.
    override_methods: set[tuple[str, str]] = field(default_factory=set)
    # Functions whose decorators match a framework-dispatch
    # registration pattern (``@app.route``, ``@router.get``,
    # ``@cli.command``, ``@task.fixture``, etc.). These are reachable
    # from outside the static graph — the framework invokes them
    # via internal dispatch. ``callers_of`` may return an empty
    # ``definitive`` set for these, but they are NOT dead code;
    # consumers should treat them as entry points.
    framework_callable: set[InternalFunction] = field(default_factory=set)
    # Functions referenced as identifier arguments to a framework
    # registration call (``http.HandleFunc("/x", handler)``,
    # ``app.get("/users", listUsers)``, etc.). Sister to
    # ``framework_callable`` but covers the JS / Go pattern where
    # the framework registers handlers via call arguments rather
    # than decorators. Populated from CallSite.argument_identifiers
    # which the JS + Go extractors emit (other languages populate
    # an empty list — the set just stays empty for them).
    framework_registered: set[InternalFunction] = field(default_factory=set)
    # ``qualified_name -> InternalFunction`` for project-defined
    # functions reachable via cross-package import. Used by
    # callers_of() to follow ExternalFunction → InternalFunction
    # aliasing at lookup time (the index already canonicalises
    # forward edges; this map preserves the reverse lookup).
    qualified_to_internal: dict[str, InternalFunction] = (
        field(default_factory=dict)
    )
    # ``(src, dst) -> sorted tuple of line numbers`` recording every
    # call site where ``src`` calls ``dst``. ``forward`` is dedup'd
    # by edge; ``call_lines`` preserves multiplicity for evidence
    # rendering ("X calls Y at lines 12, 27, 45"). Lines are 1-based
    # source-file lines from the call_graph extractor; 0 when the
    # extractor couldn't attribute a line.
    call_lines: dict[
        tuple[InternalFunction, FunctionId], tuple[int, ...],
    ] = field(default_factory=dict)
    # Set of file paths classified as test files (cached).
    test_paths: frozenset[str] = frozenset()

    def uncertain_caller_pairs(
        self, tail: str,
    ) -> set[tuple[InternalFunction, str]]:
        """(function, flag_label) pairs of possible uncertain callers
        for ``tail`` — the lazy join over the factored per-file
        records (see the field comments above)."""
        out: set[tuple[InternalFunction, str]] = set()
        for path in self.uncertain_tail_paths.get(tail, ()):
            entry = self.masked_file_callers.get(path)
            if entry is None:
                continue
            flag_label, fns = entry
            out.update((fn, flag_label) for fn in fns)
        return out


# Memoisation: keyed on ``id(inventory)``. Cache entries hold a
# strong reference to BOTH the inventory dict AND its index, so:
#
#   * The inventory can't be GC'd while the entry lives, which means
#     ``id(inventory)`` cannot be reused for a different dict — the
#     classic "stale id-keyed cache returns the wrong index" bug.
#
#   * On lookup we still verify ``cache[id(inv)][0] is inv`` as a
#     belt-and-braces guard against eviction-then-reuse races.
#
# Bound: ``_CACHE_MAX_ENTRIES``. When full, drop the oldest entry
# (insertion order; ``dict`` preserves it). 64 inventories is a
# generous ceiling — typical workflows have at most one "active"
# inventory plus the occasional historical comparison.
#
# Concurrency: ``_INDEX_CACHE_LOCK`` guards all reads + writes.
# Reachability lookups fan out from /agentic, /validate, and SCA
# reachability worker pools — concurrent first-time queries on
# different inventories would otherwise race the eviction sequence
# (``len > _CACHE_MAX_ENTRIES`` check then ``next(iter(...))``
# then ``pop``), and dict iteration is not safe across concurrent
# mutation.
# OrderedDict so eviction picks the least-recently-USED entry rather
# than the oldest-by-insertion. Pre-fix the eviction at
# ``next(iter(_INDEX_CACHE))`` always dropped the FIRST-inserted slot,
# even if it had just been read 1ms before — anti-LRU semantics that
# hurt the hot-cache case worst. Cache hits now ``move_to_end`` to
# keep recently-touched entries warm.
_INDEX_CACHE: OrderedDict[int, tuple[dict[str, Any], _AdjacencyIndex]] = OrderedDict()
_CACHE_MAX_ENTRIES = 64
_INDEX_CACHE_LOCK = threading.Lock()


def _java_method_declaration_counts(record: dict[str, Any]) -> tuple[
        dict[tuple[str, str], int], dict[tuple[str, int], int], int] | None:
    """Count original declaration rows before physical function keys collapse."""
    cg = record.get("call_graph")
    classes = cg.get("classes") if isinstance(cg, dict) else None
    if not isinstance(classes, list) or not classes or len(classes) > 4096:
        return None
    by_class: dict[tuple[str, str], int] = {}
    by_site: dict[tuple[str, int], int] = {}
    count = 0
    for cls in classes:
        if not isinstance(cls, dict):
            return None
        owner = cls.get("name")
        methods = cls.get("methods")
        if (not isinstance(owner, str) or not owner or len(owner) > 4096
                or not isinstance(methods, list)):
            return None
        for row in methods:
            count += 1
            if count > 4096 or not isinstance(row, (list, tuple)) or len(row) != 2:
                return None
            name, line = row
            if (not isinstance(name, str) or not name or len(name) > 4096
                    or type(line) is not int or line <= 0):
                return None
            class_key = (owner, name)
            site_key = (name, line)
            by_class[class_key] = by_class.get(class_key, 0) + 1
            by_site[site_key] = by_site.get(site_key, 0) + 1
    return by_class, by_site, count


def _java_method_name_collisions(inventory: dict[str, Any]) -> bool:
    """Bypass old representative-only Java indexes on collisions/incomplete scan."""
    remaining = 65536
    for record in inventory.get("files", ()):
        if not isinstance(record, dict) or not str(record.get("path", "")).endswith(".java"):
            continue
        items = record.get("items") or ()
        if not isinstance(items, (list, tuple)) or len(items) > 4096:
            return True
        remaining -= len(items)
        if remaining < 0:
            return True
        item_names: set[str] = set()
        for item in items:
            if not isinstance(item, dict):
                return True
            if item.get("kind", "function") != "function":
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name or len(name) > 4096:
                return True
            if name in item_names:
                return True
            item_names.add(name)
        counts = _java_method_declaration_counts(record)
        if counts is None:
            return True
        by_class, _by_site, count = counts
        remaining -= count
        if remaining < 0:
            return True
        names: dict[str, int] = {}
        for (_owner, name), occurrences in by_class.items():
            names[name] = names.get(name, 0) + occurrences
            if names[name] > 1:
                return True
    return False


def _python_caller_span_facts(record: dict[str, Any]) -> tuple[
        dict[str, dict[int, int] | None], set[int], set[str]] | None:
    """Ephemeral source spans and existing positive import-body observations."""
    items = record.get("items") or ()
    if not isinstance(items, (list, tuple)) or len(items) > 4096:
        return None
    spans: dict[str, dict[int, int] | None] = {}
    counts: dict[str, int] = {}
    for item in items:
        if not isinstance(item, dict):
            return None
        if item.get("kind") not in (None, "function"):
            continue
        name = item.get("name")
        start, end = item.get("line_start"), item.get("line_end")
        if not isinstance(name, str) or not name or len(name) > 4096:
            return None
        counts[name] = counts.get(name, 0) + 1
        if (type(start) is not int or type(end) is not int
                or start <= 0 or end < start):
            spans[name] = None
            continue
        group = spans.setdefault(name, {})
        if group is not None:
            if start in group:
                # Duplicate declarations cannot establish one source identity.
                spans[name] = None
            else:
                group[start] = end
    for name, group in spans.items():
        if group is None:
            continue
        enclosing_ends: list[int] = []
        for start, end in sorted(group.items()):
            while enclosing_ends and start > enclosing_ends[-1]:
                enclosing_ends.pop()
            if enclosing_ends and end > enclosing_ends[-1]:
                spans[name] = None
                break
            enclosing_ends.append(end)
    homonyms = {name for name, count in counts.items() if count > 1}
    if not homonyms:
        return spans, set(), homonyms
    cg = record.get("call_graph")
    if not isinstance(cg, dict):
        return spans, set(), homonyms
    # Reuse the producer's bounded receipt/row validators. An empty target
    # also covers headers and deferred expressions; never promote it here.
    from core.inventory.call_graph import (
        _normalise_scoped_import_channel, _scoped_import_rows_match,
    )
    sites, receipt, loss = _normalise_scoped_import_channel(cg)
    if receipt is None or loss or not _scoped_import_rows_match(sites, cg.get("calls")):
        return spans, set(), homonyms
    return spans, {site["call_index"] for site in sites if site["import_target"]}, homonyms


def _current_qualified_definition_candidates(
    idx: _AdjacencyIndex, inventory: dict[str, Any],
) -> dict[str, set[InternalFunction]]:
    """Existing declaration candidates, grouped before physical selection.

    Keep current Java class/site guards and other-language canonical policy;
    a shared dotted spelling does not choose between physical source units.
    """
    qualified_candidates: dict[str, set[InternalFunction]] = {}
    namespace_paths = {fr.get("path") for fr in inventory.get("files", [])
                       if isinstance(fr, dict) and fr.get("language") in _NAMESPACE_LANGUAGES}
    go_methods = {(fr.get("path"), definition.get("id"))
                  for fr in inventory.get("files", []) if isinstance(fr, dict)
                  and (fr.get("call_graph") or {}).get("graph_quality_schema") == 1
                  for definition in (fr.get("call_graph") or {}).get("definitions", [])
                  if definition.get("method")}
    file_packages: dict[str, str | None] = {}
    java_declarations = {}
    for file_record in inventory.get("files", []):
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        if path.endswith(".java"):
            java_declarations[path] = (None if path in java_declarations else
                                       _java_method_declaration_counts(file_record))
        cg = file_record.get("call_graph")
        if cg and not (file_record.get("language") == "go" and cg.get("graph_quality_schema") != 1):
            pkg = cg.get("package_name")
            if pkg:
                file_packages[path] = pkg

    for (file_path, fn_name), fns in idx.definitions.items():
        if file_path in namespace_paths:
            continue
        fns = {fn for fn in fns if (file_path, fn.definition_id) not in go_methods}
        if not fns:
            continue
        if file_path.endswith(".java"):
            # Class-qualified identities are distinct even with homonymous methods.
            # Overloads/incomplete class facts cannot prove one source-line target.
            counts = java_declarations.get(file_path)
            if len(fns) > 4096 or counts is None:
                continue
            raw_by_class, raw_by_site, _count = counts
            by_class: dict[str, list[InternalFunction]] = {}
            for fn in fns:
                cls = idx.class_of_method.get(fn)
                if not isinstance(cls, str) or not cls or len(cls) > 4096:
                    break
                by_class.setdefault(cls, []).append(fn)
            else:
                for cls, methods in by_class.items():
                    if (len(methods) != 1
                            or raw_by_class.get((cls, fn_name)) != 1
                            or raw_by_site.get((fn_name, methods[0].line)) != 1):
                        continue
                    for candidate in _candidate_qualified_names(
                            file_path, fn_name,
                            package_name=file_packages.get(file_path),
                            class_name=cls,
                    ):
                        qualified_candidates.setdefault(candidate, set()).add(methods[0])
            continue
        # Pick the lowest-line def as canonical — typically the
        # module-level one, which is the only one externally
        # importable. Same-name nested defs aren't reachable from
        # outside; we don't disambiguate further.
        canonical = min(fns, key=lambda f: f.line)
        # Class-qualified candidates — for Java / C# / PHP / Rust
        # impl-blocks / JS classes the externally-visible name is
        # ``<pkg>.<Class>.<method>`` (or ``<file_module>.<Class>.
        # <method>`` for path-derived languages). ``class_of_method``
        # is populated above (line ~743) from each FileCallGraph's
        # classes[].methods list. Pass None when no class — the
        # candidate function emits the module-level form.
        cls_name = idx.class_of_method.get(canonical)
        for candidate in _candidate_qualified_names(
                file_path, fn_name,
                package_name=file_packages.get(file_path),
                class_name=cls_name,
        ):
            qualified_candidates.setdefault(candidate, set()).add(canonical)

    namespace_environment = _namespace_environment(inventory, idx)
    for (_language, _name), records in namespace_environment[1].items():
        if all(d.get("lookup_complete") and d.get("linkage") != "internal" for _, d in records):
            for fn, definition in records:
                qualified_candidates.setdefault(definition["qualified_name"], set()).add(fn)
    return qualified_candidates


def _get_or_build_index(
    inventory: dict[str, Any],
    *,
    exclude_test_files: bool,
    use_cache: bool = True,
) -> _AdjacencyIndex:
    """Return the memoised adjacency index for ``inventory``.

    Test-file exclusion is part of the cache key implicitly: we always
    build the index over the FULL inventory and let the public API
    filter results, so ``exclude_test_files`` doesn't change which
    nodes / edges exist.
    """
    if type(use_cache) is not bool:
        raise TypeError("use_cache must be a bool")
    inv_id = id(inventory)
    if use_cache:
        with _INDEX_CACHE_LOCK:
            cached = _INDEX_CACHE.get(inv_id)
            if cached is not None:
                cached_inv, cached_idx = cached
                # Identity check: id() reuse can't happen while the cache
                # holds the dict, but a paranoid check costs nothing.
                if cached_inv is inventory:
                    # Move to end to mark as recently-used for LRU
                    # eviction. Cheap under the existing lock.
                    _INDEX_CACHE.move_to_end(inv_id)
                    return cached_idx
                # Stale slot — collision after eviction. Drop and rebuild.
                _INDEX_CACHE.pop(inv_id, None)

    # Persistent on-disk cache lookup. Cold-start path otherwise pays
    # the ~300ms build cost every time the operator launches a fresh
    # raptor process against the same source tree. Fingerprint folds
    # per-file sha256 + a schema version, so any inventory content
    # change (or any index-shape change) auto-invalidates. When the
    # inventory lacks sha256 (test fixtures), the fingerprint returns
    # None and the persistent layer is a no-op.
    # Old on-disk indexes fingerprint source/grammar, not these new negative
    # facts. Never serve a prior definitive edge over a fresh unbound receiver.
    import_binding_loss = any(_import_root_unproved(fr, call)
                          for fr in inventory.get("files", ()) if isinstance(fr, dict)
                          for call in (fr.get("call_graph") or {}).get("calls", ()))
    # Prior source-only fingerprints cannot prove class-partitioned Java aliases.
    java_method_collision = _java_method_name_collisions(inventory)
    python_caller_facts = {}
    python_import_vetoes = {}
    python_span_sensitive = False
    remaining_python_items = 65536
    for record in inventory.get("files", ()):
        if not isinstance(record, dict):
            continue
        vetoes = _python_scoped_import_vetoes(record)
        python_import_vetoes[id(record)] = vetoes
        if vetoes is None or vetoes:
            # Source/grammar fingerprints omit this negative sideband.
            # Never serve/persist an old flat-import edge over fresh loss.
            import_binding_loss = True
        path = record.get("path") or ""
        if not path.endswith((".py", ".pyi")):
            continue
        items = record.get("items") or ()
        remaining_python_items -= len(items) if isinstance(items, (list, tuple)) else 65537
        facts = (_python_caller_span_facts(record)
                 if remaining_python_items >= 0 and path not in python_caller_facts else None)
        python_caller_facts[path] = facts
        if facts is None or facts[2]:
            python_span_sensitive = True
    # Source-only cache fingerprints omit the optional local-target channel.
    # Any presence, including malformed facts, must take the current cold path.
    go_local_fact_sensitive = any(
        isinstance(record, dict) and record.get('language') == 'go'
        and any(isinstance(call, dict) and 'go_local_function_target' in call
                for call in (record.get('call_graph') or {}).get('calls', ()))
        for record in inventory.get('files', ()))
    persistent_fp = (None if not use_cache or import_binding_loss or java_method_collision or python_span_sensitive or go_local_fact_sensitive
                     else _reach_cache.compute_fingerprint(inventory))
    persisted = _reach_cache.load_index(persistent_fp) if use_cache else None
    if persisted is not None:
        # Prior source-only fingerprints can retain a first-winner alias.
        # Validate direct candidates before any cached physical edge is used.
        try:
            expected = _current_qualified_definition_candidates(persisted, inventory)
            invalid = any(
                (len(candidates) == 1
                 and persisted.qualified_to_internal.get(name) != next(iter(candidates)))
                or (len(candidates) != 1
                    and name in persisted.qualified_to_internal)
                for name, candidates in expected.items()
            )
        except (AttributeError, TypeError, ValueError):
            invalid = True
        if invalid:
            persisted = None
    if persisted is not None:
        with _INDEX_CACHE_LOCK:
            _INDEX_CACHE[inv_id] = (inventory, persisted)
            while len(_INDEX_CACHE) > _CACHE_MAX_ENTRIES:
                _INDEX_CACHE.popitem(last=False)
        return persisted

    idx = _AdjacencyIndex()
    go_package_values = _get_function_called_index(inventory).go_package_values
    test_paths: set[str] = set()

    # Pass 1: gather every project-defined function as an
    # InternalFunction and seed `definitions`.
    for file_record in inventory.get("files", []):
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        if (_go_graph_loss(file_record, go_package_values)
                or _regex_source_call_loss(file_record)):
            idx.unresolved_files.add(path)
        if _is_test_file(path):
            test_paths.add(path)
        cg = file_record.get("call_graph") or {}
        if ((file_record.get("language") in _NAMESPACE_LANGUAGES and cg.get("symbol_schema") == 2)
                or cg.get("graph_quality_schema") == 1):
            # The graph's declarations came from this exact captured AST. Keep
            # their physical identities even when a legacy item view lacks IDs;
            # this does not grant inventory review or coverage credit.
            for definition in cg.get("definitions", []):
                if definition.get("kind") != "function":
                    continue
                fn = InternalFunction(path, definition["name"], definition["line_start"],
                                      definition_id=definition["id"])
                idx.definitions.setdefault((path, fn.name), set()).add(fn)
            continue
        for item in file_record.get("items", []) or []:
            if not isinstance(item, dict):
                continue
            if item.get("kind") not in (None, "function"):
                # KIND_FUNCTION is the default; skip globals / macros / classes.
                continue
            name = item.get("name") or ""
            if not name:
                continue
            line = int(item.get("line_start") or 0)
            fn = InternalFunction(file_path=path, name=name, line=line,
                                  definition_id=item.get("definition_id") or "")
            idx.definitions.setdefault((path, name), set()).add(fn)

    idx.test_paths = frozenset(test_paths)
    go_methods = {(fr.get("path"), definition.get("id"))
                  for fr in inventory.get("files", []) if isinstance(fr, dict)
                  and (fr.get("call_graph") or {}).get("graph_quality_schema") == 1
                  for definition in (fr.get("call_graph") or {}).get("definitions", [])
                  if definition.get("method")}

    # Pass 1.3: scan decorator metadata for framework-callable
    # functions. A decorator chain like ``@app.route(...)`` /
    # ``@cli.command`` registers the function with a framework
    # that will dispatch to it at runtime. Such functions look
    # "uncalled" in the static graph, but they aren't dead code.
    # Consumers (SCA reachability, /audit caller context, codeql
    # pre-filter) check ``framework_callable`` to keep these on
    # the entry-point list.
    for file_record in inventory.get("files", []):
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        cg = file_record.get("call_graph")
        if not cg:
            continue
        for df in cg.get("decorated_functions") or []:
            df_name = df.get("name")
            df_line = int(df.get("line", 0) or 0)
            if not df_name:
                continue
            decorators = df.get("decorators") or []
            if not _decorators_indicate_framework_dispatch(decorators):
                continue
            candidates: Iterable[InternalFunction] = idx.definitions.get((path, df_name), set())
            for fn in candidates:
                if fn.line == df_line:
                    idx.framework_callable.add(fn)
                    break

    # Pass 1.3b: scan call sites for framework registration —
    # ``http.HandleFunc("/x", handler)``, ``app.get("/users",
    # listUsers)``, etc. The JS / Go pattern that mirrors Python's
    # decorator-based framework dispatch: a handler function is
    # passed as an identifier argument to a recognised registration
    # method. The CallSite.argument_identifiers field carries the
    # identifier args; ``_FRAMEWORK_REGISTRATION_TAILS`` curates
    # the chain tails we treat as registration. Chain-length-2
    # gate parallels the decorator detector — bare ``get(handler)``
    # calls don't qualify (too generic), but ``app.get(handler)``
    # does.
    #
    # Same-file matching only: the registered function must be
    # defined in the same file as the registration call. Cross-file
    # resolution (handler in handlers.js, registration in
    # routes.js) is a follow-up — would require resolving the
    # identifier through the file's import map, which is more
    # invasive. Same-file covers the common Go pattern (handlers
    # + main in same file or small package) and small Express apps.
    for file_record in inventory.get("files", []):
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        cg = file_record.get("call_graph")
        if not cg:
            continue
        for call in cg.get("calls") or []:
            if not isinstance(call, dict):
                continue
            if (file_record.get("language") == "go" and
                    (cg.get("graph_quality_schema") != 1 or not call.get("chain"))):
                continue
            chain = call.get("chain") or []
            if len(chain) < 2:
                continue
            tail = str(chain[-1])
            if tail not in _FRAMEWORK_REGISTRATION_TAILS:
                continue
            arg_idents = call.get("argument_identifiers") or []
            for ident in arg_idents:
                if _go_is_package_value(file_record, ident, go_package_values):
                    continue
                candidates = idx.definitions.get((path, ident), set())
                # Function defined in same file — register all
                # matching InternalFunctions (only one per
                # (path, name) typically, unless overloaded).
                for fn in candidates:
                    if (path, fn.definition_id) in go_methods:
                        continue
                    idx.framework_registered.add(fn)

    # Pass 1.4: capture class metadata from call_graph data. Maps
    # each method's InternalFunction to its owning class, and
    # records same-file class hierarchies for ancestor resolution
    # at query time. Cross-file inheritance isn't resolved here —
    # the resolver's narrowing falls through to "stay over-
    # inclusive" when a class's bases can't all be resolved
    # within the same file (which is correct: we'd rather over-
    # report callers than drop a real one).
    for file_record in inventory.get("files", []):
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        cg = file_record.get("call_graph")
        if not cg:
            continue
        if file_record.get("language") in _NAMESPACE_LANGUAGES:
            continue
        for cls_data in cg.get("classes") or []:
            cls_name = cls_data.get("name")
            if not cls_name:
                continue
            if cls_data.get("nested"):
                # Nested classes (inside another class or function)
                # have shadow scoping the narrowing logic doesn't
                # model. Skip — leave their methods unmarked and
                # the resolver treats them as over-inclusive.
                continue
            bases = tuple(b for b in (cls_data.get("bases") or []) if b)
            idx.class_bases[(path, cls_name)] = bases
            for method_entry in cls_data.get("methods") or []:
                if not isinstance(method_entry, (list, tuple)) \
                        or len(method_entry) < 2:
                    continue
                m_name = str(method_entry[0])
                # CHA: a method of a class that extends/implements something is
                # a potential polymorphic-dispatch override (see override_methods).
                if bases:
                    idx.override_methods.add((cls_name, m_name))
                m_line = int(method_entry[1] or 0)
                # Look up the InternalFunction registered in pass 1.
                # We match on (path, name) and pick the one whose
                # line matches the method def line — handles same-
                # name methods on multiple classes in one file.
                candidates = idx.definitions.get((path, m_name), set())
                for fn in candidates:
                    if fn.line == m_line:
                        idx.class_of_method[fn] = cls_name
                        break

        # Go has no inheritance and its call graph emits no ClassDef, but the
        # item extractor records each method's receiver type as ``class_name``.
        # Go interfaces are STRUCTURAL — any method can satisfy an interface and
        # be reached via interface dispatch — so every method is a virtual-
        # dispatch candidate (the analog of override_methods for nominal langs).
        # Seed from item metadata. Additive → FN-safe.
        if file_record.get("language") == "go":
            for it in file_record.get("items") or []:
                if not isinstance(it, dict) \
                        or it.get("kind", "function") != "function":
                    continue
                cls = (it.get("metadata") or {}).get("class_name")
                nm = it.get("name")
                if cls and nm:
                    idx.override_methods.add((cls, nm))

    # Pass 1.5: build a qualified-name → InternalFunction map so that
    # external edges resolving to project-defined physical functions
    # get rewritten into internal edges in pass 2.
    #
    # Without this, consumers asking ``callers_of(InternalFunction(F))``
    # miss every caller that reaches ``F`` via a cross-file
    # ``from pkg.mod import F`` import — those resolve through the
    # file's import map to ``ExternalFunction("pkg.mod.F")``, which is
    # a different graph node than the InternalFunction. The two are
    # the same physical function; the substrate canonicalises on the
    # InternalFunction.
    #
    # Heuristic: derive candidate dotted forms from each file path:
    #   * ``a/b/c.py`` → ``a.b.c``
    #   * ``a/b/__init__.py`` → ``a.b``
    #   * ``src/a/b/c.py`` → also ``a.b.c`` (src-layout)
    #
    # For non-Python files the qualified-name shape isn't derivable
    # from the file path alone:
    #   * Go: ``package <name>`` in the source decides the dotted
    #     prefix — directory name is NOT authoritative
    #   * Java: ``package com.foo.bar;`` declared in the source
    #   * Rust: chain of ``mod foo;`` declarations
    #   * C#: ``namespace Foo.Bar``
    #   * PHP: ``namespace Foo\Bar``
    # Each non-Python extractor that knows its own package
    # declaration writes it into ``FileCallGraph.package_name``;
    # we read it here and combine with the function name to seed
    # ``qualified_to_internal``.
    for file_record in inventory.get("files", []):
        if not isinstance(file_record, dict):
            continue
        cg = file_record.get("call_graph")
        if cg and _unresolved_call_loss(cg):
            idx.unresolved_files.add(file_record.get("path") or "")
    namespace_environment = _namespace_environment(inventory, idx)
    qualified_candidates = _current_qualified_definition_candidates(idx, inventory)
    ambiguous_qualified = frozenset(
        name for name, candidates in qualified_candidates.items()
        if len(candidates) != 1
    )
    idx.qualified_to_internal.update(
        (name, next(iter(candidates)))
        for name, candidates in qualified_candidates.items()
        if len(candidates) == 1
    )

    # Pass 1.6: ``__init__.py`` re-export aliasing.
    # ``pkg/__init__.py`` doing ``from .helpers import foo`` makes
    # ``pkg.foo`` an alias for ``pkg.helpers.foo``. Without this pass,
    # consumers reaching the function via ``from pkg import foo`` end
    # up with an ``ExternalFunction("pkg.foo")`` edge that doesn't
    # canonicalise — mirror image of the cross-package gap PR-A's
    # heuristic closed.
    #
    # We resolve relative imports ourselves (the call_graph extractor
    # records ``(level, module, name, asname)`` quads but doesn't
    # resolve them — package roots come from file paths, which the
    # per-file extractor doesn't know).
    #
    # Repeat the alias-discovery pass until fixed-point so that
    # transitive re-exports (``pkg/__init__.py`` re-exports from
    # ``pkg/sub/__init__.py`` which re-exports from ``pkg/sub/impl.py``)
    # all collapse to the same canonical InternalFunction. Bounded
    # by a small iteration count — re-export chains in real codebases
    # are at most 3-4 deep.
    idx._inventory_for_reexport_pass = inventory  # type: ignore[attr-defined]
    try:
        for _ in range(8):
            added = _apply_reexport_aliases(
                idx, ambiguous_qualified=ambiguous_qualified,
            )
            if not added:
                break
    finally:
        # Don't keep a strong ref to the inventory on the index past
        # build time — the cache layer manages inventory lifetime.
        try:
            del idx._inventory_for_reexport_pass        # type: ignore[attr-defined]
        except AttributeError:
            pass

    qualified_to_internal = idx.qualified_to_internal

    # Call-line staging: per-(caller, callee) line SETS during the
    # build, frozen to sorted tuples once at the end. Recording
    # straight into the tuple-valued ``idx.call_lines`` rebuilt and
    # re-sorted the whole tuple per insert — O(n²) per edge pair, and
    # a hostile file with one caller/callee pair and tens of
    # thousands of call lines wedged the build (measured 8.6s at 40k
    # inserts, 4x per doubling).
    call_lines_acc: dict[
        tuple[InternalFunction, FunctionId], set[int],
    ] = {}

    # Per-path function grouping (one pass over the completed
    # ``definitions`` map) — the masking arm below reads it per file;
    # scanning ALL definitions per masked file was O(files × defs).
    fns_by_path: dict[str, list[InternalFunction]] = {}
    for (def_path, _def_name), def_fns in idx.definitions.items():
        fns_by_path.setdefault(def_path, []).extend(def_fns)

    # Pass 2: walk every call site, resolve to a callee FunctionId
    # (Internal or External), record forward + reverse edges.
    from ._included_c import implementation_includes

    included_implementations = implementation_includes(inventory)
    for file_record in inventory.get("files", []):
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        cg = file_record.get("call_graph")
        if not cg:
            continue
        imports: dict[str, str] = cg.get("imports") or {}
        flags: set[str] = set(cg.get("indirection") or [])
        getattr_targets: set[str] = set(cg.get("getattr_targets") or [])
        non_wildcard_masking = (flags & _MASKING_FLAGS) - {
            INDIRECTION_WILDCARD_IMPORT,
        }
        has_wildcard = INDIRECTION_WILDCARD_IMPORT in flags
        python_vetoes = python_import_vetoes.get(id(file_record), frozenset())
        unbound_import_tails = _unbound_import_tails(file_record, python_vetoes=python_vetoes)
        caller_facts = python_caller_facts.get(path)
        caller_scope_tails: set[str] = set()

        for call_index, call in enumerate(cg.get("calls") or []):
            if _go_package_value_call(file_record, call, go_package_values):
                continue
            local_target = _go_local_function_target(file_record, call)
            if local_target is not None:
                callers = idx.definitions.get((path, call.get('caller')), ())
                targets = idx.definitions.get((path, local_target['name']), ())
                caller_node = next((fn for fn in callers if fn.definition_id == call.get('caller_definition_id')), None)
                target_node = next((fn for fn in targets if fn.definition_id == local_target['id']), None)
                if caller_node is not None and target_node is not None:
                    idx.forward.setdefault(caller_node, set()).add(target_node)
                    idx.reverse.setdefault(target_node, set()).add(caller_node)
                    _record_call_line(call_lines_acc, caller_node, target_node, call.get('line', 0))
                continue
            if ((file_record.get("language") == "go" or cg.get("graph_quality_schema") == 1) and
                    (cg.get("graph_quality_schema") != 1 or call.get("caller_status") != "known"
                     or call.get("callee_status") not in ("known", "candidate"))):
                continue
            chain = list(call.get("chain") or [])  # type: ignore[no-redef]
            if not chain:
                continue
            line = int(call.get("line", 0) or 0)
            caller_name: str | None = call.get("caller")
            if file_record.get("language") in _NAMESPACE_LANGUAGES:
                caller_node = namespace_environment[0].get((path, call.get("caller_definition_id")))
                targets, complete = _namespace_call_targets(file_record, call, namespace_environment)
                if caller_node is not None:
                    if complete:
                        for target in targets:
                            idx.forward.setdefault(caller_node, set()).add(target)
                            idx.reverse.setdefault(target, set()).add(caller_node)
                            _record_call_line(call_lines_acc, caller_node, target, line)
                    else:
                        tail = chain[-1]
                        idx.method_match.setdefault(tail, set()).add((caller_node, None))
                        # PHP function lookup is case-insensitive. Retain the
                        # physical candidate's spelling for caller recall too.
                        if file_record.get("language") == "php":
                            for target in targets:
                                if isinstance(target, InternalFunction):
                                    idx.method_match.setdefault(target.name, set()).add((caller_node, None))
                        idx.uncertain_callees.setdefault(caller_node, set()).add(".".join(chain))
                        idx.has_method_dispatch[caller_node] = True
                else:
                    for fn in fns_by_path.get(path, ()):
                        idx.method_match.setdefault(chain[-1], set()).add((fn, None))
                        idx.uncertain_callees.setdefault(fn, set()).add(".".join(chain))
                continue
            if cg.get("graph_quality_schema") == 1:
                candidates = idx.definitions.get((path, caller_name), ()) if caller_name is not None else ()
                caller_node = next((fn for fn in candidates
                                    if fn.definition_id and fn.definition_id == call.get("caller_definition_id")), None)
            else:
                caller_node = _resolve_caller(
                    idx, path, caller_name, line,
                    caller_span_facts=caller_facts,
                    body_proved=caller_facts is not None and call_index in caller_facts[1],
                )
            if caller_node is None:
                if caller_name and path.endswith((".py", ".pyi")):
                    possible_callers = idx.definitions.get((path, caller_name), ())
                    if possible_callers:
                        # Keep the observed site unresolved, not silently absent.
                        caller_scope_tails.add(chain[-1])
                        for possible in possible_callers:
                            idx.uncertain_callees.setdefault(possible, set()).add(
                                ".".join(chain),
                            )
                # Module-level call OR enclosing function not in the
                # inventory's items (rare; could happen for code
                # extracted from a file the items pass skipped).
                # Edges from "module level" aren't useful for the
                # primitives we expose; drop them.
                continue

            if cg.get("graph_quality_schema") == 1 and call.get("callee_status") == "candidate":
                idx.method_match.setdefault(chain[-1], set()).add((caller_node, None))
                idx.uncertain_callees.setdefault(caller_node, set()).add(".".join(chain))
                idx.has_method_dispatch[caller_node] = True
                continue

            binding_unproved = _import_root_unproved(file_record, call)
            import_unproved = (binding_unproved
                               or _python_import_call_vetoed(file_record, call, python_vetoes))
            callee = None if import_unproved else _resolve_callee_chain(chain, imports)
            if callee is not None:
                # Canonicalise: if this external qualified name
                # actually resolves to a project-defined function,
                # use the InternalFunction node. Otherwise the
                # callers_of(InternalFunction) lookup misses every
                # caller reaching it via cross-package import.
                aliased = qualified_to_internal.get(callee.qualified_name)
                if aliased is not None:
                    callee = aliased  # type: ignore[assignment]
                idx.forward.setdefault(caller_node, set()).add(callee)
                idx.reverse.setdefault(callee, set()).add(caller_node)
                _record_call_line(call_lines_acc, caller_node, callee, line)
                continue

            # Fully-qualified-call index path: when the chain itself
            # spells out a project-defined function's qualified name
            # (e.g. C++ ``ns::Util::helper()`` → chain ``["ns",
            # "Util", "helper"]``), the import-map path can't see it
            # because namespace names aren't in the imports dict.
            # If the dotted-join matches a seeded
            # ``qualified_to_internal`` entry, record a definitive
            # internal edge — parity with the function_called
            # fast-path. Strict equality keeps the rule
            # over-conservative: chains that don't literally spell
            # a known qualified name fall through to method_match.
            if len(chain) >= 2 and not import_unproved:
                dotted = ".".join(chain)
                aliased = qualified_to_internal.get(dotted)
                if aliased is not None:
                    idx.forward.setdefault(caller_node, set()).add(aliased)
                    idx.reverse.setdefault(aliased, set()).add(caller_node)
                    _record_call_line(call_lines_acc, caller_node, aliased, line)
                    continue

            # Couldn't resolve via import map. Two sub-cases:
            #   (a) chain head is unbound — likely a method call
            #       (``self.foo()`` / ``obj.foo()``). Tail name is
            #       useful for the over-inclusive method-match index.
            #   (b) chain is a single unbound name (``foo()`` where
            #       ``foo`` is defined locally). Could be a call to
            #       a peer function in the same file.
            tail = chain[-1]
            if len(chain) == 1:
                if import_unproved:
                    # A formal function value cannot prove a global/local
                    # definition merely because it has the same spelling.
                    idx.uncertain_callees.setdefault(caller_node, set()).add(tail)
                    continue
                # Sub-case (b): bare-name call. If this file defines
                # a function with that name, record an internal edge.
                local_defs = set(idx.definitions.get((path, tail), ()))
                if not local_defs:
                    # A wrapper that textually includes an implementation
                    # shares its static helpers. Do not infer cross-file
                    # linkage from a bare name without an explicit include.
                    for included in included_implementations.get(path, ()):
                        local_defs.update(idx.definitions.get((included, tail), ()))
                if local_defs:
                    for d in local_defs:
                        idx.forward.setdefault(caller_node, set()).add(d)
                        idx.reverse.setdefault(d, set()).add(caller_node)
                        _record_call_line(call_lines_acc, caller_node, d, line)
                    continue
                # Local name not defined in this file — likely a
                # builtin (open, len, ...) or a wildcard-imported
                # name. Record nothing definitive; method-match
                # index doesn't apply (no head-attr).
                if has_wildcard:
                    idx.uncertain_callees.setdefault(caller_node, set()).add(
                        f"*.{tail}",
                    )
                continue

            # Sub-case (a): unresolved attribute chain. Index for
            # method-match over-inclusive caller lookup. The
            # extractor tagged ``self.foo()`` / ``cls.foo()`` calls
            # with the enclosing class name so ``callers_of`` can
            # narrow by hierarchy; other unresolved chains carry
            # ``receiver_class=None`` and remain fully over-
            # inclusive.
            receiver_class = None if binding_unproved else call.get("receiver_class")
            idx.method_match.setdefault(tail, set()).add(
                (caller_node, receiver_class),
            )
            idx.has_method_dispatch[caller_node] = True
            # And surface it on the source's callee set as
            # uncertain-string so callees_of can flag it.
            idx.uncertain_callees.setdefault(caller_node, set()).add(
                ".".join(chain),
            )

        # Indirection flags on the file → every internal function
        # defined IN this file inherits "uncertain caller" status
        # for any target the file mentions by tail. Recorded
        # FACTORED at file level (tail → path, path → (flag, fns));
        # the tails × functions pairs are joined lazily at lookup in
        # ``uncertain_caller_pairs`` — the eager cross-product was
        # quadratic per masked file (4M tuples / 520MB / 65s for one
        # planted 2000×2000 file). The keys we care about are tail
        # names that appear in (a) call chains tail-side, (b)
        # getattr_targets, (c) imports' tail components.
        # Original Go quality records retain unknown files separately. A
        # lost invocation does not identify every declaration as its caller.
        # Preserve the legacy masking join for other/older graph families.
        if ((non_wildcard_masking or has_wildcard or unbound_import_tails or caller_scope_tails)
                and not (file_record.get("language") == "go"
                         and cg.get("graph_quality_schema") == 1)):
            file_internal_fns = fns_by_path.get(path, ())
            mentioned_tails: set[str] = set(getattr_targets)
            for call in cg.get("calls") or []:
                chain = list(call.get("chain") or [])
                if chain:
                    mentioned_tails.add(chain[-1])
            for qualified in imports.values():
                if not qualified:
                    continue
                mentioned_tails.add(qualified.rsplit(".", 1)[-1])
            if not (non_wildcard_masking or has_wildcard):
                # Existing uncertainty storage is file-scoped. Only observed
                # unbound-selector tails participate; unrelated names do not.
                mentioned_tails.intersection_update(unbound_import_tails | caller_scope_tails)
            if file_internal_fns and mentioned_tails:
                flag_label = (
                    sorted(non_wildcard_masking)[0]
                    if non_wildcard_masking
                    else INDIRECTION_WILDCARD_IMPORT if has_wildcard
                    else "receiver_unbound" if unbound_import_tails else "caller_scope_unknown"
                )
                idx.masked_file_callers[path] = (
                    flag_label,
                    tuple(sorted(
                        file_internal_fns,
                        key=lambda f: (f.name, f.line),
                    )),
                )
                for tail in mentioned_tails:
                    idx.uncertain_tail_paths.setdefault(
                        tail, set(),
                    ).add(path)

    # Freeze the staged call-line sets into the index's documented
    # sorted-tuple form (one pass; consumers never see the sets).
    idx.call_lines = {
        key: tuple(sorted(lines))
        for key, lines in call_lines_acc.items()
    }

    if use_cache:
        with _INDEX_CACHE_LOCK:
            _INDEX_CACHE[inv_id] = (inventory, idx)
            # LRU eviction (``popitem(last=False)``) — same shape as the
            # paired insert site above. ``while`` rather than ``if`` so a
            # future cap reduction (or test bumping max=0) doesn't leak
            # extra entries.
            while len(_INDEX_CACHE) > _CACHE_MAX_ENTRIES:
                _INDEX_CACHE.popitem(last=False)

        # Persist for the next process. Best-effort: any IO failure is
        # logged at debug and swallowed (the in-process cache is hot;
        # next cold start re-pays the build cost but nothing else
        # breaks).
        _reach_cache.save_index(persistent_fp, idx)
    return idx


# Decorator tails that indicate framework-dispatch registration.
# A decorator chain like ``[app, route]`` ending in one of these
# names is treated as registering the decorated function with a
# framework that will invoke it at runtime. Curated against:
# Flask/FastAPI/Starlette (route/get/post/put/patch/delete/...),
# click/typer (command/group), Celery/RQ (task/periodic_task/
# shared_task), Django signals (receiver/connect), pytest
# (fixture/parametrize), generic event/registry shapes
# (listener/handler/register/dispatch/subscribe/hook). Bare
# pass-through decorators (``cache``, ``lru_cache``, ``property``,
# ``staticmethod``, ``dataclass``) MUST NOT be in this set —
# they don't register entry points.
#
# The chain-length-2 gate in ``_decorators_indicate_framework_dispatch``
# excludes naked single-name decorators (``@receiver(...)``,
# ``@shared_task``). For names where the framework-dispatch
# interpretation is unambiguous even at length 1, see
# ``_FRAMEWORK_DISPATCH_NAKED_NAMES`` below — these get an exception
# to the chain-length gate.
_FRAMEWORK_DISPATCH_TAILS: frozenset[str] = frozenset({
    # HTTP route methods (Flask / FastAPI / Starlette / Bottle / etc.)
    "route", "get", "post", "put", "patch", "delete", "head", "options",
    "endpoint", "websocket", "errorhandler", "exception_handler",
    "before_request", "after_request", "teardown_request",
    "middleware", "on_event",
    # CLI (click / typer)
    "command", "group", "callback",
    # Task queues (Celery / RQ / dramatiq / huey)
    "task", "periodic_task", "shared_task", "actor",
    # Signals / events (Django / blinker / pyee)
    "receiver", "connect", "listener", "subscriber", "subscribe",
    "on", "emit_handler",
    # Generic registries / hooks
    "register", "hook", "provider", "consumer", "handler", "dispatch",
    "rule",
    # Test frameworks
    "fixture", "parametrize", "mark",
    # GraphQL / RPC
    "query", "mutation", "subscription", "field", "resolver",
    # Build tools (e.g. nox, doit, pyinvoke)
    "session", "module_task",
})


# Chain tails recognised as framework registration calls — the JS /
# Go pattern where a handler is passed as an identifier argument to a
# routing or middleware-registration method. For
# ``app.get("/x", handler)``, the chain tail is ``get`` and ``handler``
# is the registered function. The set is curated against:
# Express / Fastify / Koa / Hono (HTTP verb methods + ``use`` + ``route``),
# Go net/http (``Handle``, ``HandleFunc``), gin / echo (capitalised HTTP
# verbs + ``Use`` + ``Group``), chi (mixed-case verbs + ``Method`` /
# ``MethodFunc`` / ``Mount``). The chain-length-2 gate (matching
# ``_decorators_indicate_framework_dispatch``'s philosophy) keeps bare
# ``get(...)`` / ``use(...)`` calls from being treated as registration:
# they're far more likely user-defined helpers than framework calls.
#
# FALSE-POSITIVE awareness:
#   * ``map.get(key)`` shape: any chain ending in ``get`` matches.
#     Mitigation: tail-set excludes the most generic verbs that double
#     as Map/Set accessors (``set``, ``has``); registered HTTP verbs
#     (``get``/``post``/etc.) cannot be cleanly disambiguated without
#     receiver-type tracking. Accepted: a function passed as the 2nd
#     arg to a ``somethign.get(...)`` call would be promoted as
#     framework_registered — but in practice ``map.get`` takes 1
#     argument (the key), and 2-arg ``.get(key, default)`` calls
#     don't pass identifier-function arguments. False-positive
#     promotion costs accuracy on dead-code findings (the consumer
#     skips a demotion that might have been correct); silencing
#     real frameworks costs false negatives. Bias toward
#     admitting the framework case.
_FRAMEWORK_REGISTRATION_TAILS: frozenset[str] = frozenset({
    # Express / Fastify / Koa / Hono — lowercase HTTP verbs + use + route.
    "get", "post", "put", "patch", "delete", "head", "options",
    "all", "use", "route", "param",
    # Go gin / echo — capitalised HTTP verbs + Use + Group + Static.
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
    "Any", "Use", "Group", "Static",
    # Go chi — mixed-case verbs + Method/MethodFunc + Mount + Handle.
    "Get", "Post", "Put", "Patch", "Delete", "Head", "Options",
    "Method", "MethodFunc", "Mount",
    # Go net/http — Handle + HandleFunc on *http.ServeMux + http pkg.
    "Handle", "HandleFunc",
})


# Single-name decorators where the framework-dispatch interpretation
# is unambiguous enough to override the chain-length-2 gate. Entries
# here MUST be distinctive enough that collision with user-defined
# pass-through decorators is rare. Generic names (``task``,
# ``fixture``, ``register``, ``handler``) are deliberately excluded
# because a project's own ``@task`` / ``@fixture`` is more likely to
# be a pass-through than framework dispatch — false-positive
# promotion of pass-through-decorated dead code is the worse error
# (silences real findings) vs false-negative on framework code
# (caught by the chain-length-2 form which projects more commonly
# use via ``@pytest.fixture`` / ``@celery.task``).
#
# Conservative starter set covers the highest-value cases where the
# bare form is idiomatic AND the name is distinctive:
#   * Django signals: ``@receiver(post_save, sender=User)`` — bare
#     ``receiver`` is the standard import-pattern; chain-length-1
#     is the dominant usage.
#   * Celery shared tasks: ``@shared_task`` — the import-then-bare
#     form is the recommended Celery pattern for app-agnostic tasks.
#   * Celery periodic tasks: ``@periodic_task(...)`` — distinctive
#     enough not to collide.
#   * dramatiq: ``@actor`` — domain-specific term, unlikely to be a
#     user-defined pass-through.
_FRAMEWORK_DISPATCH_NAKED_NAMES: frozenset[str] = frozenset({
    "receiver",
    "shared_task",
    "periodic_task",
    "actor",
})


def _decorators_indicate_framework_dispatch(
    decorators: Iterable[Any],
) -> bool:
    """True iff any decorator on the function matches the
    framework-dispatch registration shape.

    Two acceptance shapes:

      * **Chain length >= 2**: decorator is a method on an imported
        object (e.g. ``app.route``, ``pytest.fixture``,
        ``celery_app.task``). Tail name must be in
        ``_FRAMEWORK_DISPATCH_TAILS``. This is the dominant form
        across the supported frameworks and the safer signal —
        pass-through decorators are typically single names.
      * **Chain length 1**: bare single-name decorator whose name is
        in the narrower ``_FRAMEWORK_DISPATCH_NAKED_NAMES`` set.
        Reserved for distinctive framework-only names (Django
        ``@receiver``, Celery ``@shared_task``, etc.) where the
        bare form is idiomatic. Generic names (``task``,
        ``fixture``, ``register``) deliberately NOT in this set —
        their bare form is more likely a user pass-through.

    The split keeps the resolver from over-promoting pass-through
    decorators (which would silence legitimate dead-code findings)
    while admitting the bare framework-decorator patterns that
    Django / Celery / dramatiq projects commonly use.
    """
    for chain in decorators:
        if not isinstance(chain, (list, tuple)):
            continue
        if not chain:
            continue
        tail = str(chain[-1])
        if len(chain) >= 2 and tail in _FRAMEWORK_DISPATCH_TAILS:
            return True
        if len(chain) == 1 and tail in _FRAMEWORK_DISPATCH_NAKED_NAMES:
            return True
    return False


def _resolved_ancestor_chain(
    file_path: str,
    class_name: str,
    idx: _AdjacencyIndex,
) -> frozenset[str] | None:
    """Return the set of class names reachable from ``class_name``
    via base-class edges within ``file_path``, including
    ``class_name`` itself.

    Returns ``None`` if any base along the chain isn't defined in
    the same file — the resolver treats unresolvable bases as "we
    don't know the full hierarchy, don't narrow" rather than
    silently truncating. Cross-file inheritance is a follow-on
    project; today's narrowing only fires within a single file.
    """
    seen: set[str] = {class_name}
    stack: list[str] = [class_name]
    # Guard against pathological recursive base claims (a class
    # listing itself in its own bases, etc.). The stack-based walk
    # already deduplicates via ``seen``; this is the loop bound.
    iterations = 0
    while stack:
        iterations += 1
        if iterations > 1000:
            return None
        current = stack.pop()
        bases = idx.class_bases.get((file_path, current))
        if bases is None:
            # ``current == class_name`` and no class_bases entry
            # means the class wasn't captured (perhaps a non-Python
            # extractor or the extractor didn't emit). Skip when
            # current is the receiver itself; for resolution of
            # ancestors we need bases.
            if current == class_name:
                continue
            # Mid-chain unresolved base — cross-file inheritance
            # most likely. Bail out: we can't be confident the
            # narrowing wouldn't drop a real caller.
            return None
        for b in bases:
            # Bases stored as raw chain strings (e.g. ``A``,
            # ``mixins.M``). For same-file narrowing we only handle
            # bare class names. Dotted bases mean "imported from
            # another module" — bail to over-inclusive.
            if "." in b:
                return None
            if (file_path, b) not in idx.class_bases:
                # Base name not defined in this file. Could be a
                # builtin (``object``, ``Exception``) or imported
                # class. For ``object`` and the common builtins
                # narrowing is still safe — they have no project
                # methods that ``self.foo()`` could resolve to.
                # For imported classes we'd risk dropping real
                # callers. Conservative path: bail out.
                if b in _SAFE_BUILTIN_BASES:
                    continue
                return None
            if b not in seen:
                seen.add(b)
                stack.append(b)
    return frozenset(seen)


# Builtins whose presence as a base doesn't add unknown methods to
# the receiver's potential dispatch set. Safe to ignore when
# computing the ancestor chain — they can't define a method that
# a ``self.foo()`` could legitimately resolve to as far as project
# code goes.
_SAFE_BUILTIN_BASES: frozenset[str] = frozenset({
    "object", "Exception", "BaseException", "ValueError", "TypeError",
    "KeyError", "IndexError", "RuntimeError", "OSError", "IOError",
    "FileNotFoundError", "NotImplementedError", "StopIteration",
    "AttributeError", "ImportError", "ModuleNotFoundError",
    "UnicodeError", "ZeroDivisionError", "ArithmeticError",
    "LookupError", "MemoryError", "OverflowError", "NameError",
    "ReferenceError", "SyntaxError", "SystemError", "GeneratorExit",
    "KeyboardInterrupt", "SystemExit", "Warning", "Enum", "IntEnum",
    "Flag", "IntFlag", "StrEnum", "NamedTuple", "Protocol",
    "ABCMeta", "ABC",
    # tuple/dict/list/set subclass bases for common patterns
    "tuple", "list", "dict", "set", "frozenset", "str", "bytes",
    "bytearray", "int", "float", "bool", "complex",
})


def _method_match_compatible(
    *,
    receiver_class: str | None,
    receiver_file: str,
    target_class: str | None,
    idx: _AdjacencyIndex,
) -> bool:
    """True iff a ``self.foo()`` / ``cls.foo()`` call site whose
    enclosing class is ``receiver_class`` could legitimately resolve
    to a method ``foo`` defined on ``target_class``.

    Returns True in any "we don't know enough to narrow" case — the
    substrate prefers over-reporting callers to dropping real ones.
    """
    if receiver_class is None:
        # Call site wasn't ``self.foo()`` / ``cls.foo()``; no
        # narrowing possible (could be anything).
        return True
    if target_class is None:
        # Target is module-level, not a method. But ``method_match``
        # was already populated when the call's chain head was
        # unresolved — receiver_class being set tells us the call
        # was ``self.foo()`` against a class instance, which can't
        # resolve to a module-level function named ``foo``. Drop.
        return False
    if receiver_class == target_class:
        # Same class — definitely possible.
        return True
    chain = _resolved_ancestor_chain(receiver_file, receiver_class, idx)
    if chain is None:
        # Couldn't resolve the receiver's hierarchy (cross-file
        # inheritance, dynamic bases). Stay over-inclusive.
        return True
    return target_class in chain



def _go_local_function_target(file_record, call):
    """Validate one optional target against the captured inventory, never live IO."""
    from core.inventory.call_graph import _normalise_go_local_function_target
    from core.inventory._go_names import go_function_definition_matches_capture
    if file_record.get('language') != 'go':
        return None
    graph = file_record.get('call_graph') or {}
    fact = _normalise_go_local_function_target(call.get('go_local_function_target'))
    if (fact is None or graph.get('graph_quality_schema') != 1
            or graph.get('unresolved_call_schema') != 2
            or graph.get('unresolved_parse_incomplete') is not False
            or graph.get('parse_errors') or call.get('caller_status') != 'known'
            or call.get('callee_status') != 'unknown'
            or call.get('chain') != [fact['alias']]
            or call.get('caller_definition_id') != fact['caller_id']
            or call.get('start_byte') != fact['call_start'] or call.get('end_byte') != fact['call_end']
            or file_record.get('sha256') != fact['source_sha256']
            or graph.get('unresolved_source_sha256') != fact['source_sha256']):
        return None
    stat_hint = file_record.get('_stat')
    if (type(stat_hint) is not list or len(stat_hint) != 2
            or any(type(v) is not int for v in stat_hint)
            or stat_hint[1] != fact['source_bytes']):
        return None
    definitions = graph.get('definitions')
    if type(definitions) is not list or len(definitions) > 64 or any(type(d) is not dict for d in definitions):
        return None
    caller = [d for d in definitions if d.get('id') == fact['caller_id']]
    target = [d for d in definitions if d.get('id') == fact['target_id']]
    if len(caller) != 1 or len(target) != 1:
        return None
    caller, target = caller[0], target[0]
    if not all(go_function_definition_matches_capture(row, fact['source_sha256'], fact['source_bytes'])
               for row in (caller, target)):
        return None
    if (type(call.get('line')) is not int
            or not caller['line_start'] <= call['line'] <= caller['line_end']):
        return None
    if (caller.get('kind') != 'function' or target.get('kind') != 'function'
            or caller.get('method') is not False or target.get('method') is not False
            or caller.get('name') != call.get('caller') or target.get('name') != fact['target_name']
            or sum(d.get('name') == fact['target_name'] for d in definitions) != 1
            or sum(d.get('name') == call.get('caller') for d in definitions) != 1
            or any(type(caller.get(k)) is not int for k in ('start_byte', 'end_byte'))
            or not caller['start_byte'] <= fact['alias_start'] < fact['call_end'] <= caller['end_byte']):
        return None
    return target


def _go_graph_loss(file_record: dict, package_values: dict | None = None) -> bool:
    graph = file_record.get("call_graph") or {}
    if file_record.get("language") != "go" and graph.get("graph_quality_schema") != 1:
        return False
    if package_values and any(
            _go_package_value_call(file_record, call, package_values)
            or any(_go_is_package_value(file_record, name, package_values)
                   for name in call.get("argument_identifiers", []))
            for call in graph.get("calls", [])):
        return True
    return (graph.get("graph_quality_schema") != 1 or bool(graph.get("quality_losses"))
            # The old masking join is intentionally not a per-function caller
            # proof. Its original flags still disclose file-level uncertainty.
            or bool(set(graph.get("indirection") or ()) & _MASKING_FLAGS)
            or bool(graph.get("parse_errors"))
            or any(call.get("caller_status") not in ("known", "module")
                   or call.get("callee_status") not in ("known", "candidate")
                   or (call.get("callee_status") == "candidate" and len(call.get("chain") or []) != 2)
                   for call in graph.get("calls", [])))


_NAMESPACE_LANGUAGES = frozenset({"cpp", "csharp", "c_sharp", "php", "ruby"})


def _namespace_global_loss(cg: dict) -> bool:
    """Loss with an unknown target cannot be narrowed to one recorded tail."""
    return (cg.get("symbol_schema") != 2 or bool(cg.get("parse_errors"))
            or bool(cg.get("excluded_regions")) or bool(cg.get("indirection"))
            or any("unmodelled_import" in scope.get("lookup_reasons", [])
                   for scope in cg.get("scopes", [])))


def _namespace_environment(inventory: dict, idx: _AdjacencyIndex) -> tuple[dict, dict, set, dict, dict]:
    cached = getattr(idx, "_namespace_environment", None)
    if cached is not None and cached[0] is inventory:
        return cached[1]
    physical: dict[tuple[str | None, str | None], InternalFunction] = {(fn.file_path, fn.definition_id): fn
                for fns in idx.definitions.values() for fn in fns if fn.definition_id}
    qualified: dict[tuple[str | None, str], list[tuple[InternalFunction, dict]]] = {}
    scope_names: set[tuple[str | None, str]] = set()
    scopes_by_path: dict[str | None, dict] = {}
    alias_indexes = {}
    for fr in inventory.get("files", []):
        if not isinstance(fr, dict):
            continue
        cg = fr.get("call_graph") or {}
        if cg.get("symbol_schema") != 2:
            continue
        language = "csharp" if fr.get("language") == "c_sharp" else fr.get("language")
        scopes_by_path[fr.get("path")] = {scope["id"]: scope for scope in cg.get("scopes", [])}
        if language in ("cpp", "csharp"):
            from core.inventory.qualified_aliases import build_alias_index
            alias_indexes[fr.get("path")] = build_alias_index(cg.get("scopes", []), language)
        for scope in cg.get("scopes", []):
            if scope.get("kind") in ("namespace", "class"):
                name = ".".join(scope.get("segments", []))
                scope_names.add((language, name.casefold() if language == "php" else name))
        for definition in cg.get("definitions", []):
            fn = physical.get((fr.get("path"), definition.get("id")))
            name = definition.get("qualified_name")
            if fn is not None and name:
                key = (language, name.casefold() if language == "php" else name)
                qualified.setdefault(key, []).append((fn, definition))
    result = physical, qualified, scope_names, scopes_by_path, alias_indexes
    idx._namespace_environment = (inventory, result)
    return result


def _namespace_call_targets(fr: dict, call: dict, environment: tuple[dict, dict, set, dict, dict]) -> tuple[list[FunctionId], bool]:
    """Resolve supported literal lexical lookups; never choose a collision winner."""
    cg = fr.get("call_graph") or {}
    chain = call.get("chain") or []
    if cg.get("symbol_schema") != 2 or not chain or cg.get("parse_errors") or cg.get("indirection"):
        return [], False
    receiver = call.get("receiver_class")
    recover_private = (fr.get("language") in ("csharp", "c_sharp") and receiver
                       and not call.get("lookup_complete"))
    scopes = environment[3].get(fr.get("path"), {})
    scope = scopes.get(call.get("scope_id"))
    php_alias_target = None
    php_prefix_alias = (call.get("lookup_mode") == "php-qualified-function"
                        and 2 <= len(chain) <= 32
                        and all(isinstance(part, str) and part.isidentifier() for part in chain))
    if (fr.get("language") == "php" and not call.get("absolute")
            and (len(chain) == 1 or php_prefix_alias)
            and scope is not None and scope.get("identity_complete")):
        lexical = scope
        for _ in range(128):
            if lexical is None:
                break
            if lexical.get("kind") in ("file", "namespace"):
                imports = lexical.get("imports") or {}
                imports = imports if isinstance(imports, dict) else {}
                alias_key = "php_namespace_aliases" if php_prefix_alias else "php_function_aliases"
                aliases = imports.get(alias_key) or {}
                if (isinstance(aliases, dict) and len(aliases) <= 128
                        and not imports.get(alias_key + "_refused")):
                    fact = aliases.get(chain[0].casefold())
                    if isinstance(fact, dict):
                        target, end = fact.get("target"), fact.get("end_byte")
                        start = call.get("start_byte")
                        if (isinstance(target, str) and len(target) <= 1024
                                and 1 <= len(target.split(".")) <= 32
                                and all(part.isidentifier() for part in target.split("."))
                                and type(end) is int and type(start) is int and 0 <= end <= start):
                            expanded = ".".join([target, *chain[1:]]) if php_prefix_alias else target
                            if len(expanded) <= 1024 and len(expanded.split(".")) <= 32:
                                php_alias_target = expanded
                break  # imports belong to this lexical declaration part only
            lexical = scopes.get(lexical.get("parent_id"))
    qualified_alias_target = None
    if (len(environment) > 4 and not receiver and not call.get("absolute")
            and call.get("lookup_mode") in ("qualified", "csharp-qualified")
            and scope is not None and scope.get("identity_complete")):
        alias_index = environment[4].get(fr.get("path"))
        alias_scope_id = call.get("scope_id")
        alias_call_start = call.get("start_byte")
        if (alias_index is not None and isinstance(alias_scope_id, str)
                and type(alias_call_start) is int):
            from core.inventory.qualified_aliases import resolve_qualified_alias
            qualified_alias_target = resolve_qualified_alias(
                alias_index, chain, scope_id=alias_scope_id,
                call_start=alias_call_start, scope_names=environment[2])
    recover_qualified_alias = qualified_alias_target is not None
    recover_php_alias = php_alias_target is not None
    recover_php_absolute = bool(
        fr.get("language") == "php" and call.get("absolute")
        and not call.get("lookup_complete") and not receiver
        and scope is not None and scope.get("identity_complete")
    )
    if not call.get("lookup_complete") and not recover_private and not recover_php_absolute and not recover_php_alias and not recover_qualified_alias:
        return [], False
    if fr.get("language") == "ruby" or call.get("receiver_type"):
        return [], False
    if scope is None:
        return [], False
    qualified = environment[1]
    language = "csharp" if fr.get("language") == "c_sharp" else fr.get("language")
    suffix = qualified_alias_target or php_alias_target or ".".join(chain)
    check_scope = scope
    while check_scope is not None:
        if chain[0] in check_scope.get("value_bindings", []):
            return [], False
        check_scope = scopes.get(check_scope.get("parent_id"))
    if cg.get("indirection"):
        return [], False
    prefixes: list[str] = []
    if receiver:
        if language not in ("cpp", "csharp"):
            return [], False
        class_scope = scope
        while class_scope is not None and class_scope.get("kind") != "class":
            class_scope = scopes.get(class_scope.get("parent_id"))
        if class_scope is None or class_scope.get("segments", [])[-1:] != [receiver]:
            return [], False
        if len(chain) == 2 and chain[0] == "this":
            suffix = chain[-1]
        elif len(chain) != 1:
            return [], False
        prefixes = [".".join(class_scope.get("segments", []))]
    elif call.get("absolute") or recover_php_alias or recover_qualified_alias:
        prefixes = [""]
    else:
        while scope is not None:
            if not scope.get("lookup_complete"):
                return [], False
            if scope.get("kind") != "function":
                prefix = ".".join(scope.get("segments", []))
                if prefix not in prefixes:
                    prefixes.append(prefix)
            scope = scopes.get(scope.get("parent_id"))
    for prefix in prefixes:
        name = f"{prefix}.{suffix}" if prefix else suffix
        key = (language, name.casefold() if language == "php" else name)
        candidates = [(fn, d) for fn, d in qualified.get(key, [])
                      if d.get("linkage") != "internal" or fn.file_path == fr.get("path")]
        if candidates:
            if recover_php_absolute or recover_php_alias or recover_qualified_alias:
                # Absolute spelling bypasses lexical import aliases, but a
                # physical declaration alone does not prove availability.
                return [fn for fn, definition in candidates
                        if definition.get("identity_complete")], False
            if len(candidates) == 1:
                definition = candidates[0][1]
                direct = not receiver or definition.get("dispatch") in ("direct", "private-direct")
                complete = definition.get("lookup_complete") or (
                    recover_private and definition.get("dispatch") == "private-direct"
                    and definition.get("identity_complete"))
                if direct and complete:
                    return [candidates[0][0]], True
            return [fn for fn, _ in candidates], False
        head = f"{prefix}.{chain[0]}" if prefix else chain[0]
        head_key = (language, head.casefold() if language == "php" else head)
        if head_key in environment[2]:
            # A namespace/type head ends lookup even when the requested member
            # is unavailable. Bare construction must not bind an outer function.
            return [], False
    if recover_php_absolute or recover_php_alias or recover_qualified_alias:
        return [], False
    if call.get("absolute") or (call.get("lookup_mode") == "qualified" and prefixes == [""]):
        return [ExternalFunction(suffix)], True
    return [], False


def _canonical_internal(idx: _AdjacencyIndex, fn: InternalFunction) -> InternalFunction:
    if fn.definition_id:
        return fn
    candidates = [d for d in idx.definitions.get((fn.file_path, fn.name), ()) if not fn.line or d.line == fn.line]
    return candidates[0] if len(candidates) == 1 else fn


def _resolve_caller(
    idx: _AdjacencyIndex,
    file_path: str,
    caller_name: str | None,
    call_line: int,
    *,
    caller_span_facts: tuple[dict[str, dict[int, int] | None], set[int], set[str]] | None = None,
    body_proved: bool = False,
) -> InternalFunction | None:
    """Map ``caller_name`` (lexical enclosing fn-name in ``file_path``)
    to its :class:`InternalFunction` definition record.

    When multiple definitions share the same ``(file_path, name)``
    (rare: same-name nested defs), fresh Python spans and a matched
    positive import-body observation can establish the containing named
    owner. Missing/header/deferred facts do not establish that new proof.
    Other languages retain the legacy greatest-start heuristic.
    """
    if not caller_name:
        return None
    candidates = idx.definitions.get((file_path, caller_name))
    if not candidates:
        return None
    if file_path.endswith((".py", ".pyi")):
        if caller_span_facts is None:
            return None
        if (caller_name in caller_span_facts[2]
                and caller_span_facts[0].get(caller_name) is None):
            return None  # Do not let duplicate raw rows collapse into new uniqueness.
    if len(candidates) == 1:
        return next(iter(candidates))
    if file_path.endswith((".py", ".pyi")):
        if caller_span_facts is None or not body_proved:
            return None
        spans = caller_span_facts[0].get(caller_name)
        if spans is None or set(spans) != {fn.line for fn in candidates}:
            return None
        containing = [fn for fn in candidates if fn.line <= call_line <= spans[fn.line]]
        if not containing:
            return None
        owner = max(containing, key=lambda fn: fn.line)
        # The matched positive body row, not physical line equality alone,
        # distinguishes ordinary body sites from header/deferred observations.
        return owner
    # Pick the def with greatest line ≤ call_line.
    eligible = [c for c in candidates if c.line <= call_line]
    if eligible:
        return max(eligible, key=lambda c: c.line)
    return min(candidates, key=lambda c: c.line)


def _record_call_line(
    call_lines_acc: dict[tuple[InternalFunction, FunctionId], set[int]],
    caller: InternalFunction,
    callee: FunctionId,
    line: int,
) -> None:
    """Add ``line`` to the build-time staging set for ``(caller,
    callee)``.

    Forward / reverse edges are deduplicated; this side-index keeps
    multiplicity for evidence rendering ("X calls Y at lines …").
    Staged as sets and frozen to sorted tuples ONCE at the end of the
    index build — rebuilding a sorted tuple per insert was O(n²) per
    edge pair on hostile many-calls-one-pair files."""
    call_lines_acc.setdefault((caller, callee), set()).add(line)


def _apply_reexport_aliases(
    idx: _AdjacencyIndex, *, ambiguous_qualified: frozenset[str] = frozenset(),
) -> int:
    """One iteration of ``__init__.py`` re-export alias discovery.

    Walks every ``__init__.py`` in the inventory's call-graph data,
    resolves each relative import to a fully-qualified source, and
    when that source is in ``qualified_to_internal``, registers the
    re-exported alias as another entry pointing at the same
    InternalFunction. Returns the number of new aliases added so the
    caller can iterate to fixed-point (transitive re-exports).

    The re-export pass needs the call_graph data, which lives on
    ``file_record["call_graph"]`` not on the ``_AdjacencyIndex`` —
    we receive the index because that's what we mutate, but reading
    the data requires the inventory. We stash the inventory on the
    index temporarily during build so this helper can find it.
    """
    inv = getattr(idx, "_inventory_for_reexport_pass", None)
    if inv is None:
        return 0
    added = 0
    for file_record in inv.get("files", []):
        if not isinstance(file_record, dict):
            continue
        path = file_record.get("path") or ""
        if not (path.endswith("/__init__.py") or path == "__init__.py"):
            continue
        cg = file_record.get("call_graph")
        if not cg:
            continue
        rel_imports = cg.get("relative_imports") or []
        abs_imports = cg.get("imports") or {}
        if not rel_imports and not abs_imports:
            continue
        # Package this __init__.py defines (path → dotted form).
        pkg_path = "" if path == "__init__.py" else path[:-len("/__init__.py")]
        pkg_dotted_candidates: list[str] = []
        if pkg_path:
            pkg_dotted_candidates.append(pkg_path.replace("/", "."))
            if pkg_path.startswith("src/"):
                stripped = pkg_path[len("src/"):]
                if stripped:
                    pkg_dotted_candidates.append(stripped.replace("/", "."))
        else:
            pkg_dotted_candidates.append("")
        for ri in rel_imports:
            if not isinstance(ri, (list, tuple)) or len(ri) < 3:
                continue
            level = int(ri[0])
            module = str(ri[1] or "")
            name = str(ri[2] or "")
            asname = ri[3] if len(ri) > 3 else None
            if level <= 0 or not name:
                continue
            for pkg_dotted in pkg_dotted_candidates:
                # Walk up ``level - 1`` package levels from the
                # file's package. Level 1 means current package.
                parts = pkg_dotted.split(".") if pkg_dotted else []
                ascend = level - 1
                if ascend > len(parts):
                    # ``from ..`` from a top-level package — skip;
                    # there's no further ancestor.
                    continue
                ancestor = ".".join(
                    parts[: len(parts) - ascend] if ascend > 0 else parts
                )
                # Compose the source qualified name: ancestor + module
                if module:
                    source_module = (
                        f"{ancestor}.{module}" if ancestor else module
                    )
                else:
                    source_module = ancestor
                if not source_module:
                    continue
                source_full = f"{source_module}.{name}"
                target_internal = idx.qualified_to_internal.get(source_full)
                if target_internal is None:
                    continue
                alias_name = asname or name
                alias_full = (
                    f"{pkg_dotted}.{alias_name}" if pkg_dotted
                    else alias_name
                )
                if (alias_full not in ambiguous_qualified
                        and alias_full not in idx.qualified_to_internal):
                    idx.qualified_to_internal[alias_full] = target_internal
                    added += 1
        # Absolute-import re-exports: ``core/__init__.py`` doing
        # ``from core.config import RaptorConfig`` makes
        # ``core.RaptorConfig`` available to callers via ``from core
        # import RaptorConfig``. Walk this file's imports map and
        # treat each entry as a potential re-export from this package.
        # (The local-name → qualified-name map is exactly what we
        # need: local_name is the alias-as-seen-from-outside, and
        # qualified is the source we look up in qualified_to_internal.)
        for local_name, qualified in abs_imports.items():
            if not qualified:
                continue
            target_internal = idx.qualified_to_internal.get(qualified)
            if target_internal is None:
                continue
            for pkg_dotted in pkg_dotted_candidates:
                alias_full = (
                    f"{pkg_dotted}.{local_name}" if pkg_dotted
                    else local_name
                )
                if alias_full == qualified:
                    # Trivial self-alias — qualified is already in
                    # the map under itself. Skip (would be a no-op
                    # but for the ``added`` counter, which would
                    # let us re-process every iteration).
                    continue
                if (alias_full not in ambiguous_qualified
                        and alias_full not in idx.qualified_to_internal):
                    idx.qualified_to_internal[alias_full] = target_internal
                    added += 1
    return added


def _file_path_to_module(rel_path: str) -> str | None:
    """Universal file-path → module conversion used by the same-file
    bare-name fast-path in ``function_called``.

    ``c/heartbeat.c`` → ``c.heartbeat``;
    ``packages/foo/bar.py`` → ``packages.foo.bar``;
    ``src/api/handler.rs`` → ``src.api.handler``.

    Matches the convention ``core.orchestration.reachability_enrichment.
    _path_to_module`` uses for the prepass — the prepass passes module-
    qualified names like ``c.heartbeat.read_u16_be`` to function_called,
    so the resolver needs to recognise the same module form to match
    same-file bare-name calls against them.

    Differs from ``_path_derived_module`` above: this helper is
    language-agnostic (strips ANY single suffix) and emits just the
    module, not a function-qualified candidate list. The two helpers
    serve different fast-paths and intentionally diverge in scope.

    ``pkg/__init__.py`` maps to ``pkg.__init__`` — matching
    ``core.paths.path_to_module``, which every ``function_called``
    caller (the enrichment prepass, reach_audit, the CodeQL
    prefilter) uses to build the queried qualified name. The old
    collapsed ``pkg`` form never matched those queries, so every
    ``__init__.py`` function read not_called through the same-file
    bare-name fast-path; the fast-path keeps a stripped-form alias
    for callers still holding the collapsed convention.

    Returns ``None`` for paths with no extension (extensionless
    scripts, Makefile-shaped artefacts) — those don't participate
    in module-style namespacing.
    """
    if not rel_path:
        return None
    from pathlib import PurePosixPath
    p = PurePosixPath(rel_path.replace("\\", "/"))
    if not p.suffix:
        return None
    parts = list(p.with_suffix("").parts)
    if not parts:
        return None
    return ".".join(parts)


def _path_derived_module(
    file_path: str, class_name: str, fn_name: str,
) -> list[str]:
    """Synthesise candidate ``<file_module>.<class_name>.<fn_name>``
    forms for languages where the file IS the module (Python / JS-TS
    / Ruby where no top-level module declaration sets
    ``package_name``).

    Returns one or two candidates — the raw path-derived form, plus
    a src-stripped form when the path starts with ``src/`` (the
    common Python src-layout / JS-TS monorepo convention). Empty
    list when the extension isn't recognised.
    """
    base = file_path
    suffix_match = None
    for suffix in (".pyi", ".py", ".tsx", ".jsx", ".mjs", ".cjs",
                    ".ts", ".js", ".rb", ".lua"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            suffix_match = suffix
            break
    if suffix_match is None:
        return []
    if suffix_match in (".py", ".pyi"):
        # Only __init__ is a Python package entry point. Ordinary
        # index.py and init.py retain their own module identities.
        base = base.removesuffix("/__init__")
    elif base.endswith("/__init__"):
        base = base[: -len("/__init__")]
    elif base.endswith("/index"):
        base = base[: -len("/index")]
    elif base.endswith("/init"):
        base = base[: -len("/init")]
    if not base:
        return []
    out: list[str] = [f"{base.replace('/', '.')}.{class_name}.{fn_name}"]
    for prefix in ("src/", "luasrc/", "lib/"):
        if base.startswith(prefix):
            stripped = base[len(prefix):]
            if stripped:
                out.append(
                    f"{stripped.replace('/', '.')}.{class_name}.{fn_name}",
                )
            break
    return out


def _candidate_qualified_names(
    file_path: str,
    fn_name: str,
    *,
    package_name: str | None = None,
    class_name: str | None = None,
) -> list[str]:
    """Heuristic: derive plausible qualified names for an
    InternalFunction defined at ``(file_path, fn_name)``.

    Returns at most a handful of candidates (typically 1-2). Used by
    the index builder to canonicalise external callee edges that
    actually resolve to project-defined functions.

    Path-based heuristics (Python, JS/TS, Ruby): the file path
    encodes the module shape:
      * ``a/b/c.py`` → ``a.b.c``
      * ``a/b/__init__.py`` → ``a.b``
      * ``src/a/b/c.py`` → ``a.b.c`` (src-layout)
      * ``a/b/c.js`` → ``a.b.c`` / ``a/b/c``

    Declaration-based languages (Go, Java, Rust, C#, PHP) need
    the source's own package declaration to resolve correctly —
    the dir name is NOT authoritative. Those languages populate
    ``FileCallGraph.package_name`` from the extractor, and the
    resolver threads it in via ``package_name``.

    Returns an empty list when the file type isn't recognised and
    no package_name was supplied. Multiple candidates are returned
    in priority order; consumers do ``setdefault`` so the highest-
    confidence form wins.
    """
    candidates: list[str] = []

    # Declaration-based path: ``package_name`` from the extractor.
    # The qualified form depends on whether the language allows
    # module-level functions:
    #   * Java: every function lives inside a class. ONLY the
    #     class-qualified form ``<pkg>.<Class>.<method>`` is a
    #     valid resolution; the module-level form would falsely
    #     collide with another file declaring class ``<pkg>``.
    #   * C# / PHP: methods live inside classes, but module-level
    #     functions / global functions exist. Emit class-qualified
    #     first; fall through to module-level when no class.
    #   * Go / Rust: free functions are the norm; emit module-
    #     level. (Class-qualified is added too when present —
    #     Rust impl methods + Go method receivers benefit.)
    class_required = file_path.endswith(".java")
    if package_name and class_name:
        candidates.append(f"{package_name}.{class_name}.{fn_name}")
    # In Java, a method with no class context shouldn't exist — skip
    # the module-level form to avoid colliding with other files'
    # class-qualified candidates that happen to share the dotted
    # prefix (e.g. ``com.example.Util.helper`` where one file's
    # package is ``com.example.Util`` and another's class is
    # ``Util``). (The previous outer guard ``not (class_required and
    # class_name is None)`` was behaviour-equivalent to this given
    # the inner ``not class_required`` — one of the two conditions
    # was dead.)
    if package_name and not class_required:
        candidates.append(f"{package_name}.{fn_name}")

    # Python path-based heuristic.
    if file_path.endswith((".py", ".pyi")):
        base = file_path
        for suffix in (".pyi", ".py"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        base = base.removesuffix("/__init__")
        if base:
            candidates.append(f"{base.replace('/', '.')}.{fn_name}")
        # src-layout: ``src/mypkg/foo.py`` is imported as ``mypkg.foo``
        if base.startswith("src/"):
            stripped = base[len("src/"):]
            if stripped:
                candidates.append(
                    f"{stripped.replace('/', '.')}.{fn_name}",
                )

    # JS/TS / Ruby: file IS the module. Cross-package call sites
    # reference the file path (sans extension) or a stripped form.
    # Both shapes feed the import map.
    if file_path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
                            ".rb")):
        base = file_path
        for suffix in (".tsx", ".mjs", ".cjs", ".jsx", ".js", ".ts", ".rb"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        base = base.removesuffix("/index")
        if base:
            module_form = base.replace("/", ".")
            # Class-qualified takes priority — JS / Ruby classes
            # exported from the file appear as ``<module>.<Class>.
            # <method>`` to importing callers that reference the
            # method via the class.
            if class_name:
                candidates.append(
                    f"{module_form}.{class_name}.{fn_name}",
                )
            # Dotted form (matches Ruby module nesting + JS's
            # canonical import-path-to-dotted transform).
            candidates.append(f"{module_form}.{fn_name}")

    return candidates


def _resolve_callee_chain(
    chain: list[str],
    imports: dict[str, str],
) -> ExternalFunction | None:
    """Map a call chain to an :class:`ExternalFunction` via the file's
    import map. Returns None if the chain head isn't in the import
    map.

    Note: this never returns :class:`InternalFunction` — internal
    edges via local bare-name calls are handled by the caller (the
    fall-through path in ``_get_or_build_index`` looks up
    ``definitions[(path, tail)]``).
    """
    if not chain:
        return None
    if len(chain) == 1:
        bound = imports.get(chain[0])
        if bound is None:
            return None
        return ExternalFunction(qualified_name=bound)
    head = chain[0]
    bound = imports.get(head)
    if bound is None:
        return None
    middle = ".".join(chain[1:-1])
    qualified = f"{bound}.{middle}.{chain[-1]}" if middle else f"{bound}.{chain[-1]}"
    return ExternalFunction(qualified_name=qualified)


# ---------------------------------------------------------------------------
# Public API: callers_of / callees_of
# ---------------------------------------------------------------------------


def callers_of(
    inventory: dict[str, Any],
    target: FunctionId,
    *,
    exclude_test_files: bool = True,
    use_cache: bool = True,
) -> CallersResult:
    """Return 1-hop callers of ``target``.

    ``target`` may be :class:`InternalFunction` (a project-defined
    function — find every internal caller) or :class:`ExternalFunction`
    (a dep-defined function — find every internal caller, same
    semantics as ``function_called`` but returning structured caller
    identities rather than evidence pairs).

    Test-file callers are filtered when ``exclude_test_files`` is
    True (the default; matches existing ``function_called``
    behaviour).
    """
    if type(use_cache) is not bool:
        raise TypeError("use_cache must be a bool")
    if use_cache:
        idx = _get_or_build_index(
            inventory, exclude_test_files=exclude_test_files,
        )
    else:
        idx = _get_or_build_index(
            inventory, exclude_test_files=exclude_test_files, use_cache=False,
        )

    # Aliasing: if the caller passes ``ExternalFunction("pkg.mod.fn")``
    # but ``pkg.mod.fn`` is a project-defined function, follow the
    # alias so we return the same callers as
    # ``callers_of(InternalFunction(...))``. The index canonicalises
    # forward edges to InternalFunction, so without this lookup the
    # External form would silently return 0.
    if isinstance(target, InternalFunction):
        target = _canonical_internal(idx, target)
    if isinstance(target, ExternalFunction):
        aliased = idx.qualified_to_internal.get(target.qualified_name)
        if aliased is not None:
            target = aliased

    definitive_set: set[InternalFunction] = set(
        idx.reverse.get(target, set())
    )

    # Uncertain: file-level masking flags on the caller's file +
    # target tail mention. Indexed by tail (see _AdjacencyIndex).
    target_tail = (
        target.name if isinstance(target, InternalFunction)
        else target.qualified_name.rsplit(".", 1)[-1]
    )
    uncertain_pairs = idx.uncertain_caller_pairs(target_tail)
    # Drop callers that are already definitive — uncertain only
    # matters when there's NO definitive evidence in that file. But
    # uncertain is per-fn, not per-file, so we filter by fn.
    uncertain_set: set[InternalFunction] = {
        fn for (fn, _flag) in uncertain_pairs
        if fn not in definitive_set
    }
    if len(target_tail) >= 4096:
        # The existing import inverse index retains the actual long bound
        # tail independently of the bounded uncertainty-tail storage. Reuse
        # its candidate files and the existing factored file/function record;
        # do not expand every long symbol across every function at build time.
        lookup = _get_function_called_index(inventory)
        files = inventory.get("files") or []
        for file_index in lookup.files_by_token.get(target_tail, ()):
            record = files[file_index]
            if not _js_unbound_alias_could_have_tail(record, target_tail):
                continue
            entry = idx.masked_file_callers.get(record.get("path") or "")
            if entry is not None:
                uncertain_set.update(fn for fn in entry[1] if fn not in definitive_set)

    if isinstance(target, InternalFunction) and not target.definition_id:
        physical = [fn for fn in idx.definitions.get((target.file_path, target.name), ()) if not target.line or fn.line == target.line]
        if len(physical) > 1:
            uncertain_set.update(caller for fn in physical for caller in idx.reverse.get(fn, ()))

    # Method-match overinclusive: only meaningful when target is
    # internal (we're saying "any unresolved-head ...foo() chain
    # might call this target named foo"). For external targets,
    # method-match doesn't apply.
    #
    # Class-aware narrowing: each method_match entry carries the
    # receiver's class name (None when unknown). If the target is
    # a method of class T and the receiver's class R is known, we
    # can drop the entry when T isn't in R's ancestor chain — a
    # ``self.foo()`` inside ``class B`` can't possibly resolve to
    # ``class C.foo`` when B and C are unrelated. Entries with
    # ``receiver_class=None`` stay (the safe over-inclusive
    # default).
    method_match_set: set[InternalFunction] = set()
    if isinstance(target, InternalFunction):
        candidates = idx.method_match.get(target.name, set())
        target_class = idx.class_of_method.get(target)
        narrowed: set[InternalFunction] = set()
        for caller, receiver_class in candidates:
            if _method_match_compatible(
                    receiver_class=receiver_class,
                    receiver_file=caller.file_path,
                    target_class=target_class,
                    idx=idx):
                narrowed.add(caller)
        method_match_set = narrowed - definitive_set - uncertain_set

    if exclude_test_files:
        definitive_set = {fn for fn in definitive_set
                          if fn.file_path not in idx.test_paths}
        uncertain_set = {fn for fn in uncertain_set
                         if fn.file_path not in idx.test_paths}
        method_match_set = {fn for fn in method_match_set
                            if fn.file_path not in idx.test_paths}

    return CallersResult(
        unresolved_files=tuple(sorted(path for path in idx.unresolved_files
                                      if not exclude_test_files or path not in idx.test_paths)),
        definitive=tuple(_sorted_internal(definitive_set)),
        uncertain=tuple(_sorted_internal(uncertain_set)),
        method_match_overinclusive=tuple(_sorted_internal(method_match_set)),
    )


def is_framework_callable(
    inventory: dict[str, Any],
    target: InternalFunction,
    *,
    exclude_test_files: bool = True,
) -> bool:
    """True iff ``target`` carries a framework-dispatch registration
    decorator (``@app.route``, ``@cli.command``, ``@task.fixture``,
    etc.). Such functions are reachable from outside the static call
    graph — the framework invokes them at runtime via internal
    dispatch — and consumers should treat them as live entry points
    even when ``callers_of`` returns an empty definitive set.

    See ``_FRAMEWORK_DISPATCH_TAILS`` for the heuristic.
    """
    idx = _get_or_build_index(inventory, exclude_test_files=exclude_test_files)
    return _canonical_internal(idx, target) in idx.framework_callable


def is_registered_via_call(
    inventory: dict[str, Any],
    target: InternalFunction,
    *,
    exclude_test_files: bool = True,
) -> bool:
    """True iff ``target`` is passed as an identifier argument to a
    recognised framework registration call (``http.HandleFunc("/x",
    target)``, ``app.get("/users", target)``, ``router.use(target)``,
    etc.). Sister to :func:`is_framework_callable` but for the JS / Go
    pattern where the framework registers handlers via call arguments
    rather than decorators.

    Same-file matching only: ``target`` must be defined in the same
    file as the registration call. Cross-file resolution (handler in
    handlers.js, registration in routes.js) requires walking the
    file's import map and is a documented limitation — same as
    ``is_framework_callable``'s cross-file caveats for decorators.

    See ``_FRAMEWORK_REGISTRATION_TAILS`` for the registration-call
    pattern set.
    """
    idx = _get_or_build_index(inventory, exclude_test_files=exclude_test_files)
    return _canonical_internal(idx, target) in idx.framework_registered


def module_aborts_on_load(
    inventory: dict[str, Any],
    file_path: str,
) -> dict[str, Any] | None:
    """Return the module-load-abort record for ``file_path`` if the
    inventory builder detected an unconditional top-of-module abort
    (``raise ImportError`` / ``throw new Error`` / ``init() panic`` /
    ``compile_error!``), else ``None``.

    When non-None, no function defined in the file (at or below the
    abort's line) is reachable through normal import / link: the
    file's top-level execution aborts before those bindings complete.
    Consumers treat this as a whole-file reachability gate that
    supersedes in-file call edges — a function called only by peers
    in the same aborting file is still dead, because the file never
    finishes loading.

    The returned dict carries ``line`` (1-indexed location of the
    abort) and ``summary`` (short label, e.g. ``"raise ImportError"``)
    — see :class:`core.inventory.module_load_abort.ModuleLoadAbort`.
    Detected at inventory-build time and stored on the file record;
    this accessor is a simple path-keyed lookup (no index build).
    """
    if not file_path:
        return None
    normalised = file_path.replace("\\", "/")
    index = _files_by_path(inventory)
    file_record = index.get(normalised)
    if file_record is not None:
        abort = file_record.get("module_aborts_on_load")
        return abort if isinstance(abort, dict) else None
    return None


def build_excluded(
    inventory: dict[str, Any],
    file_path: str,
) -> dict[str, Any] | None:
    """Return the build-exclusion record for ``file_path`` if the inventory
    builder detected that the file is never compiled (e.g. Go
    ``//go:build ignore``), else ``None``.

    When non-None, NO function in the file is reachable: the translation unit
    is excluded from the build, so nothing in it is compiled or linked —
    regardless of in-file call edges or external linkage. Unlike
    :func:`module_aborts_on_load` this is whole-file with no line threshold
    (a compile-time, not runtime, property). HEURISTIC, not sound: a build
    constraint is config-dependent (a forced build / alternate tag set could
    include the file), so consumers surface-only — demote / annotate, never
    hard-suppress.

    The returned dict carries ``line`` (constraint location, display-only)
    and ``summary`` (e.g. ``"//go:build ignore"``). Path-keyed lookup via
    :func:`_files_by_path` — O(1) instead of O(files) per call.
    """
    if not file_path:
        return None
    normalised = file_path.replace("\\", "/")
    index = _files_by_path(inventory)
    file_record = index.get(normalised)
    if file_record is not None:
        rec = file_record.get("build_excluded")
        return rec if isinstance(rec, dict) else None
    return None


def _select_item_by_line(
    candidates: list[dict[str, Any]],
    line: int,
) -> list[dict[str, Any]]:
    """Narrow same-name inventory items to the single best match for a
    query line. Shared by the binary-oracle / frida accessors so the
    disambiguation can't drift between copies (it had, three ways).

    Production callers (semgrep, codeql) pass the line OF THE FINDING,
    which is typically INSIDE the function, not at its first line. The
    documented heuristic (adversarial review P0-C-3):

      1. Prefer the innermost item whose ``[line_start, line_end]``
         range contains the line — a missing/0 ``line_end`` is treated
         as open-ended, and "innermost" = greatest ``line_start``.
      2. Otherwise fall back to the item whose ``line_start`` is the
         CLOSEST one <= the query line (extractors sometimes under-
         report ``line_end``; the containing function is still the one
         that starts nearest above the finding).
      3. Otherwise (query line precedes every candidate) the line
         cannot disambiguate — return ALL candidates, exactly like
         ``line == 0``. This constraint is load-bearing for the
         suppression-grade consumers (``binary_oracle_absent``,
         ``is_lexically_dead``): they require EVERY returned candidate
         to be dead, so a first-candidate tie-break here would let a
         dead namesake hard-suppress a live function whenever the
         finding line sits above the first definition. The promote-only
         consumers (``binary_call_edge_present``, the frida witnesses)
         use any-of semantics, so widening to all candidates can only
         promote reachability — the fail-safe direction.

    No-op when ``line`` is 0/unset or there's at most one candidate.
    """
    if not line or len(candidates) < 2:
        return candidates
    enclosing = [
        it for it in candidates
        if int(it.get("line_start") or 0) <= line
        and (int(it.get("line_end") or 0) == 0
             or line <= int(it.get("line_end") or 0))
    ]
    if enclosing:
        latest = max(int(it.get("line_start") or 0) for it in enclosing)
        return [it for it in enclosing if int(it.get("line_start") or 0) == latest]
    preceding = [
        it for it in candidates
        if 0 < int(it.get("line_start") or 0) <= line
    ]
    if preceding:
        return [max(
            preceding,
            key=lambda it: int(it.get("line_start") or 0),
        )]
    # Query line precedes every candidate: no disambiguation possible —
    # behave like line == 0 (all candidates) so the dead-witness
    # accessors keep their ALL-namesakes-dead requirement (rule 3).
    return candidates


def binary_call_edge_present(
    inventory: dict[str, Any],
    file_path: str,
    name: str,
    line: int = 0,
) -> bool:
    """True iff the function ``name`` in ``file_path`` has at least
    one incoming direct call edge in the binary's call graph
    (extracted via ``binary_oracle_edges``). Affirmative reachability
    evidence: source extraction may have missed the call edge (header-
    inline, indirect dispatch the analyser couldn't resolve, etc.) but
    the binary mechanically shows the function is called.

    HEURISTIC — binary direct-edge extraction (r2 ``axffj``) misses
    indirect calls (~8% on the Inc 3 corpora) so a False here does NOT
    imply the function is unreachable; it just means we have no direct-
    edge evidence. earns_suppression=False because this is a REACHABLE
    witness; it shouldn't license dropping findings, only promote
    reachability uncertainty for upstream consumers (Inc 2b Tier 1).

    Path-keyed lookup via the shared inverse index (avoids the
    O(N_files × N_items) walk per call). When ``line`` is provided
    AND there are multiple same-name candidates, pick the item whose
    line range CONTAINS the query line (production callers pass the
    line OF THE FINDING, not the function's first line)."""
    if not file_path or not name:
        return False
    normalised = file_path.replace("\\", "/")
    idx = _get_bo_item_index(inventory)
    by_name = idx.get(normalised)
    if not by_name:
        return False
    candidates = by_name.get(name)
    if not candidates:
        return False
    candidates = _select_item_by_line(candidates, line)
    for item in candidates:
        meta = item.get("metadata")
        if not isinstance(meta, dict):
            continue
        edges = meta.get("binary_oracle_edges")
        if edges:
            return True
    return False


def frida_runtime_trace_present(
    inventory: dict[str, Any],
    file_path: str,
    name: str,
    line: int = 0,
) -> bool:
    """True when frida observed this function executing at runtime.

    Checks for ``metadata.frida_runtime_trace.observed`` on the
    inventory item. The enrichment pipeline sets this when the
    function name appears in frida's events.jsonl output.

    SOUND — runtime observation is mechanically sound evidence of
    reachability (stronger than static call-graph edges). But
    earns_suppression=False because this PROMOTES (proves reachable);
    it doesn't suppress. Soundness holds only for unambiguous joins:
    annotations the enrichment marked ``name_only_match`` (the name is
    defined in more than one TU and no callsite resolved into this
    file) may credit a same-named twin, so they do not witness.
    """
    if not file_path or not name:
        return False
    normalised = file_path.replace("\\", "/")
    idx = _get_bo_item_index(inventory)
    by_name = idx.get(normalised)
    if not by_name:
        return False
    candidates = by_name.get(name)
    if not candidates:
        return False
    candidates = _select_item_by_line(candidates, line)
    for item in candidates:
        meta = item.get("metadata")
        if not isinstance(meta, dict):
            continue
        frida = meta.get("frida_runtime_trace")
        if not isinstance(frida, dict):
            continue
        if frida.get("observed") and not frida.get("name_only_match"):
            return True
    return False


def frida_call_edge_present(
    inventory: dict[str, Any],
    file_path: str,
    name: str,
    line: int = 0,
) -> bool:
    """True when frida observed a call INTO this function at runtime.

    Checks for ``metadata.frida_call_edge.observed`` on the inventory
    item. The enrichment pipeline sets this when the function appears
    as a call-edge CALLEE in a call-edges frida run — the dynamic
    complement to ``binary_call_edge``: indirect calls and vtable
    dispatch the static graph cannot resolve are ground truth here,
    because the call executed.

    SOUND, earns_suppression=False (promotes reachable, never
    suppresses). Soundness holds only for unambiguous joins: see
    :func:`frida_runtime_trace_present` on ``name_only_match``.
    """
    if not file_path or not name:
        return False
    normalised = file_path.replace("\\", "/")
    idx = _get_bo_item_index(inventory)
    by_name = idx.get(normalised)
    if not by_name:
        return False
    candidates = by_name.get(name)
    if not candidates:
        return False
    candidates = _select_item_by_line(candidates, line)
    for item in candidates:
        meta = item.get("metadata")
        if not isinstance(meta, dict):
            continue
        edge = meta.get("frida_call_edge")
        if not isinstance(edge, dict):
            continue
        if edge.get("observed") and not edge.get("name_only_match"):
            return True
    return False


def binary_oracle_absent(
    inventory: dict[str, Any],
    file_path: str,
    name: str,
    line: int = 0,
) -> bool:
    """True iff the function ``name`` in ``file_path`` carries a
    ``binary_oracle`` classification of ``"absent"`` — the compiler /
    linker eliminated this function from the analysed binary, and no
    ``DW_TAG_inlined_subroutine`` instance pulled it into a surviving
    caller. Returns ``False`` (don't claim deadness) when no
    binary_oracle annotation is present (no ``--binary`` passed,
    non-native language, or stripped binary).

    SOUND — mechanically derivable from ``nm`` + DWARF on the analysed
    binary (no extraction approximation, no 1-hop assumption). But
    BUILD-SPECIFIC: the verdict is about THIS binary's symbol table,
    not a universal source-level claim. ``earns_suppression=True`` per
    two layers of evidence (the design memo
    §9): (1) consistency check 1952/1952 across 6 iteratively-tuned
    corpora; (2) honest hold-out 187/187 on zstd v1.5.6 with no
    classifier tuning — rule-of-three 95% UB miss rate ≤1.6% on
    first-contact-with-unseen-data. The operator burden — pointing at
    the binary that matches the source / build config being suppressed
    — is enforced by ``binary_oracle.build_id`` recorded on every
    witness.

    Path-keyed lookup, no index build — mirrors :func:`build_excluded`.
    When ``line > 0`` the line is consulted to disambiguate
    name-collisions within a single file (C static-scoped helpers, C++
    ``#if/#else`` branches, overloaded methods extracted as separate
    items). Without the line-disambiguation, the FIRST same-name item
    wins and a live function's finding could be silently suppressed
    because a dead namesake matched first (adversarial review P0-C-3).
    """
    if not file_path or not name:
        return False
    normalised = file_path.replace("\\", "/")
    idx = _get_bo_item_index(inventory)
    by_name = idx.get(normalised)
    if not by_name:
        return False
    candidates = by_name.get(name)
    if not candidates:
        return False
    # Line disambiguation — see _select_item_by_line for the documented
    # heuristic (containment first, closest line_start <= query as the
    # fallback). Subsumes the name-collision case AND interior-line
    # queries.
    candidates = _select_item_by_line(candidates, line)
    any_confirmed = False
    for item in candidates:
        meta = item.get("metadata")
        bo = meta.get("binary_oracle") if isinstance(meta, dict) else None
        if not isinstance(bo, dict):
            # Unannotated FUNCTION candidate: block (return False) like
            # is_lexically_dead's all() rule — the suppression invariant
            # ("EVERY returned candidate is dead") must be structural,
            # not dependent on enrichment completeness. Today
            # enrich_inventory_with_binary_oracle annotates every native
            # function item, so this only fires on a future partial
            # join; non-function namesakes (globals/macros) never carry
            # oracle verdicts and are skipped as before.
            if item.get("kind", "function") == "function":
                return False
            continue
        if bo.get("classification") != "absent":
            return False
        # Soundness gate (E1 stripped-binary fallback + adversarial
        # review P0-C-4): the corpus-earned suppression property is
        # conditional on full-DWARF evidence AND on the build not
        # being detector-guessed — the shared predicate
        # ``absent_earns_suppression`` is the single authority (its
        # ANY-full-tier drifted copy in ``extract_verdicts`` leaked
        # symbol-only ``absent`` evidence into suppression).
        from core.analysis.binary_oracle import absent_earns_suppression
        if not absent_earns_suppression(bo.get("binaries")):
            return False
        any_confirmed = True
    return any_confirmed


def is_lexically_dead(
    inventory: dict[str, Any],
    file_path: str,
    name: str,
    line: int = 0,
) -> bool:
    """True iff ``name`` (at ``line``, when given) is defined inside a
    lexically dead scope — an always-false guard (``if False:`` /
    ``if (false) {…}`` / ``#[cfg(any())]``) whose body never executes
    or compiles, so the function never binds (S3).

    Consumers treat this like a per-function reachability gate that
    supersedes in-scope call edges: two dead-scope functions calling
    each other read as mutually CALLED in the static graph, but the
    whole scope is dead. Detected at inventory-build time and stored
    as ``lexical_dead=True`` on the matching item; this accessor is a
    path/name-keyed lookup via the shared inverse index.

    Line disambiguation uses :func:`_select_item_by_line` SPAN
    containment (the same heuristic as ``binary_oracle_absent``) —
    production callers (semgrep / codeql / the agent chokepoint) pass
    the line OF THE FINDING, which is typically inside the function,
    so the old exact ``line_start`` equality never matched and the
    witness silently never fired through those callers. When the line
    cannot disambiguate (``line == 0``, or it precedes every
    candidate), EVERY same-name candidate must be dead — first-hit-
    wins would let a dead namesake hard-suppress a live function
    (mirrors the P0-C-3 rule). Returns ``False`` when the file or
    function isn't found (false-negative-safe: never claims dead when
    uncertain).
    """
    if not file_path or not name:
        return False
    normalised = file_path.replace("\\", "/")
    idx = _get_bo_item_index(inventory)
    by_name = idx.get(normalised)
    if not by_name:
        return False
    candidates = by_name.get(name)
    if not candidates:
        return False
    candidates = _select_item_by_line(candidates, line)
    return all(bool(it.get("lexical_dead")) for it in candidates)


# ---------------------------------------------------------------------------
# Entry-point forward reachability (U7) — "is this reachable from a real
# entry, or only from an orphaned/dead chain?"
# ---------------------------------------------------------------------------
#
# ``function_called`` answers the 1-hop "does anything call this name?" — it
# reads CALLED for a function whose only caller is itself dead (a cluster of
# mutually-calling functions with no external entry: the dead-island). This
# adds the transitive answer: a function is reachable-from-entry iff it OR
# some function in its reverse-closure is an entry point. If none is, and
# the entry model is closeable for the language and no indirection could
# hide an entry edge, it's NO_PATH_FROM_ENTRY.
#
# Entry model per language (what can be invoked from outside the project's
# own call graph):
#   * any language: framework_callable / framework_registered (runtime
#     dispatch), and a function named ``main``.
#   * C/C++: non-``static`` functions (external linkage — another TU may
#     call them). SOUND + closeable: the static/extern split is total.
#   * Go: exported (Capitalized) functions.
#   * Rust: ``pub`` functions.
#   * JS/TS: exported functions.
#   * Java: ``public`` methods.
#   * Python: module-level public (non-``_``) functions.
#   * unknown language: treat every function as an entry → never flags
#     (false-negative-safe).
#
# Completeness: where the entry model isn't a closed signal, or an ancestor
# file uses call-masking indirection (getattr / reflection / func-like
# macros) that could hide an entry edge, return UNCERTAIN rather than claim
# NO_PATH_FROM_ENTRY. Surface-only consumers treat UNCERTAIN as "analyze".

# Per-language reachability profile — the declarative entry model. Adding a
# language's entry behaviour is one PROFILES entry; the entry accessors below
# derive from it instead of inline ``if language ==`` chains.
#
#   entry_model:
#     "sound"     — closed linkage/visibility signal; a NO_PATH_FROM_ENTRY
#                   verdict is trustworthy (C/C++ static-vs-extern, Go
#                   exported, Rust pub). entry_reachability may return NO_PATH.
#     "heuristic" — entries identifiable but the model isn't closed (dynamic
#                   dispatch / reflection); NO_PATH would be surface-only.
#                   (No language uses this yet — the Python/Java dead-island
#                   coverage units flip it on; today nothing is "heuristic".)
#     "none"      — no visibility-based entry signal; functions fall through
#                   to UNCERTAIN + the 1-hop NOT_CALLED logic (py/js/java/…).
#   visibility_entry: how a function's visibility marks it an external entry —
#     "non_static" (C/C++) | "go_exported" | "rust_pub" | "" (none).
#   has_go_init / has_java_web: language-specific framework-dispatch entries.
@dataclass(frozen=True)
class ReachabilityProfile:
    language: str
    entry_model: str = "none"
    visibility_entry: str = ""
    has_go_init: bool = False
    has_java_web: bool = False
    has_ts_framework: bool = False
    has_csharp_framework: bool = False
    has_ruby_framework: bool = False
    has_python_framework: bool = False
    has_php_framework: bool = False


PROFILES: dict[str, ReachabilityProfile] = {
    "c":    ReachabilityProfile("c", "sound", "non_static"),
    "cpp":  ReachabilityProfile("cpp", "sound", "non_static"),
    "go":   ReachabilityProfile("go", "sound", "go_exported", has_go_init=True),
    "rust": ReachabilityProfile("rust", "sound", "rust_pub"),
    "java": ReachabilityProfile("java", "none", has_java_web=True),
    # Python's entry model is heuristic: module-level public functions
    # (non-``_``-prefixed, no enclosing class) are external entries by
    # convention, BUT reflection (``getattr`` / ``importlib`` / decorator
    # registries that the static graph didn't capture) can mint an
    # entry at runtime. The masking check in ``entry_reachability``
    # already returns UNCERTAIN for any file in the reverse-closure
    # that uses ``getattr``/``__import__``/etc., so the heuristic
    # verdict fires ONLY on reflection-clean dead-island chains. The
    # witness tier (HEURISTIC) keeps the verdict surface-only — no
    # suppression — matching the strength of the evidence.
    "python":     ReachabilityProfile("python", "heuristic", "python_public",
                                       has_python_framework=True),
    "javascript": ReachabilityProfile("javascript", "none"),
    "typescript": ReachabilityProfile("typescript", "none", has_ts_framework=True),
    "tsx":        ReachabilityProfile("tsx", "none", has_ts_framework=True),
    "ruby":       ReachabilityProfile("ruby", "none", has_ruby_framework=True),
    "csharp":     ReachabilityProfile("csharp", "none", has_csharp_framework=True),
    "php":        ReachabilityProfile("php", "none", has_php_framework=True),
}

_DEFAULT_PROFILE = ReachabilityProfile("")


def _profile(language: str) -> ReachabilityProfile:
    return PROFILES.get(language or "", _DEFAULT_PROFILE)


# Languages whose entry model is a closed, sound signal — DERIVED from the
# profiles (a NO_PATH verdict is trustworthy only for these). Kept as a
# frozenset for the entry_reachability soundness gate.
_CLOSEABLE_ENTRY_LANGS = frozenset(
    lang for lang, p in PROFILES.items() if p.entry_model == "sound"
)

# Languages where entry_reachability MAY return ``no_path_from_entry``.
# Sound languages above + heuristic languages whose verdict feeds through
# as HEURISTIC-tier (surface-only, no suppression) per the witness table.
# Without heuristic on this list, Python dead-island chains would always
# fall through to UNCERTAIN even when reflection-clean.
_REPORTABLE_ENTRY_LANGS = frozenset(
    lang for lang, p in PROFILES.items()
    if p.entry_model in ("sound", "heuristic")
)

# Java servlet / filter lifecycle methods — invoked by the container, no
# in-project caller. (init/destroy are generic names too; treating them as
# entries is the conservative, false-negative-safe direction.)
_JAVA_SERVLET_METHODS = frozenset({
    "doGet", "doPost", "doPut", "doDelete", "doHead", "doOptions",
    "doTrace", "service", "doFilter", "init", "destroy",
})
# Method-level annotation tail-names whose presence marks the method as
# framework-dispatched: the container / framework invokes it directly, so it
# needs no in-project caller to be reachable. Only annotations that denote a
# *no-caller* dispatch belong here — ``@Async`` / ``@Transactional`` are
# deliberately excluded because they merely wrap a normally-called method
# (it still has an in-project caller), so treating them as entries would
# wrongly shield a genuinely-dead async/transactional method from demotion.
_JAVA_METHOD_DISPATCH_ANNOTATIONS = frozenset({
    # JAX-RS / Spring MVC routing
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "Path",
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping",
    "DeleteMapping", "PatchMapping",
    # Spring bean factory + container lifecycle callbacks
    "Bean", "PostConstruct", "PreDestroy",
    # Spring events + scheduling (container-invoked, no in-project caller)
    "EventListener", "Scheduled",
    # Message-driven listeners (Spring Messaging / Kafka / Rabbit / JMS / STOMP)
    "KafkaListener", "RabbitListener", "JmsListener",
    "MessageMapping", "SubscribeMapping", "StreamListener",
    # JPA / Hibernate entity lifecycle callbacks (persistence-provider-invoked)
    "PrePersist", "PostPersist", "PreUpdate", "PostUpdate",
    "PreRemove", "PostRemove", "PostLoad",
    # JAXB property bindings — the getter is accessed reflectively by the XML
    # marshaller, not via a static call. (Jackson @JsonProperty/@JsonGetter is
    # the same pattern for JSON; add when a consumer surfaces it.)
    "XmlElement", "XmlAttribute", "XmlValue", "XmlElementWrapper",
})
# Class-level stereotype annotation tail-names. A framework instantiates the
# annotated class and reaches its PUBLIC methods with no in-project caller —
# either the DI container dispatching into bean methods (via injected
# references / proxies), or a persistence provider / (de)serialiser accessing
# the class's properties reflectively (Hibernate dirty-checking + hydration,
# JAXB XML marshalling). Private / protected / package-private methods stay
# reachable only through the static closure from those public entries, so they
# are NOT promoted here. Tail-matched, so javax.* and jakarta.* both resolve.
_JAVA_CLASS_STEREOTYPES = frozenset({
    # Spring DI / web stereotypes
    "Component", "Service", "Repository", "Controller", "RestController",
    "Configuration", "ControllerAdvice", "RestControllerAdvice",
    # JPA / Jakarta Persistence entity classes — getters/setters are accessed
    # reflectively by the provider and by serializers, not via static calls.
    "Entity", "Embeddable", "MappedSuperclass",
    # JAXB-bound classes — properties accessed reflectively by the XML
    # marshaller. (Jackson @JsonRootName etc. is the JSON analogue.)
    "XmlRootElement", "XmlType",
})
# Framework base types (extends/implements, captured in class_attributes) whose
# methods the framework invokes with no in-project caller — so the class's
# methods are entries. Spring Data repositories (the impl is generated at
# runtime) and dispatched framework interfaces (the runtime calls the impl via
# the interface — the type-free way to catch interface dispatch the inventory
# can't resolve without type info; generic typed dispatch stays CodeQL's job).
_JAVA_FRAMEWORK_BASES = frozenset({
    # Spring Data repositories
    "Repository", "CrudRepository", "JpaRepository",
    "PagingAndSortingRepository", "ReactiveCrudRepository",
    "MongoRepository", "JpaSpecificationExecutor",
    # Dispatched framework interfaces (impl methods are framework-invoked)
    "Validator", "RuntimeHintsRegistrar", "Filter", "HandlerInterceptor",
    "Converter", "Formatter", "ApplicationRunner", "CommandLineRunner",
    "ApplicationListener", "InitializingBean", "DisposableBean",
})


def _annotation_tail(annotation: Any) -> str:
    """``@org.springframework...RequestMapping("/x")`` → ``RequestMapping``.

    Strips a fully-qualified prefix, any argument list, and a leading ``@``
    (the extractor stores attributes already ``@``-stripped, but be defensive).
    """
    return str(annotation).split("(")[0].strip().split(".")[-1].lstrip("@")


def _java_framework_entry(name: str, item: dict[str, Any]) -> bool:
    """A Java method dispatched by a framework / DI container with no
    in-project caller — servlet lifecycle method, method-level dispatch
    annotation, or a public method of a stereotyped (container-managed) class.

    Adding an entry only ever *grows* the reachable set, so this can never
    suppress real code or demote live code; the worst case is failing to
    demote a genuinely-dead annotated method (under-claiming dead code).
    """
    if name in _JAVA_SERVLET_METHODS:
        return True
    meta = item.get("metadata") or {}
    for a in meta.get("attributes") or []:
        if _annotation_tail(a) in _JAVA_METHOD_DISPATCH_ANNOTATIONS:
            return True
    class_attrs = meta.get("class_attributes") or []
    # Framework base type (extends/implements): a repository interface's query
    # methods / a dispatched interface impl's methods are framework-invoked with
    # no in-project caller — promote regardless of visibility (interface methods
    # are implicitly public; impl methods are public).
    for a in class_attrs:
        if _annotation_tail(a) in _JAVA_FRAMEWORK_BASES:
            return True
    # Class stereotype → only the bean's PUBLIC methods are container-dispatched.
    if "public" in str(meta.get("visibility") or "").split():
        for a in class_attrs:
            if _annotation_tail(a) in _JAVA_CLASS_STEREOTYPES:
                return True
    return False


# Method-level TS/JS decorators whose presence marks the method as
# framework-dispatched (the framework invokes it with no in-project caller):
# NestJS HTTP routes / microservice + websocket handlers / schedulers, and
# GraphQL resolvers (NestJS @nestjs/graphql + TypeGraphQL).
_TS_METHOD_DISPATCH_DECORATORS = frozenset({
    "Get", "Post", "Put", "Delete", "Patch", "Options", "Head", "All", "Search",
    "MessagePattern", "EventPattern", "SubscribeMessage",
    "Cron", "Interval", "Timeout",
    "Query", "Mutation", "Subscription",
    "ResolveField", "ResolveProperty", "FieldResolver",
})
# Class-level TS/JS stereotype decorators. The framework instantiates the class
# and reaches its PUBLIC methods with no in-project caller — DI container
# (NestJS / Angular providers + controllers), template binding + lifecycle
# (Angular components), or reflective property access (TypeORM entities).
_TS_CLASS_STEREOTYPE_DECORATORS = frozenset({
    # NestJS
    "Controller", "Injectable", "Module", "Resolver", "Catch",
    "WebSocketGateway", "Gateway",
    # Angular
    "Component", "Directive", "Pipe", "NgModule",
    # TypeORM / MikroORM entities (reflective accessor access)
    "Entity", "ViewEntity", "ChildEntity",
})


def _ts_framework_entry(_name: str, item: dict[str, Any]) -> bool:
    """A TS/JS method dispatched by a framework / DI container with no
    in-project caller — a method-level route/handler/resolver decorator, or a
    PUBLIC method of a stereotyped (container-managed / template-bound /
    reflectively-serialised) class. Adding an entry only grows the reachable
    set, so this can't suppress real code; worst case is failing to demote a
    genuinely-dead decorated method (the safe direction)."""
    meta = item.get("metadata") or {}
    for a in meta.get("attributes") or []:
        if _annotation_tail(a) in _TS_METHOD_DISPATCH_DECORATORS:
            return True
    if "public" in str(meta.get("visibility") or "").split():
        for a in meta.get("class_attributes") or []:
            if _annotation_tail(a) in _TS_CLASS_STEREOTYPE_DECORATORS:
                return True
    return False


# Method-level C# attributes whose presence marks the method as
# framework-dispatched (ASP.NET MVC / Web API routing — the runtime invokes
# the action with no in-project caller).
_CSHARP_METHOD_DISPATCH_ATTRS = frozenset({
    "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch",
    "HttpHead", "HttpOptions", "Route", "AcceptVerbs",
})
# Class-level C# stereotype attributes: the ASP.NET runtime instantiates the
# controller and dispatches into its PUBLIC action methods with no in-project
# caller.
_CSHARP_CLASS_STEREOTYPE_ATTRS = frozenset({
    "ApiController", "Controller", "Route",
    # Base CLASSES the runtime dispatches into (class_attributes captures
    # both [Attributes] and `: Base` types): MVC/API controllers without an
    # explicit attribute, SignalR hubs, and hosted/background services whose
    # ExecuteAsync/StartAsync the host invokes with no in-project caller.
    "ControllerBase", "Hub", "BackgroundService", "IHostedService",
})


def _csharp_framework_entry(_name: str, item: dict[str, Any]) -> bool:
    """A C# method dispatched by ASP.NET with no in-project caller — a method
    routing attribute (``[HttpGet]`` / ``[Route]``) or a PUBLIC method of a
    ``[ApiController]`` / ``[Controller]`` class. Monotonic add-entries lever:
    worst case is failing to demote a genuinely-dead action (safe direction)."""
    meta = item.get("metadata") or {}
    for a in meta.get("attributes") or []:
        if _annotation_tail(a) in _CSHARP_METHOD_DISPATCH_ATTRS:
            return True
    if "public" in str(meta.get("visibility") or "").split():
        for a in meta.get("class_attributes") or []:
            if _annotation_tail(a) in _CSHARP_CLASS_STEREOTYPE_ATTRS:
                return True
    return False


# Rails (and Sidekiq) base classes whose subclasses are framework-dispatched:
# the router invokes controller actions, the queue invokes a job's ``perform``,
# the mailer framework invokes mailer methods — none has an in-project caller.
_RUBY_FRAMEWORK_BASES = frozenset({
    "ApplicationController", "ActionController::Base", "ActionController::API",
    "ApplicationJob", "ActiveJob::Base",
    "ApplicationMailer", "ActionMailer::Base",
    "ApplicationCable::Channel", "ActionCable::Channel::Base",
})


def _ruby_framework_entry(_name: str, item: dict[str, Any]) -> bool:
    """A Ruby method dispatched by Rails with no in-project caller. Rails uses
    CONVENTION (no annotations): a class inheriting a framework base (a
    ``*Controller`` / job / mailer / channel) has its methods invoked by the
    framework — controller actions by the router, ``perform`` by the queue,
    callbacks (``before_action`` targets) by the request lifecycle. All are
    methods of the class, so we promote the class's methods (Ruby visibility is
    positional and not modelled; over-including a private helper is the
    FN-safe direction — it's reachable via the public actions anyway). The
    signal is the base class captured in ``class_attributes``."""
    for base in (item.get("metadata") or {}).get("class_attributes") or []:
        if base in _RUBY_FRAMEWORK_BASES or base.endswith("Controller"):
            return True
    return False


# Method-level PHP attribute tail-names (Symfony route attributes on a method).
_PHP_METHOD_DISPATCH_ATTRS = frozenset({"Route", "AsController"})
# PHP framework class signals captured in class_attributes (extends/implements
# base types AND class-level #[…] attributes) — Laravel + Symfony dispatch the
# class's methods with no in-project caller (router → controller actions, queue
# → job ``handle``, console → command ``execute``/``handle``, event lifecycle).
_PHP_FRAMEWORK_BASES = frozenset({
    # Laravel
    "Controller", "BaseController", "FormRequest", "Command", "Job",
    "Mailable", "Notification", "Middleware",
    # Symfony base classes
    "AbstractController", "Route",
    # Symfony attribute-driven dispatch (class-level #[...] attributes, which
    # the extractor records in class_attributes alongside bases) — modern
    # Symfony marks dispatched services by attribute rather than base class.
    "AsCommand", "AsMessageHandler", "AsEventListener", "AsController",
    # dispatched interfaces
    "ShouldQueue", "EventSubscriberInterface", "MessageHandlerInterface",
    "MiddlewareInterface", "EventListenerInterface", "SubscriberInterface",
})


def _php_framework_entry(_name: str, item: dict[str, Any]) -> bool:
    """A PHP method dispatched by Laravel / Symfony with no in-project caller —
    a Symfony ``#[Route]`` method attribute, or a method of a class whose
    ``class_attributes`` (extends/implements bases + class-level attributes)
    names a framework base (controller / job / command / event subscriber).
    Promote regardless of visibility — controller actions and queued handlers
    are public, the convention is conventional. FN/FP-safe add-entries lever."""
    meta = item.get("metadata") or {}
    for a in meta.get("attributes") or []:
        if _annotation_tail(a) in _PHP_METHOD_DISPATCH_ATTRS:
            return True
    for a in meta.get("class_attributes") or []:
        tail = _annotation_tail(a)
        # Explicit framework base/attribute, OR the *Controller naming
        # convention (catches a controller extending a project-custom base,
        # e.g. ``class UserController extends BaseController``). Convention is
        # FN-safe: worst case is failing to demote a non-framework class that
        # merely ends in "Controller".
        if tail in _PHP_FRAMEWORK_BASES or tail.endswith("Controller"):
            return True
    return False


# Python class-based-view base classes: the framework (Django URL dispatcher /
# DRF router / Flask) instantiates the view and dispatches HTTP verbs into its
# methods (get/post/…) and DRF actions (list/retrieve/…) with no in-project
# caller. Decorator-based views are already handled by is_framework_callable;
# this covers the CONVENTION (subclass a CBV base) that decorators miss.
_PYTHON_FRAMEWORK_BASES = frozenset({
    # Django generic class-based views
    "View", "TemplateView", "RedirectView", "ListView", "DetailView",
    "CreateView", "UpdateView", "DeleteView", "FormView", "ArchiveIndexView",
    # Django REST Framework views
    "APIView", "GenericAPIView", "ViewSet", "ViewSetMixin", "GenericViewSet",
    "ModelViewSet", "ReadOnlyModelViewSet", "ListAPIView", "RetrieveAPIView",
    "CreateAPIView", "UpdateAPIView", "DestroyAPIView", "ListCreateAPIView",
    "RetrieveUpdateAPIView", "RetrieveDestroyAPIView",
    "RetrieveUpdateDestroyAPIView",
    # DRF serializers / permissions / auth (validate_*/create/update,
    # has_permission, authenticate are framework-dispatched by convention)
    "Serializer", "ModelSerializer", "ListSerializer",
    "HyperlinkedModelSerializer", "BasePermission", "BaseAuthentication",
    # Django management commands (the runner invokes handle()/add_arguments)
    "BaseCommand", "AppCommand", "LabelCommand",
    # Django forms (clean_*/clean dispatched on validation)
    "Form", "ModelForm", "BaseForm",
    # Django admin (action / display callables) + middleware
    "ModelAdmin", "TabularInline", "StackedInline", "MiddlewareMixin",
    # Celery class-based tasks (run() invoked by the worker)
    "Task",
    # Flask / Flask-RESTful
    "MethodView", "Resource",
})


def _python_framework_entry(_name: str, item: dict[str, Any]) -> bool:
    """A Python method dispatched by a web framework with no in-project caller —
    a method of a class-based view (Django ``View``/generic CBVs, DRF
    ``APIView``/``ViewSet``, Flask ``MethodView``). The framework routes HTTP
    verbs / DRF actions into these methods by convention. The signal is the
    base class captured in ``class_attributes``; decorator-dispatched views are
    handled separately. Add-entries lever — FN/FP-safe (worst case: failing to
    demote a genuinely-dead method of a CBV subclass)."""
    for base in (item.get("metadata") or {}).get("class_attributes") or []:
        if _annotation_tail(base) in _PYTHON_FRAMEWORK_BASES:
            return True
    return False


def _is_library_export(item: dict[str, Any], language: str,
                       nested_keys: frozenset = frozenset()) -> bool:
    """In LIBRARY mode, an exported / public symbol is an entry point — a
    library's public API is reachable by consumers even with no in-project
    caller. Opt-in (off by default): treating exports as entries would mask
    genuinely-dead public functions in an APPLICATION (FP toward reachable),
    so it's only correct when the target is a library. Per-language public
    signal: Python name convention (leading single ``_`` is private; dunders
    are public protocol), JS/TS ``export``, Java/C#/PHP ``public``. Ruby is
    unsupported here (its method visibility isn't captured, so every method
    would over-qualify)."""
    name = item.get("name") or ""
    if not name:
        return False
    vis = (item.get("metadata") or {}).get("visibility") or ""
    if language == "python":
        # Nested closure (inner ``def`` extracted as a top-level item)
        # is NOT a library export — it's only reachable via its
        # enclosing function, never via consumer import.
        if (name, int(item.get("line_start") or 0)) in nested_keys:
            return False
        if name.startswith("__") and name.endswith("__"):
            return True  # dunder = public protocol (__init__, __call__, …)
        return not name.startswith("_")
    if language in ("javascript", "typescript", "tsx"):
        return vis == "exported"
    if language in ("java", "csharp", "php"):
        return "public" in vis.split()
    return False


def _nested_function_keys(items: list[dict[str, Any]]) -> frozenset:
    """Return ``{(name, line_start), ...}`` for items whose line_start falls
    INSIDE another item's [line_start, line_end] range — i.e. nested
    closures, inner functions, lambdas extracted as separate items by
    the extractor.

    Used by ``_item_is_entry`` to keep nested closures out of the
    Python heuristic-entry set: a nested ``def inner():`` inside a
    decorator factory looks like a "module-level public" function to
    the per-item check (no ``_`` prefix, no class_name) but is NOT
    externally invocable — adversarial review P1-1.
    """
    fns = [(it.get("name") or "",
            int(it.get("line_start") or 0),
            int(it.get("line_end") or 0))
           for it in items
           if isinstance(it, dict)
           and it.get("kind", "function") == "function"]
    nested: set = set()
    for name, ls, _le in fns:
        if not ls:
            continue
        for _other_name, ols, ole in fns:
            if ols <= 0 or ole <= 0:
                continue
            if ols < ls and ls <= ole:
                nested.add((name, ls))
                break
    return frozenset(nested)


def _item_is_entry(item: dict[str, Any], language: str,
                   library_mode: bool = False,
                   nested_keys: frozenset = frozenset(),
                   header_api: frozenset | None = None) -> bool:
    """Is this inventory item an externally-invocable entry point under its
    language's linkage/visibility model? (Framework dispatch is handled
    separately off the adjacency index.)

    Visibility/linkage is only treated as an entry signal for the
    *closeable-entry* languages (C/C++ static-vs-extern, Go exported, Rust
    pub) — there it's total and sound. For fuzzy languages (Python / JS /
    Java) a public symbol is NOT reliably an entry (a public app function
    may be plain dead code, not a library API), so we don't treat it as
    one; those functions fall through to UNCERTAIN and the caller's
    existing 1-hop NOT_CALLED logic, leaving their behavior unchanged.
    ``main`` and framework dispatch are entries in every language.

    When ``header_api`` is provided (a frozenset of function names declared
    in public C/C++ headers), it replaces the non-static heuristic: only
    functions declared in a public header are treated as entry points.
    """
    name = item.get("name") or ""
    if name == "main":
        return True
    p = _profile(language)
    # Go runs every ``func init()`` automatically at package load — init
    # and its call tree are reachable even with no explicit caller.
    if p.has_go_init and name == "init":
        return True
    # Java framework-dispatched entries with no in-project caller: servlet
    # lifecycle methods, method-level dispatch annotations (routing, Spring
    # events/scheduling/messaging, bean factories, JPA callbacks), and public
    # methods of stereotyped (container-managed) classes. Without this, live
    # container-managed handlers (doPost, @EventListener, @Service methods)
    # read not_called and get surface-demoted.
    if p.has_java_web and _java_framework_entry(name, item):
        return True
    # TS/JS framework-dispatched entries with no in-project caller: NestJS /
    # Angular / TypeORM method route/handler/resolver decorators and public
    # methods of stereotyped (DI-managed / template-bound / entity) classes.
    if p.has_ts_framework and _ts_framework_entry(name, item):
        return True
    # C# ASP.NET dispatched entries: [HttpGet]/[Route] action methods and
    # public methods of [ApiController]/[Controller] classes.
    if p.has_csharp_framework and _csharp_framework_entry(name, item):
        return True
    # Ruby/Rails convention: methods of a class inheriting a framework base
    # (*Controller / job / mailer / channel) are framework-dispatched entries.
    if p.has_ruby_framework and _ruby_framework_entry(name, item):
        return True
    # PHP/Laravel+Symfony dispatched entries: #[Route] methods and methods of
    # controller/job/command/subscriber classes (by base type or class attr).
    if p.has_php_framework and _php_framework_entry(name, item):
        return True
    # Python class-based views: methods of a Django/DRF/Flask CBV subclass are
    # dispatched by the framework (verbs/actions by convention).
    if p.has_python_framework and _python_framework_entry(name, item):
        return True
    # Library mode (opt-in): a public/exported symbol is an entry — the
    # library's API surface is reachable by consumers. Off by default so an
    # application's dead public functions are still surfaced.
    if library_mode and _is_library_export(item, language, nested_keys):
        return True
    # Visibility/linkage entry signal (only for languages whose model is a
    # closed signal; "" ⇒ a public symbol is NOT reliably an entry, so those
    # fall through to UNCERTAIN + 1-hop NOT_CALLED, behaviour unchanged).
    if not p.visibility_entry:
        return False
    vis = (item.get("metadata") or {}).get("visibility")
    if p.visibility_entry == "non_static":
        if header_api is not None:
            return (item.get("name") or "") in header_api
        return vis != "static"
    if p.visibility_entry == "go_exported":
        return vis == "exported" or name[:1].isupper()
    if p.visibility_entry == "rust_pub":
        return vis in ("public", "pub")
    if p.visibility_entry == "python_public":
        # Module-level public function entry detection is opt-in via
        # ``library_mode`` (preserves the #84 design: an application's
        # public functions with no in-project caller are surfaced as
        # suspicious by default; library mode treats the public API as
        # reachable by consumers). Without library_mode, the heuristic
        # falls back to the 1-hop NOT_CALLED layer for public Python
        # functions — same as before this change.
        if not library_mode:
            return False
        if name.startswith("_"):
            return False
        if (item.get("metadata") or {}).get("class_name"):
            return False
        return (name, int(item.get("line_start") or 0)) not in nested_keys
    return False


# LRU caches (OrderedDict + move_to_end-on-hit, popitem(last=False)
# eviction) — same pattern as ``_INDEX_CACHE``; a plain dict's
# ``next(iter())`` eviction dropped the FIRST-inserted entry even when
# it was the hottest one.
_ENTRY_SET_CACHE: OrderedDict[
    int, tuple[dict[str, Any], frozenset],
] = OrderedDict()
_ENTRY_SET_CACHE_MAX = 8
_ENTRY_SET_CACHE_LOCK = threading.Lock()

_FILES_BY_PATH_CACHE: OrderedDict[
    int, tuple[dict[str, Any], dict[str, dict[str, Any]]],
] = OrderedDict()
_FILES_BY_PATH_CACHE_MAX = 8
_FILES_BY_PATH_CACHE_LOCK = threading.Lock()

_ENTRY_REACHABLE_CACHE_MAX = 8
_ENTRY_REACHABLE_CACHE_LOCK = threading.Lock()


def _files_by_path(inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Path-keyed view of ``inventory["files"]`` — O(1) lookup per file.

    Cached per-inventory by ``id``; identity-checked on read so a fresh
    inventory at the same address rebuilds the index. Thread-safe via
    ``_FILES_BY_PATH_CACHE_LOCK`` (same pattern as ``_INDEX_CACHE_LOCK``).
    Used by the file-scoped helpers (``_file_language``,
    ``_file_python_exports``, ``_file_masks_target``,
    ``_is_nested_function``) which were each doing an O(files) linear
    scan per call — the entry-reachability path walks the reverse
    closure and pays this cost per node.
    """
    inv_id = id(inventory)
    with _FILES_BY_PATH_CACHE_LOCK:
        cached = _FILES_BY_PATH_CACHE.get(inv_id)
        if cached is not None and cached[0] is inventory:
            _FILES_BY_PATH_CACHE.move_to_end(inv_id)
            return cached[1]
    index: dict[str, dict[str, Any]] = {}
    for fr in inventory.get("files", []):
        if not isinstance(fr, dict):
            continue
        path = (fr.get("path") or "").replace("\\", "/")
        if path:
            index[path] = fr
    # LRU eviction (matches the sibling ``_ENTRY_SET_CACHE`` pattern):
    # drop the least-recently-used entry when full, instead of wiping
    # every entry — keeps the cache useful under multi-inventory
    # pipelines.
    with _FILES_BY_PATH_CACHE_LOCK:
        _FILES_BY_PATH_CACHE[inv_id] = (inventory, index)
        while len(_FILES_BY_PATH_CACHE) > _FILES_BY_PATH_CACHE_MAX:
            _FILES_BY_PATH_CACHE.popitem(last=False)
    return index


def _entry_functions(inventory: dict[str, Any]) -> frozenset:
    """Set of InternalFunction entry points (visibility/linkage model +
    framework dispatch). Cached per-inventory by identity."""
    inv_id = id(inventory)
    with _ENTRY_SET_CACHE_LOCK:
        cached = _ENTRY_SET_CACHE.get(inv_id)
        if cached is not None and cached[0] is inventory:
            _ENTRY_SET_CACHE.move_to_end(inv_id)
            return cached[1]
    library_mode = bool(inventory.get("treat_exports_as_entries"))
    header_api_raw = inventory.get("header_api")
    header_api = frozenset(header_api_raw) if header_api_raw else None
    entries: set[InternalFunction] = set()
    for fr in inventory.get("files", []):
        if not isinstance(fr, dict):
            continue
        lang = fr.get("language") or ""
        path = fr.get("path") or ""
        # Test files never seed entries. Without this exclusion a
        # test-file item (a test ``main``, a public test helper) seeds
        # the entry set, and forward_closure expands SEED nodes
        # normally (it only blocks traversal INTO test-file callees) —
        # so production functions called only from tests read
        # entry-reachable. The framework entry sets unioned in below
        # need the same filter: the index deliberately builds them over
        # the FULL inventory and leaves filtering to the public API.
        if _is_test_file(path):
            continue
        items = fr.get("items", []) or []
        nested_keys = _nested_function_keys(items)
        for item in items:
            if not isinstance(item, dict):
                continue
            if item.get("kind", "function") != "function":
                continue
            if _item_is_entry(item, lang, library_mode=library_mode,
                              nested_keys=nested_keys,
                              header_api=header_api):
                entries.add(InternalFunction(
                    file_path=path, name=item.get("name") or "",
                    line=int(item.get("line_start") or 0),
                    definition_id=item.get("definition_id") or "",
                ))
    idx = _get_or_build_index(inventory, exclude_test_files=True)
    # Same test-path filter the other public consumers apply: a
    # ``@app.route`` on a test helper (fixture apps are full of them)
    # must not seed the entry set, or every production function the
    # test app calls reads entry-reachable.
    entries |= {fn for fn in idx.framework_callable
                if fn.file_path not in idx.test_paths}
    entries |= {fn for fn in idx.framework_registered
                if fn.file_path not in idx.test_paths}
    frozen = frozenset(entries)
    with _ENTRY_SET_CACHE_LOCK:
        _ENTRY_SET_CACHE[inv_id] = (inventory, frozen)
        while len(_ENTRY_SET_CACHE) > _ENTRY_SET_CACHE_MAX:
            _ENTRY_SET_CACHE.popitem(last=False)
    return frozen


# (reachable_set, closure_truncated) per inventory. LRU, same pattern
# as ``_INDEX_CACHE``.
_ENTRY_REACHABLE_CACHE: OrderedDict[
    int, tuple[dict[str, Any], frozenset, bool],
] = OrderedDict()
# Closure depth for the entry set. Far above any realistic call-chain
# depth so reachability isn't lost to truncation (a truncated closure
# would falsely read deep-reachable functions as NO_PATH). It's a single
# cached BFS bounded by the graph size, so a high cap costs nothing extra.
_ENTRY_CLOSURE_MAX_DEPTH = 100_000


def _entry_reachable_set(
    inventory: dict[str, Any],
) -> tuple[frozenset, bool]:
    """``(reachable_set, truncated)``. ``reachable_set`` is every
    InternalFunction reachable from any entry (entries + their forward
    closure). ``truncated`` is True if the closure hit the depth cap — in
    which case the set may be incomplete and callers must not claim
    NO_PATH from a miss.

    One cached forward_closure (not a reverse walk per query), so
    membership is O(1) and the prepass can query every function cheaply.
    """
    inv_id = id(inventory)
    with _ENTRY_REACHABLE_CACHE_LOCK:
        cached = _ENTRY_REACHABLE_CACHE.get(inv_id)
        if cached is not None and cached[0] is inventory:
            _ENTRY_REACHABLE_CACHE.move_to_end(inv_id)
            return cached[1], cached[2]
    entries = _entry_functions(inventory)
    fc = forward_closure(
        inventory, entries, max_depth=_ENTRY_CLOSURE_MAX_DEPTH,
    )
    reachable = set(entries)
    reachable.update(
        n for n in fc.nodes if isinstance(n, InternalFunction)
    )
    frozen = frozenset(reachable)
    with _ENTRY_REACHABLE_CACHE_LOCK:
        _ENTRY_REACHABLE_CACHE[inv_id] = (inventory, frozen, fc.truncated)
        while len(_ENTRY_REACHABLE_CACHE) > _ENTRY_REACHABLE_CACHE_MAX:
            _ENTRY_REACHABLE_CACHE.popitem(last=False)
    return frozen, fc.truncated


def _file_language(inventory: dict[str, Any], file_path: str) -> str | None:
    fr = _files_by_path(inventory).get(file_path.replace("\\", "/"))
    return fr.get("language") if fr else None


def _file_python_exports(
    inventory: dict[str, Any], file_path: str,
) -> frozenset | None:
    """Return the frozenset of names in the file's module-level ``__all__``,
    or ``None`` when the module doesn't declare ``__all__``. Authoritative
    "what is exported" signal — distinct from the leading-underscore
    convention, which is a fallback when ``__all__`` is absent.
    """
    fr = _files_by_path(inventory).get(file_path.replace("\\", "/"))
    if not fr:
        return None
    exports = fr.get("exports")
    if exports is None:
        return None
    return frozenset(exports)


def _is_nested_function(
    inventory: dict[str, Any], target: InternalFunction,
) -> bool:
    """Is ``target`` a nested ``def`` that the extractor flattened to a
    top-level item? Detected by line-range containment: an item whose
    ``line_start`` falls strictly inside another item's
    ``[line_start, line_end]`` range is nested.
    """
    if target.line <= 0:
        return False
    fr = _files_by_path(inventory).get(target.file_path.replace("\\", "/"))
    if not fr:
        return False
    for other in fr.get("items", []) or []:
        if not isinstance(other, dict):
            continue
        if other.get("kind", "function") != "function":
            continue
        ols = int(other.get("line_start") or 0)
        ole = int(other.get("line_end") or 0)
        if ols <= 0 or ole <= 0:
            continue
        if ols < target.line and target.line <= ole:
            return True
    return False


def _python_internal_signal(
    inventory: dict[str, Any], fn: InternalFunction,
) -> bool:
    """Does a confident "internal, not externally reachable" signal
    fire for the Python function ``fn``?

    The three orthogonal signals (same set ``entry_reachability``
    documents for its target): structural nesting, explicit ``__all__``
    exclusion, or the leading-underscore convention when no ``__all__``
    is declared. ``False`` means no signal fires — the function could
    be library API / externally imported / reflection-dispatched, so
    any dead-code claim resting on it must stay uncertain.
    """
    if _is_nested_function(inventory, fn):
        return True
    exports = _file_python_exports(inventory, fn.file_path)
    if exports is not None:
        return fn.name not in exports
    return fn.name.startswith("_")


def _confident_dead_signals(
    inventory: dict[str, Any], fn: InternalFunction,
) -> bool:
    """Would ``entry_reachability`` treat a not-entry-reachable ``fn``
    as confidently dead (before the masking walk)? Mirrors the target-
    side gates: reportable entry-model language, plus the Python
    internal-signal check for heuristic-tier Python.
    """
    lang = _file_language(inventory, fn.file_path)
    if lang not in _REPORTABLE_ENTRY_LANGS:
        return False
    if lang == "python" and not _python_internal_signal(inventory, fn):
        return False
    return True


def _file_masks_target(
    inventory: dict[str, Any], file_path: str, target_name: str,
    *, target_module: str | None = None,
) -> bool:
    """Could dynamic dispatch in this file resolve to ``target_name``?

    Refines the older "any masking flag → True" check (which over-tainted
    every reverse-closure path through a file with any reflection) by
    asking the more precise question: is there a dispatcher in this file
    whose runtime target COULD be ``target_name``?

    Returns ``True`` when:
      - The file carries any OPAQUE masking flag (variable-arg getattr,
        importlib, eval, bracket-dispatch, …) — the dispatcher's name is
        unknown, so any target is possible.
      - The file has a literal-string ``getattr`` AND ``target_name`` is
        one of those literals (the dispatch could hit this target).
      - The file has a wildcard-import that could plausibly bring
        ``target_name`` in scope. When ``target_module`` is supplied the
        resolver layer's ``_wildcard_could_provide`` heuristic is used
        to narrow per-target (drops the wildcard claim when no other
        import in this file shares the target's module root). Without
        ``target_module`` the wildcard is conservatively blanket.
      - The file's macro_call_targets list mentions ``target_name``
        (C/C++ macro-body dispatch — same per-target shape).

    Returns ``False`` when all dispatchers resolve to literal names other
    than ``target_name``: the masking is real but doesn't affect this
    target, so an entry_reachability dead-island claim is safe.
    """
    fr = _files_by_path(inventory).get(file_path.replace("\\", "/"))
    if not fr:
        return False
    if _go_graph_loss(fr, _get_function_called_index(inventory).go_package_values):
        return True
    cg = fr.get("call_graph") or {}
    if cg.get("graph_quality_schema") == 1 and any(
            call.get("callee_status") == "candidate"
            and (call.get("chain") or [])[-1:] == [target_name] for call in cg.get("calls", [])):
        return True
    flags = set(cg.get("indirection") or [])
    if _unresolved_call_loss(cg):
        return True
    if flags & _OPAQUE_MASKING_FLAGS:
        return True
    if (INDIRECTION_GETATTR in flags
            and target_name in (cg.get("getattr_targets") or [])):
        return True
    if INDIRECTION_WILDCARD_IMPORT in flags:
        # When the caller supplies ``target_module`` (entry_reachability
        # derives it from the target's file path) we narrow per-target
        # — a ``from json import *`` in a file that doesn't import
        # anything from the target's root package can't have brought
        # the target into scope. Without ``target_module`` we stay
        # conservative.
        if target_module is None:
            return True
        imports = cg.get("imports") or {}
        if _wildcard_could_provide(imports, target_module, target_name):
            return True
    macro_targets = cg.get("macro_call_targets") or []
    return target_name in macro_targets


def is_virtual_dispatch_candidate(
    inventory: dict[str, Any],
    class_name: str | None,
    method_name: str,
    *,
    exclude_test_files: bool = True,
) -> bool:
    """CHA (Class Hierarchy Analysis, type-free): is ``(class_name,
    method_name)`` a polymorphic-dispatch OVERRIDE — its class extends /
    implements something — AND dispatched somewhere via an unresolved member
    call (``x.method_name()`` lands in ``method_match``)? If so, a member call
    could reach it at runtime even though the import map couldn't resolve the
    receiver's type, so the caller should read UNCERTAIN rather than
    NOT_CALLED. Surface-only over-approximation; precise typed resolution
    (``obj`` of declared type I → I's impls) is CodeQL's job (Tier 2)."""
    if not class_name:
        return False
    idx = _get_or_build_index(inventory, exclude_test_files=exclude_test_files)
    # Defensive getattr: the persistent cache retired pickle at V10
    # (data-only JSON always constructs a full index), so a field-less
    # index can no longer be loaded — kept only as cheap belt-and-braces
    # for hand-constructed test indexes.
    overrides = getattr(idx, "override_methods", None) or frozenset()
    return ((class_name, method_name) in overrides
            and method_name in idx.method_match)


def entry_reachability(
    inventory: dict[str, Any],
    target: InternalFunction,
    *,
    max_depth: int = 50,
) -> str:
    """``"reachable"`` | ``"no_path_from_entry"`` | ``"uncertain"``.

    Reachable iff ``target`` is in the entry-reachable set (entries + their
    forward closure). NO_PATH_FROM_ENTRY only when the language's entry
    model is closeable AND no file on a path that could reach the target
    carries call-masking indirection that might hide an entry edge;
    otherwise UNCERTAIN (the false-negative-safe default). Surface-only:
    consumers surface the verdict, they do not suppress on it.

    Perf: the reachable set is one cached forward-closure, so the common
    "reachable" answer is an O(1) membership test. The reverse-closure walk
    (for the masking check) runs ONLY for the non-reachable minority.
    """
    idx = _get_or_build_index(inventory, exclude_test_files=True)
    target = _canonical_internal(idx, target)
    if not target.definition_id and len([fn for fn in idx.definitions.get((target.file_path, target.name), ())
                                         if not target.line or fn.line == target.line]) > 1:
        return "uncertain"
    reachable, truncated = _entry_reachable_set(inventory)
    if target in reachable:
        return "reachable"
    if truncated:
        # The closure was depth-capped, so the reachable set may be
        # incomplete — a deep-reachable function could be missing. Don't
        # claim NO_PATH off an incomplete set.
        return "uncertain"
    # Both admitted input losses and file-index losses preclude absence.
    if (idx.unresolved_files - idx.test_paths or any(
            {INDIRECTION_INCOMPLETE_PARSE, INDIRECTION_UNRESOLVED_CALL}.intersection(
                (file.get("call_graph") or {}).get("indirection", []))
            for file in inventory.get("files", []) if isinstance(file, dict))):
        return "uncertain"
    namespace_environment = _namespace_environment(inventory, idx)
    if any(isinstance(fr, dict) and fr.get("language") in _NAMESPACE_LANGUAGES
           and (not (fr.get("call_graph") or {}).get("lookup_complete")
                or bool((fr.get("call_graph") or {}).get("indirection"))
                or any(not _namespace_call_targets(fr, call, namespace_environment)[1]
                       for call in (fr.get("call_graph") or {}).get("calls", [])))
           for fr in inventory.get("files", [])):
        return "uncertain"
    # Not reachable from any entry. Decide confident-dead vs uncertain.
    lang = _file_language(inventory, target.file_path)
    if lang not in _REPORTABLE_ENTRY_LANGS:
        return "uncertain"          # entry model with no reportable signal
    # Python is HEURISTIC tier. Leading underscore is a CONVENTION, not
    # enforcement — so we treat it as a HINT, not an absolute. Three
    # orthogonal signals can fire ``no_path_from_entry`` for Python:
    #
    #   1. Explicit contract: the module declares ``__all__`` and the
    #      target is not in it. The author's authoritative declaration
    #      that this name is internal.
    #   2. Convention fallback: target name starts with ``_``. The
    #      PEP 8 internal marker. Used only when ``__all__`` isn't
    #      declared (the project gave us no explicit contract).
    #   3. Structural: the target is a nested ``def`` flattened to the
    #      top-level by the extractor — only reachable via its enclosing
    #      function, never via consumer import. Always internal.
    #
    # Public names in a module with no ``__all__`` could be library
    # API, externally-imported helpers, or reflection-dispatched —
    # without a stronger signal we return UNCERTAIN so the 1-hop
    # NOT_CALLED layer surfaces them instead of an over-confident
    # dead verdict. The witness tier stays HEURISTIC; no suppression
    # is licensed by any signal.
    if lang == "python" and not _python_internal_signal(inventory, target):
        # No signal fires (public-named with no ``__all__``, or the
        # module's ``__all__`` exports the name) — could be library
        # API, externally-imported, or reflection-dispatched; can't
        # claim dead.
        return "uncertain"
    # Call-masking indirection (reflection / func-like macros) in the
    # target's file, or in any function that transitively calls it, could
    # hide an entry edge the static graph didn't capture → don't claim
    # dead. This reverse walk only runs for the not-reachable minority.
    # ``_file_masks_target`` is target-name aware: a file whose only
    # reflection is ``getattr(obj, "foo")`` does NOT mask an unrelated
    # ``bar`` — narrower than the previous "any masking flag → uncertain"
    # check. ``target_module`` (derived from the target's path) narrows
    # the wildcard-import branch via ``_wildcard_could_provide``: a
    # ``from json import *`` in a file that doesn't otherwise import
    # from the target's root package no longer masks every dead-island
    # claim through that file.
    #
    # Note: ``_wildcard_could_provide`` was originally written for the
    # resolver layer's ``function_called`` flow, where ``target_module``
    # is the *dep being queried* (e.g. ``requests.utils``). Here we pass
    # the target's *own file-derived module* (e.g. ``mypkg.helpers``).
    # The heuristic answer-shape is the same — "does this file's import
    # surface touch the target's root package" — but the semantic of
    # ``target_module`` differs per caller; mind this if extending.
    target_module = _file_path_to_module(target.file_path)
    if _file_masks_target(inventory, target.file_path, target.name,
                          target_module=target_module):
        return "uncertain"
    rc = reverse_closure(inventory, target, max_depth=max_depth)
    if rc.truncated:
        return "uncertain"
    for fn in rc.nodes:
        if not isinstance(fn, InternalFunction):
            continue
        if _file_masks_target(
            inventory, fn.file_path, target.name,
            target_module=target_module,
        ):
            return "uncertain"
        if fn == target:
            continue
        # A confident dead claim on the target rests on every
        # transitive caller being confidently dead too: the target is
        # unreached only if its callers are. A caller that itself only
        # reads uncertain by the same gates the target passed (non-
        # reportable entry-model language; a public Python name with
        # no ``__all__``; an ``__all__``-exported name) may be live —
        # and would make the target live through it. Degrade to
        # uncertain rather than claim a dead island.
        if not _confident_dead_signals(inventory, fn):
            return "uncertain"
    return "no_path_from_entry"


def callees_of(
    inventory: dict[str, Any],
    source: InternalFunction,
    *,
    exclude_test_files: bool = True,
) -> CalleesResult:
    """Return 1-hop callees of ``source``.

    ``source`` must be :class:`InternalFunction` (the question
    "what does ``X`` call?" only makes sense when we have a
    project-internal function whose body we've parsed).

    Result mixes :class:`InternalFunction` (calls to peer project
    functions) and :class:`ExternalFunction` (calls to dep
    functions), reflecting that consumers like ``/audit`` want both
    in their context slice.
    """
    idx = _get_or_build_index(
        inventory, exclude_test_files=exclude_test_files,
    )

    source = _canonical_internal(idx, source)
    definitive_set: set[FunctionId] = set(idx.forward.get(source, set()))
    uncertain: set[str] = set(idx.uncertain_callees.get(source, set()))
    has_method_dispatch = bool(idx.has_method_dispatch.get(source, False))

    if exclude_test_files:
        definitive_set = {
            c for c in definitive_set
            if not (isinstance(c, InternalFunction)
                    and c.file_path in idx.test_paths)
        }

    return CalleesResult(
        unresolved_files=(source.file_path,) if source.file_path in idx.unresolved_files else (),
        definitive=tuple(_sorted_callees(definitive_set)),
        uncertain=tuple(sorted(uncertain)),
        has_method_dispatch=has_method_dispatch,
    )


def call_lines_of(
    inventory: dict[str, Any],
    caller: InternalFunction,
    callee: FunctionId,
) -> tuple[int, ...]:
    """Source lines where ``caller`` calls ``callee``.

    Returns the sorted, dedup'd tuple of 1-based line numbers
    recorded at index-build time, or ``()`` when no edge exists.
    Useful for evidence rendering (``"X calls Y at lines 12, 27,
    45"``) where ``callees_of`` only tells you the edge exists.

    For ``callee`` aliasing: an ``ExternalFunction`` whose
    qualified name resolves to a project-internal function is
    canonicalised to that ``InternalFunction`` (matches
    ``callers_of`` / closure semantics). A consumer holding the
    ``ExternalFunction`` form gets the same line numbers as one
    holding the ``InternalFunction`` form.
    """
    idx = _get_or_build_index(inventory, exclude_test_files=False)
    if isinstance(callee, ExternalFunction):
        aliased = idx.qualified_to_internal.get(callee.qualified_name)
        if aliased is not None:
            callee = aliased
    caller = _canonical_internal(idx, caller)
    if isinstance(callee, InternalFunction):
        callee = _canonical_internal(idx, callee)
    return idx.call_lines.get((caller, callee), ())


def _sorted_internal(s: Iterable[InternalFunction]) -> list[InternalFunction]:
    """Stable order: by file path, then name, then line."""
    return sorted(s, key=lambda fn: (fn.file_path, fn.name, fn.line, fn.definition_id))


def _sorted_callees(s: Iterable[FunctionId]) -> list[FunctionId]:
    """Stable order: Internal first (by path/name/line), External
    second (by qualified_name)."""
    internals = [c for c in s if isinstance(c, InternalFunction)]
    externals = [c for c in s if isinstance(c, ExternalFunction)]
    internals.sort(key=lambda fn: (fn.file_path, fn.name, fn.line, fn.definition_id))
    externals.sort(key=lambda fn: fn.qualified_name)
    return list(internals) + list(externals)


# ---------------------------------------------------------------------------
# Closure primitives — transitive reverse / forward / shortest-path
# ---------------------------------------------------------------------------
#
# 1-hop adjacency (``callers_of`` / ``callees_of``) answers "who DIRECTLY
# calls X?" The closure primitives below answer the transitive question:
# given a target, which project functions can reach it through ANY chain
# of internal calls? Or symmetrically: from a set of entry points, what's
# the full forward-reachable set?
#
# All three primitives walk the same definitive call-graph edges captured
# by the adjacency index in pass 2. **Uncertain edges are NOT walked.**
# A consumer wanting "could-possibly-reach" coverage should drill into
# the boundary using ``callers_of`` / ``callees_of`` directly to inspect
# the 1-hop uncertain neighbours; closure semantics are "demonstrably
# reachable".
#
# This split is deliberate: the SCA / audit consumer that wants to demote
# severity for unreachable code wants to be conservative — empty closure
# under definitive-only walk, plus a non-empty 1-hop uncertain frontier,
# means "we don't know" and severity should NOT be demoted. The two
# halves of the answer come from separate primitives.
#
# **Termination at External nodes.** Forward closure expands
# InternalFunction nodes only — ``ExternalFunction`` is recorded in the
# closure when reached but its callees are unknown to the index (it's
# a dep). Reverse closure has no analogous distinction: every caller of
# anything is by definition an Internal project function (we don't
# index how the project's deps call each other).
#
# **Cycles.** Visited-set BFS handles cycles trivially. We don't surface
# strongly-connected-component structure — consumers that need it can
# layer it on top of a closure result.


@dataclass(frozen=True)
class ClosureResult:
    """Result of a transitive closure walk.

    ``nodes`` is the set of project functions reachable from the seed
    (forward) or that can reach the target (reverse), excluding the
    seed/target itself, in stable order.

    ``paths`` maps each reached node to a representative shortest call
    chain. For ``forward_closure``, the chain runs entry → ... → node.
    For ``reverse_closure``, the chain runs node → ... → target.
    Useful for evidence rendering — a /validate consumer showing "this
    sink is reachable from the HTTP entry via this chain" wants the
    chain itself, not just the membership.

    ``truncated`` is True iff the BFS hit ``max_depth`` on at least one
    path. The closure is still useful (everything in ``nodes`` IS
    reachable) but may be incomplete; consumers who care can re-run
    with a higher ``max_depth``.
    """

    unresolved_files: tuple[str, ...] = field(default=(), kw_only=True)
    nodes: tuple[FunctionId, ...] = ()
    paths: dict[FunctionId, tuple[FunctionId, ...]] = field(
        default_factory=dict,
    )
    truncated: bool = False


def reverse_closure(
    inventory: dict[str, Any],
    target: FunctionId,
    *,
    max_depth: int = 50,
    exclude_test_files: bool = True,
) -> ClosureResult:
    """Project functions that can transitively reach ``target``.

    BFS up the reverse-adjacency graph starting at ``target``. The
    closure includes only :class:`InternalFunction` nodes — Externals
    can't be callers in our model. The seed (``target``) is excluded
    from the result.

    ``target`` may be Internal or External. If External, the
    qualified-name-to-internal alias is followed (same semantics as
    ``callers_of``).

    ``max_depth`` bounds the BFS depth. ``exclude_test_files``
    filters test-file callers out of the result; the BFS itself
    walks them so paths through tests reach internal seed functions
    correctly.
    """
    from collections import deque

    idx = _get_or_build_index(
        inventory, exclude_test_files=exclude_test_files,
    )
    if isinstance(target, InternalFunction):
        target = _canonical_internal(idx, target)
    if isinstance(target, ExternalFunction):
        aliased = idx.qualified_to_internal.get(target.qualified_name)
        if aliased is not None:
            target = aliased

    paths: dict[FunctionId, tuple[FunctionId, ...]] = {target: (target,)}
    queue: deque[tuple[FunctionId, int]] = deque([(target, 0)])
    truncated = False
    while queue:
        node, depth = queue.popleft()
        if depth >= max_depth:
            truncated = True
            continue
        for caller in idx.reverse.get(node, set()):
            if caller in paths:
                continue
            # Don't traverse test-file functions when filtering them
            # out — otherwise a non-test function reachable ONLY via
            # a test caller ends up in the closure with a path that
            # crosses test code, surprising the consumer. Symmetric
            # with shortest_path's behaviour.
            if exclude_test_files and isinstance(caller, InternalFunction) \
                    and caller.file_path in idx.test_paths:
                continue
            paths[caller] = (caller,) + paths[node]
            queue.append((caller, depth + 1))

    nodes_list: list[FunctionId] = []
    out_paths: dict[FunctionId, tuple[FunctionId, ...]] = {}
    for n, p in paths.items():
        if n == target:
            continue
        nodes_list.append(n)
        out_paths[n] = p
    nodes_list.sort(key=_closure_sort_key)
    return ClosureResult(
        unresolved_files=tuple(sorted(path for path in idx.unresolved_files
                                      if not exclude_test_files or path not in idx.test_paths)),
        nodes=tuple(nodes_list),
        paths=out_paths,
        truncated=truncated,
    )


def forward_closure(
    inventory: dict[str, Any],
    entries: Iterable[InternalFunction],
    *,
    max_depth: int = 50,
    exclude_test_files: bool = True,
) -> ClosureResult:
    """Functions transitively callable from any of ``entries``.

    BFS down the forward-adjacency graph, seeding from every entry
    in ``entries``. The closure includes both :class:`InternalFunction`
    (project edges) and :class:`ExternalFunction` (dep calls) nodes
    — the distinction matters for /validate Stage F asking "does the
    chain reach this sink?" where the sink can be either form.

    External nodes are TERMINAL: we record them but don't expand.
    The substrate doesn't know an external dep's callees, only that
    it was called.

    ``entries`` is excluded from the result. Test-file results are
    filtered when ``exclude_test_files`` is True.
    """
    from collections import deque

    idx = _get_or_build_index(
        inventory, exclude_test_files=exclude_test_files,
    )

    entry_set: set[FunctionId] = {_canonical_internal(idx, fn) for fn in entries}
    paths: dict[FunctionId, tuple[FunctionId, ...]] = {}
    queue: deque[tuple[FunctionId, int]] = deque()
    for entry in entry_set:
        if entry not in paths:
            paths[entry] = (entry,)
            queue.append((entry, 0))

    truncated = False
    while queue:
        node, depth = queue.popleft()
        if depth >= max_depth:
            truncated = True
            continue
        if not isinstance(node, InternalFunction):
            # External — terminal. We have no internal definition,
            # so no outgoing edges to expand.
            continue
        for callee in idx.forward.get(node, set()):
            if callee in paths:
                continue
            # Don't traverse through test-file functions when
            # excluding them — symmetric with reverse_closure /
            # shortest_path. Reachability through tests isn't
            # production reachability.
            if exclude_test_files and isinstance(callee, InternalFunction) \
                    and callee.file_path in idx.test_paths:
                continue
            paths[callee] = paths[node] + (callee,)
            queue.append((callee, depth + 1))

    nodes_list: list[FunctionId] = []
    out_paths: dict[FunctionId, tuple[FunctionId, ...]] = {}
    for n, p in paths.items():
        if n in entry_set:
            continue
        nodes_list.append(n)
        out_paths[n] = p
    nodes_list.sort(key=_closure_sort_key)
    return ClosureResult(
        unresolved_files=tuple(sorted(path for path in idx.unresolved_files
                                      if not exclude_test_files or path not in idx.test_paths)),
        nodes=tuple(nodes_list),
        paths=out_paths,
        truncated=truncated,
    )


def shortest_path(
    inventory: dict[str, Any],
    source: InternalFunction,
    target: FunctionId,
    *,
    max_depth: int = 50,
    exclude_test_files: bool = False,
) -> tuple[FunctionId, ...] | None:
    """Shortest call chain ``source`` → ``target``, or None.

    BFS forward from ``source`` with early-exit on hitting
    ``target``. Returns the chain inclusive of both endpoints, or
    ``None`` if ``target`` is not reachable within ``max_depth``
    hops. ``source == target`` returns ``(source,)``.

    ``target`` may be Internal or External. External targets have
    their qualified-name-to-internal alias followed (matches
    callers_of / reverse_closure semantics).

    ``exclude_test_files`` defaults to False here — when /validate
    renders an evidence path, it usually wants the genuine chain
    even if it crosses a test helper. Consumers that want the
    audit-style filter pass ``exclude_test_files=True`` explicitly;
    in that mode, the BFS rejects paths whose intermediate hops
    cross a test file (endpoints are the consumer's responsibility).
    """
    from collections import deque

    idx = _get_or_build_index(
        inventory, exclude_test_files=exclude_test_files,
    )
    if isinstance(target, InternalFunction):
        target = _canonical_internal(idx, target)
    if isinstance(target, ExternalFunction):
        aliased = idx.qualified_to_internal.get(target.qualified_name)
        if aliased is not None:
            target = aliased
    source = _canonical_internal(idx, source)
    if source == target:
        return (source,)

    visited: dict[FunctionId, tuple[FunctionId, ...]] = {source: (source,)}
    queue: deque[tuple[FunctionId, int]] = deque([(source, 0)])
    while queue:
        node, depth = queue.popleft()
        if depth >= max_depth:
            continue
        if not isinstance(node, InternalFunction):
            continue
        for callee in idx.forward.get(node, set()):
            if callee in visited:
                continue
            chain = visited[node] + (callee,)
            if callee == target:
                if exclude_test_files:
                    intermediate_in_test = any(
                        isinstance(s, InternalFunction)
                        and s.file_path in idx.test_paths
                        for s in chain[1:-1]
                    )
                    if intermediate_in_test:
                        # Reject this chain as evidence — but don't
                        # mark target visited (a different chain
                        # via a non-test path may still reach it).
                        # Don't enqueue target either: it has no
                        # outgoing edges we'd want to walk.
                        continue
                return chain
            # Same logic for intermediates: paths whose body crosses
            # a test-file function shouldn't be propagated further
            # under exclude_test_files=True. Otherwise we explore
            # them and only filter at the endpoint, which can prune
            # a clean sibling path that happened to be discovered
            # through the same intermediate.
            if exclude_test_files and isinstance(callee, InternalFunction) \
                    and callee.file_path in idx.test_paths:
                continue
            visited[callee] = chain
            queue.append((callee, depth + 1))
    return None


def all_paths(
    inventory: dict[str, Any],
    source: InternalFunction,
    target: FunctionId,
    *,
    max_paths: int = 10,
    max_depth: int = 50,
    exclude_test_files: bool = False,
) -> tuple[tuple[FunctionId, ...], ...]:
    """All simple call chains ``source`` → ``target``, sorted by
    length (shortest first), bounded by ``max_paths`` and
    ``max_depth``.

    Useful for evidence diversity when ``shortest_path``'s pick
    isn't the chain a consumer wants — e.g. /validate sees the
    LLM proposed a different chain and wants to confirm there are
    multiple valid evidence paths to choose between.

    "Simple": no node repeats within a single path. Cycles are
    handled via the per-path visited set rather than a global one,
    so multiple distinct paths through a shared intermediate are
    discoverable.

    Cost: bounded DFS, worst case O(b^max_depth) where b is the
    branching factor. Real codebases are sparse; ``max_depth``
    bounds the runaway. Returns early on hitting ``max_paths``.

    External targets follow the qualified-name → Internal alias
    (matches ``shortest_path`` / closure semantics).
    """
    idx = _get_or_build_index(
        inventory, exclude_test_files=exclude_test_files,
    )
    source = _canonical_internal(idx, source)
    if isinstance(target, InternalFunction):
        target = _canonical_internal(idx, target)
    if isinstance(target, ExternalFunction):
        aliased = idx.qualified_to_internal.get(target.qualified_name)
        if aliased is not None:
            target = aliased
    if max_paths <= 0:
        return ()
    if source == target:
        return ((source,),)

    found: list[tuple[FunctionId, ...]] = []
    if max_depth < 1 or not isinstance(source, InternalFunction):
        return ()

    # Iterator frames preserve the recursive DFS's discovery order without
    # consuming one Python frame per hop. The visited set is per path.
    path: list[FunctionId] = [source]
    visited: set[FunctionId] = {source}
    stack = [iter(idx.forward.get(source, set()))]
    while stack and len(found) < max_paths:
        try:
            callee = next(stack[-1])
        except StopIteration:
            stack.pop()
            visited.remove(path.pop())
            continue
        if callee in visited:
            continue
        if exclude_test_files and isinstance(callee, InternalFunction) \
                and callee.file_path in idx.test_paths:
            continue
        if callee == target:
            found.append(tuple(path) + (callee,))
            continue
        # A child frame at len(path)+1 would immediately hit the old
        # len(path)>max_depth gate. External nodes remain terminal.
        if len(path) >= max_depth or not isinstance(callee, InternalFunction):
            continue
        path.append(callee)
        visited.add(callee)
        stack.append(iter(idx.forward.get(callee, set())))

    found.sort(key=len)
    return tuple(found[:max_paths])


def _closure_sort_key(fn: FunctionId) -> tuple:
    """Stable order across mixed Internal+External: Internal first by
    (path, name, line); External after by qualified_name. Use a
    tuple-with-discriminant so heterogeneous comparison works."""
    if isinstance(fn, InternalFunction):
        return (0, fn.file_path, fn.name, fn.line, fn.definition_id)
    return (1, "", "", 0, fn.qualified_name)


# ---------------------------------------------------------------------------
# Evidence-line helpers
# ---------------------------------------------------------------------------
#
# Substrate consumers that walk evidence (``"path:line"`` pairs)
# back to enclosing functions need a couple of small primitives.
# These started life inside ``packages/sca/reachability/`` but every
# consumer ends up needing them — /validate Stage F resolves
# attack-path entry/sink to InternalFunctions; /agentic triage
# resolves a finding's source line to its host for caller-summary
# context; /understand --map renders host context for entry points.
# Hoisted to share one implementation.


def enclosing_function(
    inventory: dict[str, Any],
    file_path: str,
    line: int,
) -> InternalFunction | None:
    """Return the project-internal function whose body contains
    ``line`` in ``file_path``, or ``None`` if the line lives at
    module scope (no enclosing def).

    When two defs nest (``def outer(): ... def inner(): ...``)
    and ``line`` falls in the inner body, the innermost match
    wins — the def with the largest ``line_start`` ≤ ``line``
    that also has ``line`` ≤ ``line_end`` (or no
    ``line_end``).

    Returns ``None`` for any of:
      * file_path not in the inventory
      * file has no items list
      * line falls outside every function's range
    """
    file_record = _find_file_record(inventory, file_path)
    if file_record is None:
        return None
    items = file_record.get("items") or []
    if not isinstance(items, list):
        return None

    best: dict[str, Any] | None = None
    tied = False
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("kind") not in (None, "function"):
            continue
        line_start = item.get("line_start")
        line_end = item.get("line_end")
        if not isinstance(line_start, int) or line_start <= 0:
            continue
        if line_start > line:
            continue
        # When line_end is missing, treat the def's range as
        # open-ended — pick the lexically last def that started
        # before our line. Same line_start-greatest-match
        # heuristic the substrate uses for nested-def
        # disambiguation.
        if isinstance(line_end, int) and line_end > 0 and line_end < line:
            continue
        if best is None or item["line_start"] > best["line_start"]:
            best = item
            tied = False
        elif best is not None and item["line_start"] == best["line_start"]:
            tied = True

    if best is None or tied:
        return None
    name = best.get("name") or ""
    if not name:
        return None
    return InternalFunction(
        file_path=file_path,
        name=name,
        line=int(best["line_start"]),
        definition_id=best.get("definition_id") or "",
    )


def parse_evidence_entry(entry: str) -> tuple[str | None, int]:
    r"""Split a ``"path:line"`` evidence string into ``(path, line)``.

    Returns ``(None, 0)`` for malformed inputs. Handles paths
    containing colons (``C:\path`` on Windows, IPv6 fragments)
    by ``rsplit``-ing on the LAST colon and requiring the suffix
    to be a decimal int.
    """
    if not isinstance(entry, str) or ":" not in entry:
        return None, 0
    path, _, line_str = entry.rpartition(":")
    if not path or not line_str:
        return None, 0
    try:
        return path, int(line_str)
    except ValueError:
        return None, 0


def _find_file_record(
    inventory: dict[str, Any],
    path: str,
) -> dict[str, Any] | None:
    """Path-keyed file-record lookup via the shared
    :func:`_files_by_path` index — O(1) per query after a one-time
    per-inventory build. ``enclosing_function`` is called once per
    finding/function on 30k-file inventories; the previous linear
    scan here was one of the two O(N_files)-per-call hot spots.
    """
    return _files_by_path(inventory).get(path.replace("\\", "/"))


__all__ = [
    "CalleesResult",
    "CallersResult",
    "ClosureResult",
    "ExternalFunction",
    "FunctionId",
    "InternalFunction",
    "ReachabilityResult",
    "Verdict",
    "all_paths",
    "binary_call_edge_present",
    "binary_oracle_absent",
    "build_excluded",
    "call_lines_of",
    "callees_of",
    "callers_of",
    "enclosing_function",
    "entry_reachability",
    "forward_closure",
    "frida_runtime_trace_present",
    "frida_call_edge_present",
    "function_called",
    "is_framework_callable",
    "is_lexically_dead",
    "is_registered_via_call",
    "module_aborts_on_load",
    "parse_evidence_entry",
    "reverse_closure",
    "shortest_path",
]
