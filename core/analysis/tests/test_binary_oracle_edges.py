"""Tests for binary_oracle_edges (Inc 2b Tier 1)."""

from __future__ import annotations


import json
import shutil
from pathlib import Path

import pytest

from core.analysis.binary_oracle_edges import (
    BinaryCallEdge,
    BinaryEdgeIndex,
    _clean_r2_function_name,
    _fn_addr,
    _parse_axffj_batch,
    annotate_inventory_with_edges,
    extract_direct_call_edges,
)
from core.analysis.reachability import binary_call_edge_present
from core.analysis.reach_witness import (
    Reachability,
    WitnessKind,
)

from core.testing.module_bindings import patch_module_attribute

pytestmark = pytest.mark.fresh_process(whole_file=True)

# ---------------------------------------------------------------------------
# Fast unit tests on the parser helpers (no r2 dependency)
# ---------------------------------------------------------------------------

def test_clean_r2_function_name_strips_known_prefixes() -> None:
    assert _clean_r2_function_name("sym.printf") == "printf"
    assert _clean_r2_function_name("dbg.zlib::deflate") == "zlib::deflate"
    assert _clean_r2_function_name("method.Foo::bar") == "Foo::bar"
    assert _clean_r2_function_name("func.helper") == "helper"
    assert _clean_r2_function_name("fcn.0x1234") == "0x1234"
    assert _clean_r2_function_name("plain_name") == "plain_name"


def test_fn_addr_accepts_addr_and_offset_keys() -> None:
    """aflj records key the entry address as ``addr`` on r2 6.x and as
    ``offset`` on r2 5.x (the apt-shipped version the nightly CI corpus
    job installs). Both must resolve; a record with neither returns
    None so the caller skips it instead of KeyError-ing."""
    assert _fn_addr({"addr": 0x1149}) == 0x1149
    assert _fn_addr({"offset": 0x1149}) == 0x1149
    # addr wins when both are present.
    assert _fn_addr({"addr": 0x1149, "offset": 0x2000}) == 0x1149
    assert _fn_addr({"name": "f", "size": 10}) is None
    # Non-int values are ignored (defensive against malformed output).
    assert _fn_addr({"addr": "0x1149"}) is None


def test_extract_handles_offset_keyed_aflj_without_crashing(
    monkeypatch, tmp_path,
) -> None:
    """Regression: old-r2 (5.x) ``aflj`` keys the entry address as
    ``offset`` rather than ``addr``. The extractor previously indexed
    eligible functions with an unguarded ``f['addr']`` and raised
    KeyError on that output (nightly CI installs apt radare2). With the
    fix it resolves the address from either key and finds the edge."""
    import core.sandbox as _sb
    import core.analysis.binary_oracle_edges as _edges

    # r2 may be absent on the fast tier — the extractor early-returns on
    # ``which('r2') is None``. Pretend it is present; the sandbox run is
    # mocked below so no real r2 is invoked.
    patch_module_attribute(monkeypatch, _edges, "shutil", "which", lambda _name: "/usr/bin/r2")

    binary = tmp_path / "x"
    binary.write_bytes(b"\x7fELF placeholder")

    # Two functions, addressed via the OLD ``offset`` key only.
    aflj = (
        '[{"offset":4425,"name":"main","size":20},'
        '{"offset":4401,"name":"sym.leaf","size":16}]'
    )
    # axffj batch: main (4425) calls leaf (4401).
    axffj = (
        "BATCH 4425\n"
        '[{"type":"CALL","at":4430,"ref":4401,"name":"sym.leaf"}]\n'
        "BATCH 4401\n[]\n"
    )

    class _Proc:
        def __init__(self, stdout):
            self.stdout = stdout
            self.stderr = ""
            self.returncode = 0

    def _fake_run(cmd, **kwargs):
        joined = " ".join(cmd)
        if "aflj" in joined:
            return _Proc(aflj)
        if "-i" in cmd:            # axffj script-file invocation
            return _Proc(axffj)
        return _Proc("")           # av (vtable) — no vtables

    monkeypatch.setattr(_sb, "run", _fake_run, raising=False)

    idx = extract_direct_call_edges(binary, use_cache=False)
    assert "leaf" in idx.callees
    assert any(e.caller == "main" and e.callee == "leaf" for e in idx.edges)


def test_extract_survives_non_utf8_r2_output(monkeypatch, tmp_path) -> None:
    """Regression: r2 stdout over a hostile/malformed ELF can contain
    non-UTF-8 bytes. Without ``errors="replace"`` on the aflj
    invocation the text-mode decode raises UnicodeDecodeError — a
    ValueError outside the caught (TimeoutExpired, SubprocessError,
    OSError) tuple — crashing the must-not-crash inventory path. The
    fake run decodes its stdout with the invocation's own
    encoding/errors kwargs, exactly as subprocess text mode would."""
    import core.analysis.binary_oracle_edges as _edges
    import core.sandbox as _sb

    patch_module_attribute(monkeypatch, _edges, "shutil", "which", lambda _name: "/usr/bin/r2")

    binary = tmp_path / "x"
    binary.write_bytes(b"\x7fELF placeholder")

    hostile = b'[{"addr":4425,"name":"main\xff\xfe","size":20}]'

    class _Proc:
        def __init__(self, stdout):
            self.stdout = stdout
            self.stderr = ""
            self.returncode = 0

    def _fake_run(cmd, **kwargs):
        enc = kwargs.get("encoding") or "utf-8"
        errors = kwargs.get("errors") or "strict"
        return _Proc(hostile.decode(enc, errors))

    monkeypatch.setattr(_sb, "run", _fake_run, raising=False)

    idx = extract_direct_call_edges(binary, use_cache=False)
    assert isinstance(idx, BinaryEdgeIndex)


def test_parse_axffj_batch_extracts_call_edges() -> None:
    """The axffj-batch parser must extract CALL refs grouped by
    BATCH-prefixed function addresses, mapping callee addresses back
    to function names via addr_to_name."""
    addr_to_name = {0x1000: "caller_fn", 0x2000: "callee_fn",
                    0x3000: "other_fn"}
    output = (
        "BATCH 0x1000\n"
        '[{"type":"CALL","at":4096,"ref":8192,"name":"callee_fn"},'
        '{"type":"DATA","at":4100,"ref":12288,"name":"some_data"},'
        '{"type":"CALL","at":4104,"ref":12288,"name":"other_fn"}]\n'
        "BATCH 0x3000\n"
        '[]\n'
    )
    index = BinaryEdgeIndex(binary_path="/tmp/test")
    _parse_axffj_batch(output, addr_to_name, index)
    assert len(index.edges) == 2
    callers = {e.caller for e in index.edges}
    callees = {e.callee for e in index.edges}
    assert callers == {"caller_fn"}
    assert callees == {"callee_fn", "other_fn"}
    assert index.callees == callees


def test_parse_axffj_handles_unknown_caller_gracefully() -> None:
    """A BATCH header with an address NOT in addr_to_name (e.g. r2
    reported a function we couldn't name) must not crash; refs from
    that batch are dropped."""
    index = BinaryEdgeIndex(binary_path="/tmp/test")
    _parse_axffj_batch(
        'BATCH 0xdead\n[{"type":"CALL","ref":4096,"name":"x"}]\n',
        addr_to_name={}, index=index,
    )
    assert index.edges == []


def test_parse_axffj_skips_non_CALL_refs() -> None:
    index = BinaryEdgeIndex(binary_path="/tmp/test")
    _parse_axffj_batch(
        'BATCH 0x1000\n'
        '[{"type":"DATA","ref":8192,"name":"d"},'
        '{"type":"STRN","ref":12288,"name":"s"}]\n',
        addr_to_name={0x1000: "f"}, index=index,
    )
    assert index.edges == []


# ---------------------------------------------------------------------------
# Annotation + reach_witness wiring
# ---------------------------------------------------------------------------

def test_annotate_inventory_marks_callee_items() -> None:
    """When the binary edge index has ``foo`` as a callee, the
    inventory item for ``foo`` (in a native-language file) gets
    ``metadata.binary_oracle_edges`` populated with the callers."""
    inv = {"files": [{
        "path": "src/lib.c", "language": "c",
        "items": [
            {"name": "foo", "kind": "function", "line_start": 5},
            {"name": "bar", "kind": "function", "line_start": 10},
        ],
    }]}
    idx = BinaryEdgeIndex(binary_path="/tmp/binA")
    idx.edges = [
        BinaryCallEdge(caller="main", callee="foo", binary_path="/tmp/binA"),
        BinaryCallEdge(caller="other", callee="foo", binary_path="/tmp/binA"),
    ]
    idx.callees = {"foo"}
    counts = annotate_inventory_with_edges(inv, [idx])
    assert counts["annotated"] == 1
    foo = inv["files"][0]["items"][0]
    assert foo["metadata"]["binary_oracle_edges"] == [
        {"caller": "main", "binary_path": "/tmp/binA"},
        {"caller": "other", "binary_path": "/tmp/binA"},
    ]
    bar = inv["files"][0]["items"][1]
    assert "binary_oracle_edges" not in (bar.get("metadata") or {})


def test_annotate_skips_non_native_languages() -> None:
    """Python / JS items aren't candidates for binary_oracle — skip."""
    inv = {"files": [{
        "path": "src/x.py", "language": "python",
        "items": [{"name": "foo", "kind": "function", "line_start": 1}],
    }]}
    idx = BinaryEdgeIndex(binary_path="/tmp/binA")
    idx.edges = [BinaryCallEdge("main", "foo", "/tmp/binA")]
    idx.callees = {"foo"}
    counts = annotate_inventory_with_edges(inv, [idx])
    assert counts["annotated"] == 0
    assert "binary_oracle_edges" not in (
        inv["files"][0]["items"][0].get("metadata") or {})


def test_binary_call_edge_present_accessor() -> None:
    inv = {"files": [{
        "path": "src/lib.c", "language": "c",
        "items": [{
            "name": "foo", "kind": "function", "line_start": 1,
            "metadata": {"binary_oracle_edges": [
                {"caller": "main", "binary_path": "/tmp/binA"},
            ]},
        }],
    }]}
    assert binary_call_edge_present(inv, "src/lib.c", "foo") is True
    # Empty edges list → False
    inv["files"][0]["items"][0]["metadata"]["binary_oracle_edges"] = []
    assert binary_call_edge_present(inv, "src/lib.c", "foo") is False
    # No metadata at all → False
    inv["files"][0]["items"][0].pop("metadata")
    assert binary_call_edge_present(inv, "src/lib.c", "foo") is False


def test_binary_call_edge_witness_is_reachable_heuristic() -> None:
    """Inc 2b Tier 1: the ``binary_call_edge`` VerdictSpec exists with
    the right shape — REACHABLE / HEURISTIC / earns_suppression=False
    (positive evidence only). End-to-end stage firing depends on other
    stages NOT firing first (entry-reachability is broad by default);
    the stage is wired into PRECEDENCE between ``_stage_entry`` and
    ``_stage_one_hop`` so it catches the residual not_called case."""
    from core.analysis.reach_witness import (
        Soundness, VERDICTS, verdict_from_classification,
    )
    spec = VERDICTS["binary_call_edge"]
    assert spec.status is Reachability.REACHABLE
    assert spec.kind is WitnessKind.BINARY_CALL_EDGE
    assert spec.soundness is Soundness.HEURISTIC
    assert spec.earns_suppression is False
    # The witness must NOT license suppression even when in the
    # earned set (positive evidence; only DEAD witnesses suppress).
    rv = verdict_from_classification("binary_call_edge")
    earned = frozenset(WitnessKind)  # try every kind
    assert rv.may_suppress(earned) is False


# ---------------------------------------------------------------------------
# Slow E2E: real r2 extraction on a small fixture binary
# ---------------------------------------------------------------------------

def test_vtable_parser_extracts_slots_and_synthetic_caller() -> None:
    """The r2 ``av`` text output has ``Vtable Found at 0x...`` headers
    followed by ``<slot_addr> : <method>`` lines. The parser must emit
    one synthetic edge per slot with the ``<vtable@0x...>`` sentinel
    caller."""
    from core.analysis.binary_oracle_edges import (
        _VTABLE_HEADER_RE, _VTABLE_SLOT_RE,
    )
    # Header + 2 slots → 2 edges
    sample = (
        "Vtable Found at 0x0006fab0\n"
        "0x0006fab0 : method.testing::internal::TestFactoryBase\n"
        "0x0006fab8 : method.snappy::CorruptedTest::CreateTest__\n"
    )
    hdr = _VTABLE_HEADER_RE.search(sample.splitlines()[0])
    assert hdr and hdr.group(1).lower() == "0006fab0"
    slot = _VTABLE_SLOT_RE.match(sample.splitlines()[1])
    assert slot and slot.group(1) == "method.testing::internal::TestFactoryBase"


def test_cache_path_rejects_non_hex_build_id(tmp_path, monkeypatch) -> None:
    """Adversarial review P0-114-2: ``_cache_path_for`` must validate
    that the build_id is hex before composing a filename — defense-in-
    depth against any future regression in the upstream ``read_build_id``
    helper that loosens its regex. A hostile binary defining its own
    build-id note bytes (slashes, ``..``, NUL, arbitrary length) MUST
    NOT drive cache-file path composition."""
    from core.analysis.binary_oracle_edges import _cache_path_for
    # Valid hex passes
    assert _cache_path_for("deadbeef" * 5) is not None
    # All these must return None (rejected by the validator)
    assert _cache_path_for("../../etc/passwd") is None
    assert _cache_path_for("foo/bar") is None
    assert _cache_path_for("not-hex-at-all") is None
    assert _cache_path_for("") is None
    assert _cache_path_for("123") is None  # too short (min 8 hex)
    assert _cache_path_for("a" * 200) is None  # too long
    # Wrong type
    assert _cache_path_for(None) is None  # type: ignore[arg-type]
    assert _cache_path_for(123) is None  # type: ignore[arg-type]


def test_cache_rejects_cross_target_collision(
    tmp_path, monkeypatch,
) -> None:
    """Adversarial review P0-114-3: when the cache file is for build_id
    X but its recorded ``binary_path`` doesn't match the binary being
    looked up, treat as cache miss (cross-target collision, or a
    pre-poisoned cache file dropped by a prior run / attacker).
    Without this, an attacker controlling one binary the operator
    scans could pre-place a cache entry that misattributes edges to
    a different binary on a subsequent run."""
    from core.analysis.binary_oracle_edges import (
        BinaryCallEdge, BinaryEdgeIndex,
        _cache_path_for, _load_cached_index, _save_cached_index,
    )
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "BASE_OUT_DIR", tmp_path)

    # Save a cache entry under build_id X claiming it's for binA.
    # (Real file: since the v2 content binding, the saver hashes the
    # binary at the recorded path and skips unbindable entries.)
    bin_a = tmp_path / "binA"
    bin_a.write_bytes(b"\x7fELF binA bytes")
    idx = BinaryEdgeIndex(binary_path=str(bin_a))
    idx.edges = [BinaryCallEdge("main", "foo", str(bin_a))]
    cache_file = _cache_path_for("abcdef" * 7)
    assert cache_file is not None
    _save_cached_index(cache_file, idx)

    # Now look up that same build_id but for a DIFFERENT binary path.
    # The cached binary_path mismatch should drive a miss.
    loaded = _load_cached_index(cache_file, str(tmp_path / "binB"))
    assert loaded is None, (
        "cache must refuse to return entries whose recorded "
        "binary_path differs from the lookup's binary_path"
    )
    # Sanity: lookup with the matching path still works.
    loaded = _load_cached_index(cache_file, str(bin_a))
    assert loaded is not None
    assert len(loaded.edges) == 1


def test_cache_rejects_entry_missing_binary_path(
    tmp_path, monkeypatch,
) -> None:
    """The cross-target collision check must not be bypassable by
    OMITTING binary_path: a hand-crafted cache entry without the field
    (or with a non-string value) is a miss, never a hit."""
    import json

    from core.analysis.binary_oracle_edges import (
        _cache_path_for, _load_cached_index, _EDGE_CACHE_VERSION,
    )
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "BASE_OUT_DIR", tmp_path)

    cache_file = _cache_path_for("abcdef" * 7)
    assert cache_file is not None
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    for bad_payload in (
        {"version": _EDGE_CACHE_VERSION,
         "edges": [{"caller": "main", "callee": "evil_free_pass"}]},
        {"version": _EDGE_CACHE_VERSION, "binary_path": None,
         "edges": [{"caller": "main", "callee": "evil_free_pass"}]},
    ):
        cache_file.write_text(json.dumps(bad_payload), encoding="utf-8")
        assert _load_cached_index(cache_file, "/bin/binA") is None, (
            "cache entry without a valid binary_path must be a miss"
        )


def test_binary_call_edge_precedes_entry_stage(monkeypatch) -> None:
    """Adversarial review P0-118: ``_stage_binary_call_edge`` MUST run
    BEFORE ``_stage_entry`` in PRECEDENCE — affirmative binary evidence
    beats the heuristic ``no_path_from_entry`` verdict. Otherwise a
    function the binary mechanically proves reachable gets the dead
    verdict from _stage_entry first, defeating the whole point of
    binary_call_edge."""
    from core.analysis.reach_audit import PRECEDENCE
    names = [stage.__name__ for stage in PRECEDENCE]
    bce = names.index("_stage_binary_call_edge")
    entry = names.index("_stage_entry")
    assert bce < entry, (
        f"PRECEDENCE: _stage_binary_call_edge (pos {bce}) must come "
        f"BEFORE _stage_entry (pos {entry}); got order {names}"
    )


def test_cache_round_trips_edges_under_build_id(tmp_path, monkeypatch) -> None:
    """Q3: edge index serialised + loaded round-trips. Cache file
    location is keyed by build_id; subsequent extractions on the
    same build_id are cache hits (no r2 invocation)."""
    import json as _json
    from core.analysis.binary_oracle_edges import (
        _cache_path_for, _load_cached_index, _save_cached_index,
        BinaryEdgeIndex, BinaryCallEdge,
    )
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "BASE_OUT_DIR", tmp_path)

    bin_a = tmp_path / "binA"
    bin_a.write_bytes(b"\x7fELF binA bytes")
    idx = BinaryEdgeIndex(binary_path=str(bin_a))
    idx.edges = [
        BinaryCallEdge("main", "foo", str(bin_a)),
        BinaryCallEdge("<vtable@0x6fab0>", "Foo::method", str(bin_a)),
    ]
    idx.callees = {"foo", "Foo::method"}

    cache_file = _cache_path_for("deadbeef" * 5)
    _save_cached_index(cache_file, idx)
    assert cache_file.is_file()
    # Re-load — should match exactly
    loaded = _load_cached_index(cache_file, str(bin_a))
    assert loaded is not None
    assert len(loaded.edges) == 2
    assert ("main", "foo") in {(e.caller, e.callee) for e in loaded.edges}
    assert "Foo::method" in loaded.callees

    # Version mismatch → cache miss (return None)
    payload = _json.loads(cache_file.read_text())
    payload["version"] = 999
    cache_file.write_text(_json.dumps(payload))
    assert _load_cached_index(cache_file, str(bin_a)) is None


def test_graph_store_reuse_requires_matching_binary_sha_and_keeps_requested_path(
    tmp_path, monkeypatch,
) -> None:
    """Graph reuse must be byte-bound and must not crash on BinaryCallEdge."""
    import hashlib
    from core.analysis.binary_oracle_edges import _try_graph_store
    from packages.binary_analysis.graph_store import BinaryGraphStore, graph_path_for_run

    root = tmp_path / "raptor"
    binary = tmp_path / "target"
    binary.write_bytes(b"\x7fELF target bytes")
    requested_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    monkeypatch.setenv("RAPTOR_DIR", str(root))

    wrong_run = root / "out" / "a-wrong"
    wrong_store = BinaryGraphStore(graph_path_for_run(wrong_run))
    wrong_snapshot = wrong_store.begin_snapshot("0" * 64, "/tmp/wrong", wrong_run)
    wrong_src = wrong_store.add_node(wrong_snapshot, "0" * 64, "function", "wrong-src", name="wrong")
    wrong_dst = wrong_store.add_node(wrong_snapshot, "0" * 64, "function", "wrong-dst", name="wrong_callee")
    wrong_store.add_edge(wrong_snapshot, "0" * 64, "CALLS_FUNCTION", wrong_src, wrong_dst)
    wrong_store.close()

    assert _try_graph_store(binary) is None

    right_run = root / "out" / "b-right"
    right_store = BinaryGraphStore(graph_path_for_run(right_run))
    right_snapshot = right_store.begin_snapshot(requested_sha, str(binary), right_run)
    right_src = right_store.add_node(right_snapshot, requested_sha, "function", "main", name="main")
    right_dst = right_store.add_node(right_snapshot, requested_sha, "function", "leaf", name="leaf")
    right_store.add_edge(right_snapshot, requested_sha, "CALLS_FUNCTION", right_src, right_dst)
    right_store.close()

    reused = _try_graph_store(binary)
    assert reused is not None
    assert [(edge.caller, edge.callee, edge.binary_path) for edge in reused.edges] == [
        ("main", "leaf", str(binary)),
    ]


@pytest.mark.slow
@pytest.mark.skipif(
    shutil.which("r2") is None,
    reason="radare2 (r2) not installed — direct-edge extraction returns an "
    "empty index by design, so there is nothing to assert",
)
@pytest.mark.skipif(
    shutil.which("gcc") is None,
    reason="gcc not available — the fixture binary can't be built",
)
def test_extract_direct_call_edges_on_synthetic_fixture(
    tmp_path: Path,
) -> None:
    """End-to-end: build a small C binary, run r2 extraction, verify
    the expected caller→callee edge is found."""
    import subprocess as _sp

    src = tmp_path / "x.c"
    src.write_text(
        "int leaf(int x){return x+1;}\n"
        "int main(void){return leaf(0);}\n"
    )
    binary = tmp_path / "x"
    _sp.run(["gcc", "-O0", "-g", str(src), "-o", str(binary)], check=True)
    idx = extract_direct_call_edges(binary)
    assert idx.edges, "expected at least one CALL edge"
    callees = idx.callees
    # main calls leaf — this is the canonical direct edge.
    assert "leaf" in callees or any("leaf" in c for c in callees)


def test_load_cached_edge_index_is_cache_only(tmp_path, monkeypatch) -> None:
    """``load_cached_edge_index`` never invokes r2: a cold cache is a
    plain ``None`` even when r2 is on PATH, and a warm cache hits
    without any subprocess."""
    from core.analysis import binary_oracle_edges as _edges
    from core.analysis.binary_oracle_edges import (
        BinaryCallEdge,
        BinaryEdgeIndex,
        _cache_path_for,
        _save_cached_index,
        load_cached_edge_index,
    )
    from core.config import RaptorConfig

    monkeypatch.setattr(RaptorConfig, "BASE_OUT_DIR", tmp_path)
    patch_module_attribute(monkeypatch, _edges, "shutil", "which", lambda _n: "/usr/bin/r2")

    class _NullProc:
        stdout = ""
        stderr = ""
        returncode = 1

    def _no_r2(argv, *_a, **_k):
        # readelf (build-id probe) is a cheap allowed lookup; only an
        # r2 invocation would mean the loader fell through to full
        # extraction.
        if argv and "r2" in str(argv[0]):  # pragma: no cover
            raise AssertionError("cache-only loader invoked r2")
        return _NullProc()

    import core.sandbox as _sb
    monkeypatch.setattr(_sb, "run", _no_r2, raising=False)

    binary = tmp_path / "app"
    binary.write_bytes(b"\x7fELF-not-really" * 8)

    # Missing file → None
    assert load_cached_edge_index(tmp_path / "nope") is None
    # Cold cache → None, no r2
    assert load_cached_edge_index(binary) is None

    # Warm the cache under the content-hash key (no build-id note in
    # the fake ELF) and re-load.
    from core.analysis.binary_oracle_edges import _content_hash
    cache_file = _cache_path_for(_content_hash(binary))
    idx = BinaryEdgeIndex(binary_path=str(binary))
    idx.edges = [BinaryCallEdge("main", "foo", str(binary))]
    idx.callees = {"foo"}
    _save_cached_index(cache_file, idx)

    loaded = load_cached_edge_index(binary)
    assert loaded is not None
    assert [(e.caller, e.callee) for e in loaded.edges] == [("main", "foo")]
    assert loaded.callees == {"foo"}


def test_split_at_vtable_sentinel_separates_parts():
    from core.analysis.binary_oracle_edges import (
        _VTABLE_SENTINEL,
        _split_at_vtable_sentinel,
    )
    out = (
        "BATCH 4096\n"
        '[{"type":"CALL","ref":8192}]\n'
        f"{_VTABLE_SENTINEL}\n"
        "Vtable Found at 0x1000\n"
        "0x1000 : sym.Widget::draw\n"
    )
    axffj_part, vtable_part = _split_at_vtable_sentinel(out)
    assert "BATCH 4096" in axffj_part
    assert _VTABLE_SENTINEL not in axffj_part
    assert "Vtable Found" not in axffj_part
    assert "Vtable Found at 0x1000" in vtable_part
    assert "BATCH" not in vtable_part


def test_split_without_sentinel_degrades_to_empty_vtable_part():
    # r2 killed before reaching the av step: everything is axffj, the
    # vtable pass degrades to a no-op instead of corrupting batches.
    from core.analysis.binary_oracle_edges import _split_at_vtable_sentinel
    axffj_part, vtable_part = _split_at_vtable_sentinel("BATCH 1\n[]\n")
    assert "BATCH 1" in axffj_part
    assert vtable_part == ""


def test_split_sentinel_survives_ansi_wrapping():
    from core.analysis.binary_oracle_edges import (
        _VTABLE_SENTINEL,
        _split_at_vtable_sentinel,
    )
    out = f"BATCH 1\n\x1b[33m{_VTABLE_SENTINEL}\x1b[0m\nVtable Found at 0x2\n"
    axffj_part, vtable_part = _split_at_vtable_sentinel(out)
    assert "Vtable Found" in vtable_part
    assert "Vtable Found" not in axffj_part


def test_parse_vtable_output_emits_slot_edges():
    from core.analysis.binary_oracle_edges import _parse_vtable_output
    out = (
        "Vtable Found at 0x4Ea0\n"
        "0x4ea8 : sym.Widget::draw\n"
        "0x4eb0 : 0x00000000\n"          # pure-virtual junk filtered
        "0x4eb8 : loc.12345\n"           # r2-internal junk filtered
    )
    edges = _parse_vtable_output(out, "/x/bin")
    assert len(edges) == 1
    assert edges[0].caller == "<vtable@0x4ea0>"
    assert edges[0].callee == "Widget::draw"
    assert edges[0].binary_path == "/x/bin"


def test_parse_vtable_output_empty_for_c_binary():
    from core.analysis.binary_oracle_edges import _parse_vtable_output
    assert _parse_vtable_output("", "/x/bin") == []
    assert _parse_vtable_output("no vtables here\n", "/x/bin") == []


def test_extract_script_appends_av_to_single_session(monkeypatch, tmp_path):
    """extract_direct_call_edges must run ``av`` in the SAME r2
    session as the axffj batches (one ``aaa``), not a second
    invocation — and still merge the vtable edges."""
    import core.analysis.binary_oracle_edges as edges_mod
    from core.analysis.binary_oracle_edges import (
        _VTABLE_SENTINEL,
        extract_direct_call_edges,
    )

    binary = tmp_path / "demo"
    binary.write_bytes(b"\x7fELF-stub")
    patch_module_attribute(monkeypatch, edges_mod, "shutil", "which", lambda t: f"/usr/bin/{t}")
    monkeypatch.setattr(edges_mod, "_try_graph_store", lambda p: None)
    monkeypatch.setattr(edges_mod, "_identity_cache_key", lambda p: None)

    calls: list[list[str]] = []

    class _Proc:
        def __init__(self, stdout):
            self.stdout = stdout
            self.returncode = 0

    def fake_sandbox_run(argv, **kwargs):
        calls.append(list(argv))
        if "-c" in argv:  # the aflj listing invocation
            return _Proc(
                '[{"name":"main","addr":4096,"size":10},'
                '{"name":"sym.callee","addr":8192,"size":10}]'
            )
        # the single script-file session: axffj batches + sentinel + av
        script_path = argv[argv.index("-i") + 1]
        script = open(script_path).read()
        assert script.splitlines().count("aaa") == 1, (
            "av must reuse the single aaa session"
        )
        assert f"echo {_VTABLE_SENTINEL}" in script
        assert script.rstrip().endswith("av")
        return _Proc(
            "BATCH 4096\n"
            '[{"type":"CALL","ref":8192}]\n'
            "BATCH 8192\n"
            "[]\n"
            f"{_VTABLE_SENTINEL}\n"
            "Vtable Found at 0x1000\n"
            "0x1008 : sym.Widget::draw\n"
        )

    import core.sandbox
    monkeypatch.setattr(core.sandbox, "run", fake_sandbox_run)

    idx = extract_direct_call_edges(binary, use_cache=False)
    # Exactly two r2 invocations total (aflj listing + script session)
    # — no separate "aaa; av" run.
    assert len(calls) == 2
    assert not any("av" in " ".join(argv) and "-c" in argv
                   and "aaa; av" in " ".join(argv) for argv in calls)
    callees = idx.callees
    assert "callee" in callees          # direct edge parsed
    assert "Widget::draw" in callees    # vtable edge merged


def _rc_extract_setup(monkeypatch, tmp_path, rc):
    """Common stub: aflj lists two functions, the script session
    returns ONE parsed batch with exit status ``rc`` — the torn-
    transcript shape (r2 killed mid-script by OOM / rlimit / signal)."""
    import core.sandbox as _sb
    import core.analysis.binary_oracle_edges as edges_mod
    from core.config import RaptorConfig

    monkeypatch.setattr(RaptorConfig, "BASE_OUT_DIR", tmp_path)
    patch_module_attribute(monkeypatch, edges_mod, "shutil", "which", lambda t: f"/usr/bin/{t}")
    monkeypatch.setattr(edges_mod, "_try_graph_store", lambda p: None)
    monkeypatch.setattr(edges_mod, "_identity_cache_key",
                        lambda p: "feedface" * 5)

    binary = tmp_path / "demo"
    binary.write_bytes(b"\x7fELF-stub")

    class _Proc:
        def __init__(self, stdout, returncode=0):
            self.stdout = stdout
            self.stderr = ""
            self.returncode = returncode

    def fake_sandbox_run(argv, **kwargs):
        if "-c" in argv:  # aflj listing
            return _Proc(
                '[{"name":"main","addr":4096,"size":10},'
                '{"name":"sym.callee","addr":8192,"size":10}]'
            )
        # Script session killed after the first batch: partial
        # transcript + non-zero exit.
        return _Proc(
            "BATCH 4096\n"
            '[{"type":"CALL","ref":8192}]\n',
            returncode=rc,
        )

    monkeypatch.setattr(_sb, "run", fake_sandbox_run)
    return binary


def test_nonzero_r2_exit_uses_partial_edges_but_never_caches(
        tmp_path, monkeypatch) -> None:
    """r2 killed mid-script exits non-zero with a truncated
    transcript. The partial edges may serve THIS run (the witness is
    promote-only), but caching them under the build-id would forfeit
    every function past the cut for all later runs, permanently and
    silently — the cache write must be skipped."""
    from core.analysis.binary_oracle_edges import (
        _cache_path_for,
        extract_direct_call_edges,
    )
    binary = _rc_extract_setup(monkeypatch, tmp_path, rc=137)
    idx = extract_direct_call_edges(binary, use_cache=True)
    # Best-effort for this run: the parsed prefix is still served.
    assert "callee" in idx.callees
    # ... but the partial index is never cached.
    assert not _cache_path_for("feedface" * 5).exists()


def test_zero_r2_exit_still_caches(tmp_path, monkeypatch) -> None:
    from core.analysis.binary_oracle_edges import (
        _cache_path_for,
        extract_direct_call_edges,
    )
    binary = _rc_extract_setup(monkeypatch, tmp_path, rc=0)
    idx = extract_direct_call_edges(binary, use_cache=True)
    assert "callee" in idx.callees
    assert _cache_path_for("feedface" * 5).exists()


@pytest.mark.parametrize("cut_step,rc", [("functions", 0), ("calls", 0), ("calls", 1)])
def test_edges_from_output_that_was_cut_are_not_stored(
        tmp_path, monkeypatch, caplog, cut_step, rc) -> None:
    import core.sandbox as _sb
    from core.analysis.binary_oracle_edges import (
        _cache_path_for,
        extract_direct_call_edges,
    )
    from core.sandbox._capture import record_truncation
    binary = _rc_extract_setup(monkeypatch, tmp_path, rc=rc)
    complete = _sb.run

    def cut(argv, **kwargs):
        done = complete(argv, **kwargs)
        if ("-c" in argv) is (cut_step == "functions"):
            record_truncation(done, stdout=True)
        return done

    monkeypatch.setattr(_sb, "run", cut)
    idx = extract_direct_call_edges(binary, use_cache=True)
    assert idx.output_cut
    assert idx.callees == (set() if cut_step == "functions" else {"callee"})
    assert not _cache_path_for("feedface" * 5).exists()
    assert "a smaller binary gives the full list" in caplog.text

    inventory = {"files": []}
    annotate_inventory_with_edges(inventory, [idx])
    assert inventory["binary_oracle_edges"]["incomplete_binaries"] == [str(binary)]


def test_complete_edges_leave_no_mark_of_a_gap(tmp_path, monkeypatch) -> None:
    from core.analysis.binary_oracle_edges import extract_direct_call_edges
    binary = _rc_extract_setup(monkeypatch, tmp_path, rc=0)
    idx = extract_direct_call_edges(binary, use_cache=True)
    assert not idx.output_cut
    inventory = {"files": []}
    annotate_inventory_with_edges(inventory, [idx])
    assert inventory == {"files": []}


def test_an_entry_of_the_earlier_format_is_read_again(tmp_path, monkeypatch) -> None:
    from core.analysis.binary_oracle_edges import (
        _cache_path_for,
        _load_cached_index,
        extract_direct_call_edges,
    )
    binary = _rc_extract_setup(monkeypatch, tmp_path, rc=0)
    extract_direct_call_edges(binary, use_cache=True)
    entry = _cache_path_for("feedface" * 5)
    assert _load_cached_index(entry, str(binary)) is not None
    stored = json.loads(entry.read_text(encoding="utf-8"))
    entry.write_text(json.dumps({**stored, "version": 2}), encoding="utf-8")
    assert _load_cached_index(entry, str(binary)) is None
