"""Cross-run reload cache for the mechanical-detector prep pass
(core.audit.detector_cache + the _run_mechanical_detectors seam).

The battery was a per-run fixed cost recomputed over every checklist
file even when nothing changed. These tests pin the cache contract:
byte-equivalent replay on unchanged inputs, per-file partial
invalidation, whole-cache invalidation on detector-set (code)
identity change, and corrupt entries degrading to recompute — never
to an error or a silently-skipped detector.

Hermetic: no LLM, no Joern (server=None), no Coccinelle needed (the
standing-cocci leg only walks C files; fixtures are Python).
"""

from __future__ import annotations

import json
import re
import textwrap
import types
from pathlib import Path

import pytest

import core.audit.detector_cache as dc
from core.audit.detector_cache import (
    DETECTOR_CACHE_FILENAME,
    MechanicalDetectorCache,
    _detector_set_fingerprint,
    gap_spans_digest,
)

# Four-branch if/elif chain with one outlier branch (block_sibling)
# plus a dispatch table missing a produced key (dispatch_gap) — the
# same structural shapes the wiring tests use.
_ROUTER_SRC = textwrap.dedent('''\
    def route_request(kind, payload):
        if kind == "create":
            validate(payload)
            audit_log(kind)
            return do_create(payload)
        elif kind == "update":
            validate(payload)
            audit_log(kind)
            return do_update(payload)
        elif kind == "replace":
            validate(payload)
            audit_log(kind)
            return do_replace(payload)
        elif kind == "delete":
            return do_delete(payload)
''')

_HANDLERS_SRC = textwrap.dedent('''\
    HANDLERS = {
        "python": handle_python,
        "java": handle_java,
        "go": handle_go,
    }


    def detect_language(path):
        if path.endswith(".py"):
            return "python"
        if path.endswith(".java"):
            return "java"
        if path.endswith(".go"):
            return "go"
        if path.endswith(".rs"):
            return "rust"
''')

_GAPS = [
    {
        "file": "router.py",
        "name": "route_request",
        "line_start": 1,
        "line_end": 15,
    },
    {
        "file": "handlers.py",
        "name": "detect_language",
        "line_start": 8,
        "line_end": 15,
    },
]




@pytest.fixture(autouse=True)
def _owned_call_graph_memo():
    """Keep cache mutations private to this test."""
    from core.audit import orchestrator
    from core.testing.module_state import isolated_module_state

    with isolated_module_state(
        orchestrator,
        {
            "_call_graphs_cache": {},
        },
        lock=orchestrator._call_graphs_lock,
    ):
        yield


@pytest.fixture(autouse=True)
def _owned_detector_fingerprints():
    """Keep cache mutations private to this test."""
    from core.audit import detector_cache
    from core.testing.module_state import isolated_module_state

    with isolated_module_state(
        detector_cache,
        {
            "_detector_set_memo": [],
        },
    ):
        yield


def _make_target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    (target / "router.py").write_text(_ROUTER_SRC)
    (target / "handlers.py").write_text(_HANDLERS_SRC)
    return target


def _run(target: Path, out: Path, gaps=None, joern=None):
    from core.audit import orchestrator as orch
    from core.audit.orchestrator import (
        OrchestratorConfig,
        _run_mechanical_detectors,
    )

    # The in-process call-graph memo would mask cross-run recompute
    # observations — every "run" here must behave like a new process.
    orch._call_graphs_cache.clear()
    config = OrchestratorConfig(target_path=target, out_dir=out)
    return _run_mechanical_detectors(
        [dict(g) for g in (gaps or _GAPS)], config,
        joern_server=joern,
    )


def _cache_file(out: Path) -> Path:
    return out / "prep-cache" / DETECTOR_CACHE_FILENAME


def _spy(monkeypatch, module, attr):
    """Counting pass-through wrapper on a real detector entry."""
    import importlib

    mod = importlib.import_module(module)
    real = getattr(mod, attr)
    calls: list[tuple] = []

    def wrapper(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(mod, attr, wrapper)
    return calls


def _installation(root: Path) -> Path:
    """A small RAPTOR installation: the four folders of its code identity."""
    for name, text in {
        "core/audit/detector.py": "X = 1\n", "core/audit/table.json": "{}\n",
        "core/audit/tests/test_detector.py": "", "core/audit/__pycache__/detector.pyc": "",
        "engine/rules/rule.cocci": "@r@\n", "libexec/raptor-tool": "#!/bin/sh\n",
        "packages/tool/runner.py": "Y = 1\n",
    }.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


@pytest.fixture(autouse=True)
def installation(tmp_path_factory, monkeypatch):
    """The cache rules do not depend on the size of RAPTOR, so hash a small one."""
    root = _installation(tmp_path_factory.mktemp("installation"))
    monkeypatch.setattr(dc, "_repo_root", lambda: root)
    return root


def _fingerprint():
    """As a new process computes it."""
    dc._detector_set_memo.clear()
    return _detector_set_fingerprint()


class TestGoldenEquivalence:
    def test_cached_rerun_is_byte_equivalent(self, tmp_path):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()

        fresh_findings, fresh_clean = _run(target, out)
        assert _cache_file(out).is_file()
        cached_findings, cached_clean = _run(target, out)

        # Dict equality plus serialized comparison: key insertion
        # order and per-key list order are part of the contract
        # (mechanical-findings.json is written from this dict).
        assert cached_findings == fresh_findings
        assert json.dumps(cached_findings) == json.dumps(fresh_findings)
        assert cached_clean == fresh_clean
        assert any(
            e["detector"] == "block_sibling"
            for e in cached_findings.get("router.py:route_request", [])
        )
        assert any(
            e["detector"] == "dispatch_gap"
            for entries in cached_findings.values()
            for e in entries
        )

    def test_cache_write_does_not_perturb_a_fresh_run(self, tmp_path):
        target = _make_target(tmp_path)
        out_a = tmp_path / "out_a"
        out_a.mkdir()
        out_b = tmp_path / "out_b"
        out_b.mkdir()

        first, _ = _run(target, out_a)
        second, _ = _run(target, out_b)  # no prior cache in out_b
        assert json.dumps(first) == json.dumps(second)


class TestHitSkipsRecompute:
    def test_structural_detectors_and_call_graphs_skipped(
        self, tmp_path, monkeypatch,
    ):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        _run(target, out)

        block_calls = _spy(
            monkeypatch, "core.audit.block_sibling_analysis",
            "detect_block_sibling_asymmetries",
        )
        dispatch_calls = _spy(
            monkeypatch, "core.audit.dispatch_completeness",
            "find_dispatch_gaps",
        )
        graph_calls = _spy(
            monkeypatch, "core.inventory.call_graph", "load_call_graphs",
        )
        findings, _ = _run(target, out)
        assert block_calls == [], "cache hit must skip the detector"
        assert dispatch_calls == [], "cache hit must skip the detector"
        assert graph_calls == [], (
            "a full structural hit must not parse call graphs"
        )
        assert any(
            e["detector"] == "dispatch_gap"
            for entries in findings.values()
            for e in entries
        )

    def test_return_domain_is_never_served_from_cache(
        self, tmp_path, monkeypatch,
    ):
        # Its root walks + wall-clock budget are inputs no fingerprint
        # covers — it must recompute on every run, hit or not.
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        _run(target, out)

        rd_calls = _spy(
            monkeypatch, "core.audit.return_domain",
            "detect_return_domain_mismatches",
        )
        _run(target, out)
        assert len(rd_calls) == 1


class TestDrift:
    def test_edited_file_recomputes_and_output_reflects_the_edit(
        self, tmp_path,
    ):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        first, _ = _run(target, out)
        assert any(
            "'rust'" in e["description"]
            for entries in first.values()
            for e in entries
            if e["detector"] == "dispatch_gap"
        )

        # Complete the dispatch table: the gap must disappear. A cache
        # served without a content-hash check would replay the stale
        # dispatch_gap finding here.
        (target / "handlers.py").write_text(
            _HANDLERS_SRC.replace(
                '    "go": handle_go,\n',
                '    "go": handle_go,\n    "rust": handle_rust,\n',
            ),
        )
        second, _ = _run(target, out)
        assert not any(
            e["detector"] == "dispatch_gap"
            for entries in second.values()
            for e in entries
        )

    def test_gap_spans_participate_in_the_structural_key(
        self, tmp_path, monkeypatch,
    ):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        _run(target, out)

        block_calls = _spy(
            monkeypatch, "core.audit.block_sibling_analysis",
            "detect_block_sibling_asymmetries",
        )
        moved = [dict(_GAPS[0], line_end=17), dict(_GAPS[1])]
        _run(target, out, gaps=moved)
        assert len(block_calls) == 1, (
            "changed gap spans must invalidate the structural lane"
        )


class TestPerFilePartialInvalidation:
    def _count_condition_extractions(self, monkeypatch):
        import core.audit.condition_extraction as ce

        calls: list[str] = []

        def fake_extract(source, filepath, sink_names=None, **kwargs):
            calls.append(filepath)
            return []

        monkeypatch.setattr(ce, "extract_sink_guards", fake_extract)
        return calls

    def test_only_the_changed_file_recomputes(self, tmp_path, monkeypatch):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        calls = self._count_condition_extractions(monkeypatch)

        _run(target, out)
        assert sorted(calls) == ["handlers.py", "router.py"]

        calls.clear()
        _run(target, out)
        assert calls == [], "unchanged files must load, not recompute"

        (target / "router.py").write_text(_ROUTER_SRC + "\n# edited\n")
        calls.clear()
        _run(target, out)
        assert calls == ["router.py"], (
            "exactly the edited file recomputes; the other loads"
        )


class TestDetectorSetIdentity:
    def test_version_bump_invalidates_the_whole_cache(
        self, tmp_path, monkeypatch,
    ):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        _run(target, out)

        block_calls = _spy(
            monkeypatch, "core.audit.block_sibling_analysis",
            "detect_block_sibling_asymmetries",
        )
        monkeypatch.setattr(
            dc, "_detector_set_fingerprint",
            lambda: "bumped-detector-set",
        )
        findings, _ = _run(target, out)
        assert len(block_calls) == 1, (
            "a detector-set identity change must drop every entry"
        )
        assert any(
            e["detector"] == "block_sibling"
            for entries in findings.values()
            for e in entries
        )

    @pytest.mark.parametrize("name", [
        "core/audit/detector.py", "core/audit/table.json", "engine/rules/rule.cocci",
        "libexec/raptor-tool", "packages/tool/runner.py"])
    def test_every_change_of_raptor_changes_the_identity(self, installation, name):
        path, first = installation / name, _fingerprint()
        seen = {first}
        original = path.read_text()
        path.write_text(original + "# local edit\n")
        seen.add(_fingerprint())
        path.rename(path.with_name("renamed"))
        seen.add(_fingerprint())
        path.with_name("renamed").unlink()
        seen.add(_fingerprint())
        path.write_text(original)
        path.with_name("added").write_text("")
        seen.add(_fingerprint())
        assert len(seen) == 5 and None not in seen
        path.with_name("added").unlink()
        assert _fingerprint() == first

    def test_the_contents_of_two_files_cannot_be_exchanged(self, installation):
        before = _fingerprint()
        one, two = installation / "core/audit/detector.py", installation / "packages/tool/runner.py"
        texts = one.read_text(), two.read_text()
        two.write_text(texts[0])
        one.write_text(texts[1])
        assert _fingerprint() != before

    def test_tests_and_bytecode_are_no_part_of_the_identity(self, installation):
        before = _fingerprint()
        (installation / "core/audit/tests/test_detector.py").write_text("changed\n")
        (installation / "core/audit/__pycache__/detector.pyc").write_text("changed\n")
        assert _fingerprint() == before

    def test_the_place_and_the_order_of_the_files_do_not_matter(self, installation, tmp_path, monkeypatch):
        before, real_walk = _fingerprint(), dc.os.walk

        def reversed_walk(*args, **kwargs):
            for folder, folders, files in real_walk(*args, **kwargs):
                folders.reverse()
                yield folder, folders, files[::-1]

        copy = _installation(tmp_path / "copy")
        monkeypatch.setattr(dc, "_repo_root", lambda: copy)
        monkeypatch.setattr(dc.os, "walk", reversed_walk)
        assert _fingerprint() == before

    def test_a_protected_installation_is_only_read(self, installation):
        before = _fingerprint()
        paths = [installation, *installation.rglob("*")]
        for path in paths:
            path.chmod(0o555 if path.is_dir() else 0o444)
        try:
            assert _fingerprint() == before
        finally:
            for path in paths:
                path.chmod(0o755 if path.is_dir() else 0o644)

    @pytest.mark.parametrize("fault", ["vanished", "read error", "linked file", "linked folder", "no folder", "fifo"])
    def test_nothing_is_reused_or_kept_if_a_file_cannot_be_read(
        self, installation, tmp_path, monkeypatch, fault,
    ):
        target, out = _make_target(tmp_path), tmp_path / "out"
        out.mkdir()
        fresh, _ = _run(target, out)
        saved = _cache_file(out).read_bytes()

        path = installation / "core/audit/detector.py"
        if fault == "vanished":
            real_files = dc._identity_files
            monkeypatch.setattr(dc, "_identity_files", lambda root: [*real_files(root), "core/gone.py"])
        elif fault == "read error":
            def broken(stream, chunk_size=None):
                raise OSError("read error")
            monkeypatch.setattr(dc, "sha256_fileobj", broken)
        elif fault == "linked file":
            path.rename(tmp_path / "elsewhere.py")
            path.symlink_to(tmp_path / "elsewhere.py")
        elif fault == "linked folder":
            path.parent.rename(tmp_path / "elsewhere")
            path.parent.symlink_to(tmp_path / "elsewhere")
        elif fault == "no folder":
            (installation / "engine").rename(tmp_path / "engine")
        else:
            path.unlink()
            dc.os.mkfifo(path)
        assert _fingerprint() is None

        block_calls = _spy(
            monkeypatch, "core.audit.block_sibling_analysis",
            "detect_block_sibling_asymmetries",
        )
        for count in (1, 2):
            again, _ = _run(target, out)
            assert json.dumps(again) == json.dumps(fresh) and len(block_calls) == count
        assert _cache_file(out).read_bytes() == saved

    def test_a_changed_file_of_raptor_invalidates_the_cache(
        self, installation, tmp_path, monkeypatch,
    ):
        """A stale SMT-backed record that reaches guard_clean_keys skips a
        review, so this is the cache's highest-stakes binding."""
        target, out = _make_target(tmp_path), tmp_path / "out"
        out.mkdir()
        _run(target, out)
        block_calls = _spy(
            monkeypatch, "core.audit.block_sibling_analysis",
            "detect_block_sibling_asymmetries",
        )
        dc._detector_set_memo.clear()
        _run(target, out)
        assert block_calls == [], "an unchanged RAPTOR reuses the results"

        with (installation / "packages/tool/runner.py").open("a") as stream:
            stream.write("# changed\n")
        dc._detector_set_memo.clear()
        findings, _ = _run(target, out)
        assert len(block_calls) == 1, "a changed RAPTOR must compute them again"
        assert any(
            e["detector"] == "block_sibling"
            for entries in findings.values()
            for e in entries
        )


class TestRealInstallation:
    ROOT = Path(dc.__file__).resolve().parents[2]

    def test_the_real_detectors_and_their_dependencies_are_covered(self):
        files = set(dc._identity_files(self.ROOT))
        assert {
            "core/audit/condition_smt.py", "core/audit/orchestrator.py", "core/audit/detector_cache.py",
            "core/audit/prep_cache.py", "core/hash/text.py", "core/smt_solver/session.py",
            "core/inventory/extractors.py", "core/inventory/call_graph.py", "core/paths/__init__.py",
            "core/audit/_function_preparation.py", "core/audit/_util.py", "packages/coccinelle/runner.py",
        } <= files
        assert any(name.startswith("engine/coccinelle/") for name in files)

    def test_no_code_outside_the_test_folders_imports_from_them(self):
        """Such a module would shape results without being in the identity."""
        found = [
            name for name in dc._identity_files(self.ROOT)
            if name.endswith(".py") and not name.endswith("conftest.py") and re.search(
                r"^\s*(?:from\s+[\w.]*\btests\b[\w.]*\s+import|import\s+[\w.]*\.tests\b|from\s+\.+\s+import\s+tests\b)",
                (self.ROOT / name).read_text(encoding="utf-8", errors="replace"), re.M)
        ]
        assert found == []


class TestCorruptionDegradesToRecompute:
    def test_corrupt_json_recomputes_without_error(self, tmp_path):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        fresh, _ = _run(target, out)

        _cache_file(out).write_text("{nope")
        again, _ = _run(target, out)
        assert json.dumps(again) == json.dumps(fresh)

    def test_shape_broken_entry_recomputes_that_detector(
        self, tmp_path, monkeypatch,
    ):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        fresh, _ = _run(target, out)

        data = json.loads(_cache_file(out).read_text())
        detectors = data["payload"]["structural"]["detectors"]
        assert "block_sibling" in detectors
        detectors["block_sibling"] = [["bad-record", 2]]
        _cache_file(out).write_text(json.dumps(data))

        block_calls = _spy(
            monkeypatch, "core.audit.block_sibling_analysis",
            "detect_block_sibling_asymmetries",
        )
        again, _ = _run(target, out)
        assert len(block_calls) == 1, (
            "a shape-broken entry must recompute, not replay or raise"
        )
        assert json.dumps(again) == json.dumps(fresh)


class TestBoundedSize:
    def test_oversized_payload_is_not_persisted(
        self, tmp_path, monkeypatch,
    ):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        monkeypatch.setattr(dc, "MAX_CACHE_BYTES", 8)
        findings, _ = _run(target, out)
        assert findings, "the run itself must be unaffected by the cap"
        assert not _cache_file(out).exists()

    def test_over_cap_save_removes_the_stale_artifact(
        self, tmp_path, monkeypatch,
    ):
        # Declining to persist must enforce the bound on disk too —
        # the previous under-cap artifact must not linger forever.
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        _run(target, out)
        assert _cache_file(out).is_file()
        monkeypatch.setattr(dc, "MAX_CACHE_BYTES", 8)
        _run(target, out)
        assert not _cache_file(out).exists()


class TestVocabularyDigest:
    def test_none_and_real_vocabulary_digest(self):
        from core.audit.condition_smt import DomainVocabulary

        assert dc.vocabulary_digest(None) == "vocab:none"
        d1 = dc.vocabulary_digest(DomainVocabulary())
        d2 = dc.vocabulary_digest(
            DomainVocabulary(allocators=frozenset({"kmalloc"})),
        )
        assert isinstance(d1, str) and isinstance(d2, str)
        assert d1 != d2

    def test_undigestable_vocabulary_fails_closed(self):
        # Not a dataclass: dataclasses.fields raises. Fail-open to a
        # constant would collide two different undigestable
        # vocabularies into one key component.
        assert dc.vocabulary_digest(types.SimpleNamespace()) is None

        class _HostileRepr:
            def __repr__(self) -> str:
                raise RuntimeError("no repr")

        from core.audit.condition_smt import DomainVocabulary

        hostile = DomainVocabulary(
            allocators=frozenset({_HostileRepr()}),
        )
        assert dc.vocabulary_digest(hostile) is None

    def test_undigestable_vocab_disables_structural_caching(
        self, tmp_path, monkeypatch,
    ):
        import core.audit.condition_smt as cs

        monkeypatch.setattr(
            cs.DomainVocabulary, "from_domain_model",
            classmethod(
                lambda _cls, model, target_path=None:
                types.SimpleNamespace()
            ),
        )
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        _run(target, out)
        block_calls = _spy(
            monkeypatch, "core.audit.block_sibling_analysis",
            "detect_block_sibling_asymmetries",
        )
        _run(target, out)
        assert len(block_calls) == 1, (
            "an undigestable vocabulary must make the structural lane "
            "uncacheable, not silently keyable"
        )


class TestJoernPresence:
    def test_joern_run_neither_serves_nor_wipes_the_condition_lane(
        self, tmp_path, monkeypatch,
    ):
        target = _make_target(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        _run(target, out)
        data1 = json.loads(_cache_file(out).read_text())
        cond_files = data1["payload"]["condition"]["files"]
        assert set(cond_files) == {"router.py", "handlers.py"}

        # A live server's CPG verdicts are unfingerprintable: the
        # lane must recompute (no serve) and store nothing, while the
        # prior entries survive for the next server-less run.
        import core.audit.condition_extraction as ce

        calls: list[str] = []
        real = ce.extract_sink_guards

        def spy(source, filepath, **kwargs):
            calls.append(filepath)
            return real(source, filepath, **kwargs)

        monkeypatch.setattr(ce, "extract_sink_guards", spy)
        _run(target, out, joern=object())
        assert sorted(calls) == ["handlers.py", "router.py"]
        data2 = json.loads(_cache_file(out).read_text())
        assert data2["payload"]["condition"]["files"] == cond_files


class TestCacheUnitSeams:
    def test_condition_entry_round_trip_and_hash_gate(self):
        cache = MechanicalDetectorCache(None, "fp", {})
        entry = {
            "content": "sha-a",
            "findings": [["f.c", "fn", "guard_unknown", 3, "d"]],
            "guarded": ["f.c:fn"],
            "sufficient": {"f.c:fn": True},
            "decorative": [],
            "smt_insufficient": [],
        }
        cache.store_condition("ck", "f.c", entry)
        prior = MechanicalDetectorCache(None, "fp", cache._next)
        assert prior.cached_condition("ck", "f.c", "sha-a") == entry
        assert prior.cached_condition("ck", "f.c", "sha-B") is None
        assert prior.cached_condition("other-inputs", "f.c", "sha-a") is None

    def test_condition_entry_shape_validation(self):
        base = {
            "content": "sha-a",
            "findings": [],
            "guarded": [],
            "sufficient": {},
            "decorative": [],
            "smt_insufficient": [],
        }
        for corruption in (
            {"findings": [["short"]]},
            {"findings": "not-a-list"},
            # bool is an int subclass — a True line number is corrupt.
            {"findings": [["f.c", "fn", "d", True, "x"]]},
            {"sufficient": {"k": "yes"}},
            {"guarded": [42]},
            {"smt_insufficient": None},
        ):
            payload = {
                "condition": {
                    "inputs": "ck",
                    "files": {"f.c": dict(base, **corruption)},
                },
            }
            prior = MechanicalDetectorCache(None, "fp", payload)
            assert prior.cached_condition("ck", "f.c", "sha-a") is None

    def test_cocci_entry_round_trip_and_gap_gate(self):
        cache = MechanicalDetectorCache(None, "fp", {})
        recs = [["f.c", "fn", "cocci:rule", 7, "d"]]
        cache.store_cocci("ck", "f.c", "sha-a", "gaps-a", recs)
        prior = MechanicalDetectorCache(None, "fp", cache._next)
        assert prior.cached_cocci("ck", "f.c", "sha-a", "gaps-a") == recs
        assert prior.cached_cocci("ck", "f.c", "sha-a", "gaps-B") is None
        assert prior.cached_cocci("ck", "f.c", "sha-B", "gaps-a") is None

    def test_structural_absent_detector_is_a_miss(self):
        cache = MechanicalDetectorCache(None, "fp", {})
        cache.store_structural("sk", "stored", [])
        prior = MechanicalDetectorCache(None, "fp", cache._next)
        assert prior.cached_structural("sk", "stored") == []
        assert prior.cached_structural("sk", "never_stored") is None

    def test_gap_spans_digest_is_order_sensitive(self):
        a = [{"file": "x", "name": "f", "line_start": 1, "line_end": 2}]
        b = [{"file": "x", "name": "g", "line_start": 3, "line_end": 4}]
        assert gap_spans_digest(a + b) != gap_spans_digest(b + a)
        assert gap_spans_digest(a) == gap_spans_digest(
            [dict(a[0], priority=99)],
        ), "scheduling fields must not invalidate the cache"


class TestDigestFraming:
    def test_nul_in_parts_cannot_collide(self):
        # A bare NUL joint hashed ("a\0","b") and ("a","\0b") to the
        # same byte stream; length-prefixed framing separates them.
        from core.audit.detector_cache import digest_strings
        assert (digest_strings(["a\x00", "b"])
                != digest_strings(["a", "\x00b"]))

    def test_part_boundaries_framed(self):
        from core.audit.detector_cache import digest_strings
        assert digest_strings(["ab"]) != digest_strings(["a", "b"])


@pytest.fixture(autouse=True)
def _owned_selected_condition_cache_key_metadata(request):
    """Own only these two lazy prep-cache MAC operations and their metadata."""
    selected = (
        request.node.cls is TestPerFilePartialInvalidation
        and request.node.originalname == "test_only_the_changed_file_recomputes"
    ) or (
        request.node.cls is TestJoernPresence
        and request.node.originalname == "test_joern_run_neither_serves_nor_wipes_the_condition_lane"
    )
    if not selected:
        yield
        return
    # Complete inherited XDG/egress/memo setup before binding the real purpose.
    # This fixture retires before those dependencies undo their own state.
    for dependency in (
        "_isolated_mac_keys", "_reset_llm_egress_state",
        "_isolated_scorecard_sidecar", "_owned_call_graph_memo",
        "_owned_detector_fingerprints", "installation",
    ):
        request.getfixturevalue(dependency)
    import os
    import stat
    import sys
    if sys.platform != "linux":
        yield
        return
    from core.coverage import journal_mac
    from core.security import mac_key
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as native_route
    from core.startup import _journal_initial_origin as origin
    from core.llm.budget_errors import LLMBudgetExceededError

    data_home_text = os.environ.get("XDG_DATA_HOME")
    assert type(data_home_text) is str and Path(data_home_text).is_absolute()
    data_home = Path(data_home_text)
    assert data_home.resolve() == data_home
    expected_key = data_home / "raptor" / "journal-mac.key"
    selector = journal_mac._key_path
    selector_code = selector.__code__
    record_type = mac_key._NormalKeyDenialRecord
    owner = mac_key._parent_owner_state()
    credentials = mac_key._normal_launch_credentials()

    def data_home_identity():
        info = os.stat(data_home, follow_symlinks=False)
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) & 0o077 == 0
        return info.st_dev, info.st_ino

    home_identity = data_home_identity()

    def require_owner():
        current = mac_key._parent_owner_state()
        assert current[:2] == owner[:2] and current[2] is owner[2]
        assert current[3] == owner[3]
        assert mac_key._normal_launch_credentials() == credentials
        assert os.environ.get("XDG_DATA_HOME") == data_home_text
        assert data_home_identity() == home_identity
        assert journal_mac._key_path is selector and selector.__code__ is selector_code
        assert mac_key._NormalKeyDenialRecord is record_type
        assert selector() == expected_key

    def require_clean_phase():
        mac_key._normal_denial_process()
        require_owner()
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert native_route._PREPARATION.get() is None and native_route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None and descriptors._UNCERTAIN is False

    # Mechanical metadata ownership only: never load/create/read a key here.
    mac_key._normal_denial_process()  # Before a possibly inherited mutex.
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry
        assert not descriptors._ACTIVE
        try:
            os.stat(expected_key, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("selected condition-cache key must start absent")
        scope = mac_key._original_process_metadata_scope()
        assert type(scope) is descriptors._ProcessMetadataScope
    body_error = None
    try:
        yield  # No NORMAL/material lock or material context spans the body.
    except BaseException as error:
        body_error = error
        raise
    finally:
        faults = []
        try:
            mac_key._normal_denial_process()  # Never take an inherited mutex.
            require_owner()
            with mac_key._NORMAL_DENIAL_LOCK:
                require_clean_phase()
                assert mac_key._NORMAL_METADATA_SCOPE is scope
                assert mac_key._NORMAL_DENIAL_RECORDS is registry
                assert descriptors._ACTIVE == {scope}
                scope.require_active()
                scope.require_cleanup_owner()
                owned = tuple(registry.items())
                # One source-proven purpose, never two arbitrary key objects.
                assert len(owned) <= 1
                try:
                    info = os.stat(expected_key, follow_symlinks=False)
                except FileNotFoundError:
                    assert not owned
                else:
                    assert len(owned) == 1
                    assert owned[0][0] == mac_key._normal_key_metadata(info)
                tokens = []
                for identity, record_owner in owned:
                    assert type(record_owner) is record_type
                    assert record_owner.identity == identity
                    record_owner.require_current()
                    for record in record_owner.records:
                        token = record["child_token"]
                        assert token.scope is scope
                        tokens.append(token)
                assert len(tokens) == len(scope.records)
                assert {id(token) for token in tokens} == {id(token) for token in scope.records}
                try:
                    for _, record_owner in owned:
                        try:
                            faults.extend(mac_key._retire_key_fd_records(record_owner.records))
                        except BaseException as error:
                            faults.append(error)
                finally:
                    # Scope retirement is independent of every record close,
                    # including a protected exception raised by the closer.
                    try:
                        faults.extend(scope.retire())
                    except BaseException as error:
                        faults.append(error)
                if not faults:
                    assert scope.closed and not descriptors._ACTIVE
                    assert all(token.state == "closed" for token in tokens)
                    require_clean_phase()
                    for identity, record_owner in owned:
                        assert registry[identity] is record_owner
                        del registry[identity]
                    assert not registry and mac_key._NORMAL_METADATA_SCOPE is scope
                    mac_key._NORMAL_METADATA_SCOPE = None
        except BaseException as error:
            faults.append(error)
        if faults:
            # Keep uncertain/foreign/partially retired state unavailable. The
            # original selector preserves protected body/retirement failures.
            mac_key._finish_parent_context(body_error, faults, LLMBudgetExceededError)
