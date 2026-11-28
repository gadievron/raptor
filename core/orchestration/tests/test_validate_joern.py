"""Tests for core.orchestration.validate_joern."""

from __future__ import annotations

from core.testing.processes import run_in_process_group as _run_memory_process

from core.orchestration.validate_joern import (
    _clear_prior_annotations,
    attach_slice_evidence,
    confirm_finding_flow,
    enrich_attack_surface_with_taint,
)


class TestClearPriorAnnotations:
    def test_scalar_rows_skipped(self):
        """LLM-authored surfaces carry scalar rows in sources/sinks;
        pre-fix .pop() on a string row raised AttributeError."""
        surface = {
            "sources": [
                "GET /route",
                {"method": "f", "has_taint_flow": True},
            ],
            "sinks": [
                42,
                {"location": "a.c:5", "taint_reached_from": ["f"]},
            ],
            "taint_summary": {"flows": 1},
        }
        _clear_prior_annotations(surface)
        assert "has_taint_flow" not in surface["sources"][1]
        assert "taint_reached_from" not in surface["sinks"][1]
        assert "taint_summary" not in surface
        # Scalar rows survive untouched.
        assert surface["sources"][0] == "GET /route"
        assert surface["sinks"][0] == 42


class FakeFlow:
    def __init__(self, steps):
        self.steps = steps


class FakeServer:
    def __init__(self, verdicts=None, flows=None, error=False,
                 degraded=False):
        self.verdicts = verdicts or {}
        self.flows = flows or {}
        self.error = error
        self.degraded = degraded
        self.exists_queries = []
        self.flow_queries = []

    def run_taint_exists_query(self, source_method, sink_call, **kwargs):
        self.exists_queries.append((source_method, sink_call))
        if self.error:
            raise RuntimeError("joern down")
        return self.verdicts.get((source_method, sink_call), False)

    def run_taint_query(self, source_method, sink_call, *,
                        errors_out=None, **kwargs):
        self.flow_queries.append((source_method, sink_call))
        if self.error:
            raise RuntimeError("joern down")
        if self.degraded:
            if errors_out is not None:
                errors_out.append("server restarting")
            return []
        return self.flows.get((source_method, sink_call), [])


def _attack_surface():
    return {
        "sources": [
            {
                "type": "file_read",
                "entry": "fread into buf @ entry.c:70",
                "trust_level": "attacker_controlled",
            },
        ],
        "sinks": [
            {"type": "buffer_write",
             "location": "entry.c:25 — memcpy(out, buf + 1, claimed)"},
            {"type": "buffer_write", "location": "entry.c:38"},
        ],
        "trust_boundaries": [],
    }


def _checklist():
    return {
        "target_path": "/tmp/target",
        "files": [
            {
                "path": "entry.c",
                "items": [
                    {"name": "main", "kind": "function",
                     "line_start": 60, "line_end": 95},
                    {"name": "parse_alpha", "kind": "function",
                     "line_start": 20, "line_end": 30},
                ],
                "call_graph": {
                    "calls": [
                        {"caller": "parse_alpha", "chain": ["memcpy"],
                         "line": 25},
                        {"caller": "parse_bravo", "chain": ["strcpy"],
                         "line": 38},
                    ],
                },
            },
        ],
    }


class TestEnrichAttackSurfaceWithTaint:
    def test_confirmed_flow_annotates_source_and_sink(self):
        surface = _attack_surface()
        srv = FakeServer(verdicts={("main", "memcpy"): True})
        enriched = enrich_attack_surface_with_taint(surface, srv, _checklist())

        source = surface["sources"][0]
        assert source["has_taint_flow"] is True
        assert source["taint_reaches_sinks"] == [
            "entry.c:25 — memcpy(out, buf + 1, claimed)"]
        assert surface["sinks"][0]["taint_reached_from"] == [
            "fread into buf @ entry.c:70"]
        assert "taint_reached_from" not in surface["sinks"][1]
        assert enriched == 2

    def test_source_method_resolved_from_line_spans(self):
        surface = _attack_surface()
        srv = FakeServer()
        enrich_attack_surface_with_taint(surface, srv, _checklist())
        # entry.c:70 sits inside main's 60-95 span.
        assert ("main", "memcpy") in srv.exists_queries
        assert ("main", "strcpy") in srv.exists_queries

    def test_taint_summary_written(self):
        surface = _attack_surface()
        srv = FakeServer(verdicts={("main", "memcpy"): True})
        enrich_attack_surface_with_taint(surface, srv, _checklist())
        summary = surface["taint_summary"]
        assert summary["flows_confirmed"] == 1
        assert summary["pairs_checked"] == 2
        assert summary["sources_confirmed"] == ["fread into buf @ entry.c:70"]
        assert summary["sinks_confirmed"] == [
            "entry.c:25 — memcpy(out, buf + 1, claimed)"]

    def test_no_flows_still_writes_summary(self):
        surface = _attack_surface()
        enrich_attack_surface_with_taint(surface, FakeServer(), _checklist())
        assert surface["taint_summary"]["flows_confirmed"] == 0
        assert "has_taint_flow" not in surface["sources"][0]

    def test_query_errors_degrade_to_unconfirmed(self):
        surface = _attack_surface()
        enriched = enrich_attack_surface_with_taint(
            surface, FakeServer(error=True), _checklist())
        assert enriched == 0
        assert surface["taint_summary"]["flows_confirmed"] == 0

    def test_unique_query_pairs_deduplicated(self):
        surface = _attack_surface()
        surface["sources"].append({
            "type": "env", "entry": "getenv @ entry.c:64",
        })
        srv = FakeServer()
        enrich_attack_surface_with_taint(surface, srv, _checklist())
        # Both sources sit in main's span — one query per unique pair.
        assert srv.exists_queries.count(("main", "memcpy")) == 1

    def test_pair_cap_records_dropped(self):
        surface = _attack_surface()
        srv = FakeServer(verdicts={("main", "memcpy"): True})
        enrich_attack_surface_with_taint(
            surface, srv, _checklist(), max_pairs=1)
        assert surface["taint_summary"]["pairs_checked"] == 1
        assert surface["taint_summary"]["pairs_dropped_over_cap"] == 1

    def test_idempotent_rerun_clears_stale_annotations(self):
        surface = _attack_surface()
        srv = FakeServer(verdicts={("main", "memcpy"): True})
        enrich_attack_surface_with_taint(surface, srv, _checklist())
        enrich_attack_surface_with_taint(surface, FakeServer(), _checklist())
        assert "has_taint_flow" not in surface["sources"][0]
        assert "taint_reached_from" not in surface["sinks"][0]
        assert surface["taint_summary"]["flows_confirmed"] == 0

    def test_no_checklist_skips_unresolvable_sources(self):
        surface = _attack_surface()
        srv = FakeServer()
        enrich_attack_surface_with_taint(surface, srv, None)
        assert srv.exists_queries == []
        assert surface["taint_summary"]["pairs_checked"] == 0


def _finding():
    return {
        "id": "FIND-0001",
        "file": "entry.c",
        "function": "parse_alpha",
        "line": 25,
        "vuln_type": "buffer_overflow",
        "status": "not_disproven",
        "proof": {"sink": "memcpy(out, buf + 1, claimed)"},
    }


def _flow():
    return FakeFlow(steps=[
        {"file": "entry.c", "line": 21, "code": "parse_alpha(buf, len)",
         "function": "parse_alpha"},
        {"file": "entry.c", "line": 25, "code": "memcpy(out, buf + 1, n)",
         "function": "parse_alpha"},
    ])


class TestConfirmFindingFlow:
    def test_confirmed_flow_returns_steps_and_proximity_floor(self):
        finding = _finding()
        srv = FakeServer(flows={("parse_alpha", "memcpy"): [_flow()]})
        result = confirm_finding_flow(finding, srv, _checklist())

        assert result["confirmed"] is True
        assert result["flow_count"] == 1
        assert result["proximity_floor"] == 2
        assert result["steps"][-1]["line"] == 25
        assert finding["joern_flow_confirmation"] is result

    def test_no_flow_is_unconfirmed_without_proximity_floor(self):
        result = confirm_finding_flow(_finding(), FakeServer(), _checklist())
        assert result["confirmed"] is False
        assert result["proximity_floor"] is None
        assert result["steps"] == []

    def test_degraded_query_not_booked_as_negative(self):
        # errors_out populated + no flows is AMBIGUOUS — Stage B treats
        # confirmed:false as evidence against the finding, so a
        # server-degraded query must book confirmed:null instead.
        result = confirm_finding_flow(
            _finding(), FakeServer(degraded=True), _checklist())
        assert result["confirmed"] is None
        assert "degraded" in result["skipped"]

    def test_sink_falls_back_to_call_graph(self):
        finding = _finding()
        del finding["proof"]
        finding["line"] = 38
        srv = FakeServer()
        confirm_finding_flow(finding, srv, _checklist())
        assert srv.flow_queries == [("parse_alpha", "strcpy")]

    def test_unresolvable_sink_skips(self):
        finding = _finding()
        del finding["proof"]
        finding["line"] = 99
        result = confirm_finding_flow(finding, FakeServer(), _checklist())
        assert result["confirmed"] is None
        assert "skipped" in result

    def test_query_error_skips(self):
        result = confirm_finding_flow(
            _finding(), FakeServer(error=True), _checklist())
        assert result["confirmed"] is None
        assert "skipped" in result


class TestIdentifierFullmatch:
    def test_trailing_newline_rejected(self):
        # fullmatch: a $-anchored match() admits "main\n".
        from core.orchestration.validate_joern import _is_identifier
        assert _is_identifier("parse_alpha") is True
        assert _is_identifier("parse_alpha\n") is False

    def test_trailing_newline_function_skips_confirmation(self):
        finding = {
            "function": "parse_alpha\n",
            "file": "entry.c",
            "line": 25,
            "proof": {"sink": "memcpy(out, buf, n)"},
        }
        srv = FakeServer()
        confirmation = confirm_finding_flow(finding, srv, _checklist())
        assert confirmation["confirmed"] is None
        assert "source method" in confirmation["skipped"]
        assert srv.flow_queries == []


class TestIrisSurfaceMerge:
    def _iris_store(self, tmp_path):
        from core.iris.specs import TaintSpec
        from core.iris.store import save_specs

        run_dir = tmp_path / "project" / "validate_1"
        run_dir.mkdir(parents=True)
        save_specs(run_dir, [
            TaintSpec(function="read_config", file="cfg.c", role="source"),
            TaintSpec(function="safe_copy", file="util.c", role="sink"),
        ])
        return run_dir

    def test_iris_entries_join_surface_with_provenance(self, tmp_path):
        run_dir = self._iris_store(tmp_path)
        surface = _attack_surface()
        srv = FakeServer()
        enrich_attack_surface_with_taint(
            surface, srv, _checklist(), iris_dir=run_dir,
        )
        iris_sources = [
            s for s in surface["sources"]
            if s.get("source_provenance") == "iris"
        ]
        iris_sinks = [
            s for s in surface["sinks"] if s.get("source") == "iris"
        ]
        assert len(iris_sources) == 1
        assert iris_sources[0]["function"] == "read_config"
        assert len(iris_sinks) == 1
        assert iris_sinks[0]["location"] == "iris:safe_copy"
        summary = surface["taint_summary"]
        assert summary["iris_sources_loaded"] == 1
        assert summary["iris_sinks_loaded"] == 1
        # The IRIS source/sink participate in pair enumeration.
        assert ("read_config", "safe_copy") in srv.exists_queries

    def test_iris_confirmed_flow_annotates(self, tmp_path):
        run_dir = self._iris_store(tmp_path)
        surface = _attack_surface()
        srv = FakeServer(verdicts={("read_config", "safe_copy"): True})
        enrich_attack_surface_with_taint(
            surface, srv, _checklist(), iris_dir=run_dir,
        )
        iris_source = next(
            s for s in surface["sources"]
            if s.get("source_provenance") == "iris"
        )
        assert iris_source["has_taint_flow"] is True
        assert "iris:safe_copy" in iris_source["taint_reaches_sinks"]

    def test_idempotent_no_duplicate_entries(self, tmp_path):
        run_dir = self._iris_store(tmp_path)
        surface = _attack_surface()
        enrich_attack_surface_with_taint(
            surface, FakeServer(), _checklist(), iris_dir=run_dir,
        )
        n_sources = len(surface["sources"])
        n_sinks = len(surface["sinks"])
        enrich_attack_surface_with_taint(
            surface, FakeServer(), _checklist(), iris_dir=run_dir,
        )
        assert len(surface["sources"]) == n_sources
        assert len(surface["sinks"]) == n_sinks

    def test_without_iris_dir_unchanged(self):
        surface = _attack_surface()
        enrich_attack_surface_with_taint(surface, FakeServer(), _checklist())
        assert surface["taint_summary"]["iris_sources_loaded"] == 0
        assert all(
            s.get("source_provenance") != "iris" for s in surface["sources"]
        )



def _run_taint_enrichment_memory_proof():
    """Run the fake-server enumeration proof without consuming a caller trace."""
    from pathlib import Path
    import subprocess
    import sys
    from tempfile import TemporaryDirectory

    from core.testing.standalone_cli import standalone_cli_env

    root = Path(__file__).resolve().parents[3]
    script = """\
import sys
import tracemalloc
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from pytest import MonkeyPatch
from core.testing.state_isolation import pin_user_state_dirs
from core.orchestration.tests.test_validate_joern import TestBoundedMaterialisation
assert not tracemalloc.is_tracing()
owned = Path(sys.argv[2])
assert owned.is_dir()
with MonkeyPatch.context() as patch:
    pin_user_state_dirs(patch, owned / "memory-child-state")
    TestBoundedMaterialisation().test_cap_bounds_materialisation_memory()
assert not tracemalloc.is_tracing()
print("taint-enrichment-memory-proof-ok")
"""
    with TemporaryDirectory(prefix="taint-enrichment-memory-") as owned:
        with standalone_cli_env() as env:
            result = _run_memory_process(
                [sys.executable, "-I", "-c", script, str(root), owned],
                timeout=30, env=env, cwd=root,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "taint-enrichment-memory-proof-ok", result.stdout


class TestBoundedMaterialisation:
    """The cap bounds ENUMERATION cost, not just downstream use.

    Same shape as the context-map enricher: the surface sections are
    LLM-authored, so a dense n-per-section surface must cost O(cap)
    tuples, never the O(n^2) cross product.
    """

    @staticmethod
    def _dense_surface(n):
        return {
            "sources": [
                {"type": "iris", "source_provenance": "iris",
                 "function": f"src_{i}"} for i in range(n)
            ],
            "sinks": [
                {"type": "buffer_write",
                 "location": f"entry.c:{i} — sink_call_{i}(buf)"}
                for i in range(n)
            ],
            "trust_boundaries": [],
        }

    def test_cap_bounds_materialisation_memory(self):
        import tracemalloc

        if tracemalloc.is_tracing():
            _run_taint_enrichment_memory_proof()
            return

        surface = self._dense_surface(1000)
        srv = FakeServer()
        try:
            tracemalloc.start()
            enrich_attack_surface_with_taint(surface, srv, None, max_pairs=500)
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert len(srv.exists_queries) <= 500
        assert surface["taint_summary"]["pairs_dropped_over_cap"] == (
            1000 * 1000 - 500)
        # Full-product materialisation of this fixture peaks in the
        # hundred-MB range; bounded enumeration stays well under 32MB.
        assert peak < 32 * 1024 * 1024, f"peak {peak/1e6:.1f}MB"


class TestSameFile:
    """_same_file is a real identity check, never a suffix heuristic."""

    def test_equal_strings_match(self):
        from core.orchestration.validate_joern import _same_file
        assert _same_file("src/a/util.c", "src/a/util.c")

    def test_shared_tail_component_is_not_same(self):
        # The old endswith("/" + b) arm equated these — attribution
        # then landed on the wrong file.
        from core.orchestration.validate_joern import _same_file
        assert not _same_file("vendor/evil/util.c", "util.c")
        assert not _same_file("util.c", "vendor/evil/util.c")

    def test_symlink_resolves_to_same_identity(self, tmp_path):
        from core.orchestration.validate_joern import _same_file
        real = tmp_path / "real.c"
        real.write_text("int x;")
        link = tmp_path / "alias.c"
        link.symlink_to(real)
        assert _same_file(str(real), str(link))

    def test_relative_spelling_variants_match(self, tmp_path, monkeypatch):
        from core.orchestration.validate_joern import _same_file
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "b.c").write_text("int x;")
        monkeypatch.chdir(tmp_path)
        assert _same_file("./a/b.c", "a/b.c")

    def test_resolution_error_fails_toward_not_same(self):
        from core.orchestration.validate_joern import _same_file
        assert not _same_file("a\x00b.c", "x/a\x00b.c")


def _slice_doc():
    return {
        "$type": "DataFlowSlice",
        "nodes": [
            {"id": 3, "label": "CALL", "code": "memcpy(out, buf, n)",
             "name": "memcpy", "lineNumber": 9, "parentFile": "a.c",
             "parentMethod": "parse_alpha"},
            {"id": 1, "label": "METHOD_PARAMETER_IN", "code": "char *buf",
             "name": "buf", "lineNumber": 4, "parentFile": "a.c",
             "parentMethod": "parse_alpha"},
            {"id": 7, "label": "CALL", "code": "free(p)", "name": "free",
             "lineNumber": 30, "parentFile": "a.c",
             "parentMethod": "other_fn"},
        ],
        "edges": [
            {"src": 1, "dst": 3, "label": "REACHING_DEF"},
            {"src": 3, "dst": 7, "label": "REACHING_DEF"},
        ],
    }


class TestAttachSliceEvidence:
    def test_missing_document_is_no_verdict(self):
        finding = {"function": "parse_alpha"}
        ev = attach_slice_evidence(finding, None)
        assert ev["available"] is None
        assert "skipped" in ev
        # Tri-state discipline: degraded is null, NEVER False.
        assert ev["available"] is not False
        assert finding["joern_slice_evidence"] is ev

    def test_unresolvable_function_is_no_verdict(self):
        ev = attach_slice_evidence({"function": "a b;"}, _slice_doc())
        assert ev["available"] is None
        assert "a b;" in ev["skipped"]
        assert attach_slice_evidence({}, _slice_doc())["available"] is None

    def test_nodes_filtered_to_function_and_line_sorted(self):
        finding = {"function": "parse_alpha"}
        ev = attach_slice_evidence(finding, _slice_doc())
        assert ev["available"] is True
        assert ev["node_count"] == 2
        assert [n["id"] for n in ev["nodes"]] == [1, 3]
        assert [n["line"] for n in ev["nodes"]] == [4, 9]
        # Only edges among the selected nodes survive — the edge into
        # other_fn's node must not leak another function's context.
        assert ev["edges"] == [{"src": 1, "dst": 3, "label": "REACHING_DEF"}]
        assert finding["joern_slice_evidence"] is ev

    def test_cap_sets_truncated_and_keeps_count(self):
        doc = _slice_doc()
        ev = attach_slice_evidence({"function": "parse_alpha"}, doc,
                                   max_nodes=1)
        assert ev["truncated"] is True
        assert ev["node_count"] == 2
        assert len(ev["nodes"]) == 1
        assert ev["nodes"][0]["id"] == 1

    def test_zero_match_is_absence_of_hints_not_a_verdict(self):
        ev = attach_slice_evidence({"function": "not_in_slice"}, _slice_doc())
        assert ev["available"] is True
        assert ev["node_count"] == 0
        assert ev["nodes"] == [] and ev["edges"] == []

    def test_target_derived_code_is_bounded(self):
        doc = _slice_doc()
        doc["nodes"][0]["code"] = "A" * 5000
        ev = attach_slice_evidence({"function": "parse_alpha"}, doc)
        assert max(len(n["code"]) for n in ev["nodes"]) <= 200

    def test_malformed_entries_skipped(self):
        doc = {"$type": "DataFlowSlice",
               "nodes": ["junk", {"parentMethod": "f", "id": 2,
                                  "lineNumber": None, "code": None}],
               "edges": ["junk", {"src": 2, "dst": 99}]}
        ev = attach_slice_evidence({"function": "f"}, doc)
        assert ev["available"] is True
        assert ev["node_count"] == 1
        assert ev["nodes"][0]["code"] == ""
        assert ev["edges"] == []

    def test_idless_nodes_fabricate_no_edges(self):
        # Nodes without an id must anchor no edges: id-less membership
        # against None once let {"src": null, "dst": null} edges (and
        # edges with absent endpoints) through as def-use evidence that
        # never existed.
        doc = {"$type": "DataFlowSlice",
               "nodes": [{"parentMethod": "f", "lineNumber": 1},
                         {"parentMethod": "f", "lineNumber": 2}],
               "edges": [{"label": "REACHING_DEF"},
                         {"src": None, "dst": None,
                          "label": "REACHING_DEF"}]}
        ev = attach_slice_evidence({"function": "f"}, doc)
        assert ev["available"] is True
        assert ev["node_count"] == 2
        assert all(n["id"] is None for n in ev["nodes"])
        assert ev["edges"] == []

    def test_unhashable_node_id_never_raises(self):
        doc = {"$type": "DataFlowSlice",
               "nodes": [{"parentMethod": "f", "id": ["not", "hashable"],
                          "lineNumber": 1},
                         {"parentMethod": "f", "id": {"nor": "this"},
                          "lineNumber": 2}],
               "edges": [{"src": ["not", "hashable"],
                          "dst": {"nor": "this"}}]}
        ev = attach_slice_evidence({"function": "f"}, doc)
        assert ev["available"] is True
        assert all(n["id"] is None for n in ev["nodes"])
        assert ev["edges"] == []

    def test_all_mirrored_fields_bounded(self):
        # Every mirrored string is attacker-influenced slice text —
        # the code cap alone once left name/file/label (and string
        # ids) copied verbatim.
        doc = {"$type": "DataFlowSlice",
               "nodes": [{"parentMethod": "f", "id": "i" * 5000,
                          "name": "n" * 5000, "parentFile": "p" * 5000,
                          "label": "l" * 5000, "code": "c" * 5000,
                          "lineNumber": 1}],
               "edges": []}
        ev = attach_slice_evidence({"function": "f"}, doc)
        node = ev["nodes"][0]
        assert len(node["id"]) <= 64
        assert len(node["name"]) <= 120
        assert len(node["file"]) <= 500
        assert len(node["label"]) <= 40
        assert len(node["code"]) <= 200

    def test_non_integer_line_coerced_to_zero(self):
        doc = {"$type": "DataFlowSlice",
               "nodes": [{"parentMethod": "f", "id": 1,
                          "lineNumber": {"evil": True}},
                         {"parentMethod": "f", "id": 2,
                          "lineNumber": True}],
               "edges": []}
        ev = attach_slice_evidence({"function": "f"}, doc)
        assert [n["line"] for n in ev["nodes"]] == [0, 0]

    def test_edge_flood_capped(self):
        from core.orchestration.validate_joern import MAX_SLICE_EDGES
        doc = {"$type": "DataFlowSlice",
               "nodes": [{"parentMethod": "f", "id": 1, "lineNumber": 1},
                         {"parentMethod": "f", "id": 2, "lineNumber": 2}],
               "edges": [{"src": 1, "dst": 2, "label": "REACHING_DEF"}
                         for _ in range(MAX_SLICE_EDGES + 100)]}
        ev = attach_slice_evidence({"function": "f"}, doc)
        assert len(ev["edges"]) == MAX_SLICE_EDGES
        assert ev["truncated"] is True
