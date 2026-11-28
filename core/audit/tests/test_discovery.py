"""Tests for the cross-scope discovery engine."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import pytest

_REPO_ROOT = str(Path(__file__).resolve().parents[3])

from core.audit.discovery import (
    _GUARD_TYPES,
    _HINT_MULTI_THREADED,
    _HINT_SINGLE_THREADED,
    HandlerSite,
    SeamBundle,
    SideEffectSite,
    StateMachineBundle,
    SweepTarget,
    WorkflowBundle,
    _build_forward_index,
    _build_func_index,
    _build_sm_prompt,
    _detect_side_effects,
    _extract_call_site_snippet,
    _extract_cross_file_seams,
    _filter_grounded_findings,
    _normalise_confidence,
    _normalise_guard_type,
    _parse_assumptions,
    _parse_discovery_findings,
    _parse_findings,
    _parse_sm_findings,
    _render_workflow_annotation,
    _score_field,
    _score_seam,
    _score_sweep_target,
    _score_workflow,
    _source_identifiers,
    _walk_forward_callees,
    build_seam_bundles,
    build_state_machine_bundles,
    build_sweep_targets,
    build_workflow_bundles,
    detect_single_threaded,
    run_assumption_mining,
    run_contract_discovery,
    run_state_machine_discovery,
    run_workflow_discovery,
    write_discovery_weaknesses,
)
from core.testing.standalone_cli import run_standalone_cli

# ── fixtures ────────────────────────────────────────────────────────

def _checklist(*file_specs: tuple[str, list[dict], list[dict]]) -> dict:
    """Build a minimal checklist.

    Each file_spec is (path, items, calls) where items are
    [{name, line_start, line_end}] and calls are
    [{line, chain, caller}].
    """
    files = []
    for path, items, calls in file_specs:
        full_items = []
        for it in items:
            entry = {
                "name": it["name"],
                "line_start": it.get("line_start", 1),
                "line_end": it.get("line_end", 50),
            }
            sig = it.get("signature", f"void {it['name']}()")
            if sig is not None:
                entry["signature"] = sig
            full_items.append(entry)
        files.append({
            "path": path,
            "items": full_items,
            "call_graph": {"calls": calls},
        })
    return {"files": files}


def _simple_checklist() -> dict:
    """Two-file checklist with one cross-file seam."""
    return _checklist(
        (
            "src/main.c",
            [{"name": "handle_request", "line_start": 10, "line_end": 60}],
            [{"line": 30, "chain": ["parse_input"], "caller": "handle_request"}],
        ),
        (
            "src/parse.c",
            [{"name": "parse_input", "line_start": 5, "line_end": 40}],
            [],
        ),
    )


def _multi_seam_checklist() -> dict:
    """Three files with multiple cross-file seams for priority testing."""
    return _checklist(
        (
            "src/main.c",
            [
                {"name": "handle_request", "line_start": 10, "line_end": 60},
                {"name": "dispatch", "line_start": 70, "line_end": 100},
            ],
            [
                {"line": 30, "chain": ["parse_input"], "caller": "handle_request"},
                {"line": 35, "chain": ["validate"], "caller": "handle_request"},
                {"line": 80, "chain": ["parse_input"], "caller": "dispatch"},
            ],
        ),
        (
            "src/parse.c",
            [{"name": "parse_input", "line_start": 5, "line_end": 40}],
            [{"line": 20, "chain": ["validate"], "caller": "parse_input"}],
        ),
        (
            "lib/validate.c",
            [{"name": "validate", "line_start": 1, "line_end": 30}],
            [],
        ),
    )


# ── seam extraction ─────────────────────────────────────────────────

class TestExtractCrossFileSeams:
    def test_basic_cross_file(self):
        cl = _simple_checklist()
        seams = _extract_cross_file_seams(cl)
        assert seams == {
            ("src/main.c:handle_request", "src/parse.c:parse_input"),
        }

    def test_same_file_excluded(self):
        cl = _checklist(
            (
                "src/main.c",
                [
                    {"name": "foo", "line_start": 1, "line_end": 10},
                    {"name": "bar", "line_start": 15, "line_end": 30},
                ],
                [{"line": 5, "chain": ["bar"], "caller": "foo"}],
            ),
        )
        seams = _extract_cross_file_seams(cl)
        assert seams == set()

    def test_external_excluded(self):
        cl = _checklist(
            (
                "src/main.c",
                [{"name": "foo", "line_start": 1, "line_end": 10}],
                [{"line": 5, "chain": ["strlen"], "caller": "foo"}],
            ),
        )
        seams = _extract_cross_file_seams(cl)
        assert seams == set()

    def test_multiple_seams(self):
        cl = _multi_seam_checklist()
        seams = _extract_cross_file_seams(cl)
        expected = {
            ("src/main.c:handle_request", "src/parse.c:parse_input"),
            ("src/main.c:dispatch", "src/parse.c:parse_input"),
            ("src/main.c:handle_request", "lib/validate.c:validate"),
            ("src/parse.c:parse_input", "lib/validate.c:validate"),
        }
        assert seams == expected


# ── func index ──────────────────────────────────────────────────────

class TestBuildFuncIndex:
    def test_basic(self):
        cl = _simple_checklist()
        idx = _build_func_index(cl)
        assert "src/main.c:handle_request" in idx
        assert "src/parse.c:parse_input" in idx
        assert idx["src/parse.c:parse_input"]["line_start"] == 5


class TestBuildDefinedFuncs:
    def test_false_extraction_filtered(self):
        """Items without a signature are dropped when the same name has
        a real definition (with signature) in another file."""
        from core.audit.discovery import _build_defined_funcs

        cl = _checklist(
            (
                "src/caller.c",
                [{"name": "target_fn", "line_start": 50, "line_end": 70,
                  "signature": None}],
                [],
            ),
            (
                "src/real.c",
                [{"name": "target_fn", "line_start": 1, "line_end": 20,
                  "signature": "int target_fn(char *buf)"}],
                [],
            ),
        )
        defined = _build_defined_funcs(cl)
        assert defined["target_fn"] == {"src/real.c"}

    def test_no_signature_unique_name_kept(self):
        """Items without a signature are kept when the name is unique."""
        from core.audit.discovery import _build_defined_funcs

        cl = _checklist(
            (
                "src/main.c",
                [{"name": "unique_fn", "line_start": 1, "line_end": 20,
                  "signature": None}],
                [],
            ),
        )
        defined = _build_defined_funcs(cl)
        assert defined["unique_fn"] == {"src/main.c"}

    def test_all_nosig_duplicates_kept(self):
        """When ALL instances of a name lack a signature, all are kept."""
        from core.audit.discovery import _build_defined_funcs

        cl = _checklist(
            (
                "src/a.c",
                [{"name": "common", "line_start": 1, "line_end": 20,
                  "signature": None}],
                [],
            ),
            (
                "src/b.c",
                [{"name": "common", "line_start": 1, "line_end": 20,
                  "signature": None}],
                [],
            ),
        )
        defined = _build_defined_funcs(cl)
        assert defined["common"] == {"src/a.c", "src/b.c"}


# ── seam scoring ────────────────────────────────────────────────────

class TestScoreSeam:
    def test_sink_score(self):
        from collections import Counter
        score, reason = _score_seam(
            "src/main.c:handle_request",
            "src/parse.c:parse_input",
            sinks={"src/parse.c:parse_input"},
            entry_reachable=set(),
            weakness_fids=set(),
            fan_in=Counter(),
        )
        assert score >= 3
        assert "sink/entry-reachable" in reason

    def test_weakness_score(self):
        from collections import Counter
        score, _ = _score_seam(
            "src/main.c:handle_request",
            "src/parse.c:parse_input",
            sinks=set(),
            entry_reachable=set(),
            weakness_fids={"src/parse.c:parse_input"},
            fan_in=Counter(),
        )
        assert score >= 2

    def test_fan_in_score(self):
        from collections import Counter
        score, reason = _score_seam(
            "src/main.c:handle_request",
            "src/parse.c:parse_input",
            sinks=set(),
            entry_reachable=set(),
            weakness_fids=set(),
            fan_in=Counter({"src/parse.c:parse_input": 7}),
        )
        assert score >= 1
        assert "fan-in" in reason

    def test_cross_directory_score(self):
        from collections import Counter
        score, reason = _score_seam(
            "src/main.c:handle_request",
            "lib/validate.c:validate",
            sinks=set(),
            entry_reachable=set(),
            weakness_fids=set(),
            fan_in=Counter(),
        )
        assert score >= 1
        assert "cross-directory" in reason

    def test_input_handler_name(self):
        from collections import Counter
        score, reason = _score_seam(
            "src/main.c:caller",
            "src/net.c:parse_request_buffer",
            sinks=set(),
            entry_reachable=set(),
            weakness_fids=set(),
            fan_in=Counter(),
        )
        assert score >= 2
        assert "input-handler-name" in reason

    def test_additive_scoring(self):
        from collections import Counter
        score, _ = _score_seam(
            "src/main.c:caller",
            "lib/parse.c:recv_packet_data",
            sinks={"lib/parse.c:recv_packet_data"},
            entry_reachable=set(),
            weakness_fids={"lib/parse.c:recv_packet_data"},
            fan_in=Counter({"lib/parse.c:recv_packet_data": 10}),
        )
        # sink(3) + weakness(2) + fan-in(1) + cross-dir(1) + input-name(2) = 9
        assert score >= 9


# ── parse findings ──────────────────────────────────────────────────

class TestParseFindings:
    def _bundle(self) -> SeamBundle:
        return SeamBundle(
            caller_fid="src/main.c:handle_request",
            callee_fid="src/parse.c:parse_input",
            caller_source="void handle_request() {}",
            callee_source="int parse_input() {}",
            call_site_snippet="parse_input(buf);",
            annotation="",
            priority_score=5.0,
            priority_reason="test",
        )

    def test_valid_json(self):
        raw = json.dumps({
            "findings": [{
                "guard_type": "bounds",
                "assumed_property": "length <= 256",
                "mechanism": "buffer overflow via unbounded copy",
                "cwe_class": "CWE-120",
                "standalone": False,
            }]
        })
        result = _parse_findings(raw, self._bundle())
        assert len(result.weaknesses) == 1
        w = result.weaknesses[0]
        assert w["guard_type"] == "bounds"
        assert w["property"] == "length <= 256"
        assert w["source"] == "contract_perspective"
        assert w["guarded_by"] == ["src/main.c:handle_request"]

    def test_standalone_finding(self):
        raw = json.dumps({
            "findings": [{
                "guard_type": "validation",
                "assumed_property": "input is validated",
                "mechanism": "missing validation",
                "cwe_class": "CWE-20",
                "standalone": True,
            }]
        })
        result = _parse_findings(raw, self._bundle())
        assert len(result.weaknesses) == 1
        assert result.weaknesses[0]["guarded_by"] == []

    def test_empty_findings(self):
        raw = json.dumps({"findings": []})
        result = _parse_findings(raw, self._bundle())
        assert result.weaknesses == []
        assert result.hypotheses == []

    def test_non_str_fields_skip_finding_not_phase(self):
        # LLM output may carry any JSON type in any field; a malformed
        # finding is skipped/coerced, and the well-formed sibling in the
        # same response still lands — never an exception.
        raw = json.dumps({
            "findings": [
                {
                    "guard_type": {"nested": "dict"},
                    "assumed_property": "x",
                    "mechanism": "y",
                },
                {
                    "guard_type": "bounds",
                    "assumed_property": "ok",
                    "mechanism": "z",
                    "confidence": ["high"],
                    "cwe_class": {"id": "CWE-120"},
                    "standalone": True,
                },
            ]
        })
        result = _parse_findings(raw, self._bundle())
        assert len(result.weaknesses) == 1
        w = result.weaknesses[0]
        assert w["guard_type"] == "bounds"
        assert w["confidence"] == "medium"
        assert w["cwe_class"] is None

    def test_invalid_json(self):
        result = _parse_findings("not json", self._bundle())
        assert result.weaknesses == []

    @pytest.mark.parametrize("raw", [
        '[{"findings": []}]',
        '"no findings"',
        "null",
        "42",
    ])
    def test_non_object_json_is_response_failure(self, raw: str):
        # Valid JSON with a non-object top level must be treated as this
        # response's parse failure, never an exception that escapes to
        # the phase-wide handler and discards accumulated results.
        result = _parse_findings(raw, self._bundle())
        assert result.weaknesses == []
        assert result.hypotheses == []

    def test_markdown_fenced_json(self):
        raw = '```json\n{"findings": [{"guard_type": "bounds", "assumed_property": "x", "mechanism": "y", "cwe_class": null, "standalone": false}]}\n```'
        result = _parse_findings(raw, self._bundle())
        assert len(result.weaknesses) == 1

    def test_fenced_json_with_preamble(self):
        raw = (
            "Here is the analysis:\n"
            "```json\n"
            '{"findings": [{"guard_type": "bounds", '
            '"assumed_property": "x", "mechanism": "y", '
            '"cwe_class": null, "standalone": false}]}\n'
            "```\n"
            "This is critical."
        )
        result = _parse_findings(raw, self._bundle())
        assert len(result.weaknesses) == 1

    def test_fenced_json_no_trailing_newline(self):
        raw = (
            '```json\n'
            '{"findings": [{"guard_type": "bounds", '
            '"assumed_property": "x", "mechanism": "y", '
            '"cwe_class": null, "standalone": false}]}```'
        )
        result = _parse_findings(raw, self._bundle())
        assert len(result.weaknesses) == 1

    def test_hypothesis_generation(self):
        raw = json.dumps({
            "findings": [{
                "guard_type": "null_safety",
                "assumed_property": "return value is non-null",
                "mechanism": "null dereference on error path",
                "cwe_class": "CWE-476",
                "standalone": False,
            }]
        })
        result = _parse_findings(raw, self._bundle())
        assert len(result.hypotheses) == 1
        h = result.hypotheses[0]
        assert h["source"] == "contract_perspective"
        assert "null_safety" in h["text"]
        assert h["caller"] == "src/main.c:handle_request"
        assert h["callee"] == "src/parse.c:parse_input"


# ── build_seam_bundles ──────────────────────────────────────────────

class TestBuildSeamBundles:
    def test_basic_bundle_creation(self, tmp_path: Path):
        cl = _simple_checklist()
        src_main = tmp_path / "src" / "main.c"
        src_main.parent.mkdir(parents=True, exist_ok=True)
        src_main.write_text(
            "\n".join(
                [f"// line {i}" for i in range(1, 10)]
                + ["void handle_request(char *buf) {"]
                + [f"    // body line {i}" for i in range(11, 30)]
                + ["    parse_input(buf);"]
                + [f"    // body line {i}" for i in range(31, 60)]
                + ["}"]
            )
        )
        src_parse = tmp_path / "src" / "parse.c"
        src_parse.write_text(
            "\n".join(
                [f"// line {i}" for i in range(1, 5)]
                + ["int parse_input(char *buf) {"]
                + [f"    // body line {i}" for i in range(6, 40)]
                + ["}"]
            )
        )

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path,
        )
        assert len(bundles) == 1
        b = bundles[0]
        assert b.caller_fid == "src/main.c:handle_request"
        assert b.callee_fid == "src/parse.c:parse_input"
        assert "parse_input" in b.callee_source
        assert b.priority_score >= 0

    def test_max_seams_cap(self, tmp_path: Path):
        # Build a checklist with many seams
        items_a = [
            {"name": f"caller_{i}", "line_start": i * 10, "line_end": i * 10 + 5}
            for i in range(20)
        ]
        calls_a = [
            {"line": i * 10 + 3, "chain": ["target"], "caller": f"caller_{i}"}
            for i in range(20)
        ]
        cl = _checklist(
            ("src/a.c", items_a, calls_a),
            ("src/b.c", [{"name": "target", "line_start": 1, "line_end": 10}], []),
        )

        # Write source files
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "a.c").write_text(
            "\n".join(f"void caller_{i}() {{ target(); }}" for i in range(20))
            + "\n"
        )
        (tmp_path / "src" / "b.c").write_text("void target() {}\n")

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path, max_seams=5,
        )
        assert len(bundles) <= 5

    def test_no_seams_returns_empty(self, tmp_path: Path):
        cl = _checklist(
            ("src/main.c", [{"name": "foo"}], []),
        )
        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path,
        )
        assert bundles == []

    def test_priority_ordering(self, tmp_path: Path):
        cl = _multi_seam_checklist()

        # Write source files with enough lines to match checklist ranges
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "lib").mkdir(parents=True, exist_ok=True)
        main_lines = [""] * 110
        main_lines[9] = "void handle_request(char *buf) {"
        main_lines[29] = "    parse_input(buf);"
        main_lines[34] = "    validate(buf);"
        main_lines[59] = "}"
        main_lines[69] = "void dispatch(char *buf) {"
        main_lines[79] = "    parse_input(buf);"
        main_lines[99] = "}"
        (tmp_path / "src" / "main.c").write_text("\n".join(main_lines) + "\n")
        parse_lines = [""] * 50
        parse_lines[4] = "int parse_input(char *buf) {"
        parse_lines[19] = "    validate(buf);"
        parse_lines[39] = "}"
        (tmp_path / "src" / "parse.c").write_text("\n".join(parse_lines) + "\n")
        val_lines = [""] * 35
        val_lines[0] = "int validate(char *x) {"
        val_lines[29] = "}"
        (tmp_path / "lib" / "validate.c").write_text("\n".join(val_lines) + "\n")

        bundles = build_seam_bundles(
            cl, None, set(),
            target_path=tmp_path,
            weakness_fids={"src/parse.c:parse_input"},
        )
        assert len(bundles) >= 1
        # parse_input has weakness + fan-in >= 2, should score higher
        fids = [(b.caller_fid, b.callee_fid) for b in bundles]
        parse_seams = [f for f in fids if "parse_input" in f[1]]
        assert len(parse_seams) >= 1


# ── run_contract_discovery ──────────────────────────────────────────

class TestRunContractDiscovery:
    def _bundle(self) -> SeamBundle:
        return SeamBundle(
            caller_fid="src/main.c:handle_request",
            callee_fid="src/parse.c:parse_input",
            caller_source="void handle_request() { parse_input(buf); }",
            callee_source="int parse_input(char *buf) { strcpy(dest, buf); }",
            call_site_snippet="parse_input(buf);",
            annotation="## Contract analysis",
            priority_score=5.0,
            priority_reason="test",
        )

    def test_basic_discovery(self):
        response = json.dumps({
            "findings": [{
                "guard_type": "bounds",
                "assumed_property": "buf fits in dest",
                "mechanism": "unbounded strcpy",
                "cwe_class": "CWE-120",
                "standalone": False,
            }]
        })

        def review_fn(system: str, prompt: str) -> tuple[str, float]:
            return response, 0.01

        results = run_contract_discovery(
            [self._bundle()], review_fn=review_fn, max_cost_usd=1.0,
        )
        assert len(results) == 1
        assert len(results[0].weaknesses) == 1
        assert results[0].cost_usd == 0.01

    def test_cost_cap(self):
        call_count = 0

        def review_fn(system: str, prompt: str) -> tuple[str, float]:
            nonlocal call_count
            call_count += 1
            return '{"findings": []}', 2.0

        bundles = [self._bundle(), self._bundle(), self._bundle()]
        run_contract_discovery(
            bundles, review_fn=review_fn, max_cost_usd=3.0,
        )
        # Should stop after 2 calls (cost 4.0 >= 3.0 after second)
        assert call_count <= 2

    def test_llm_error_skipped(self):
        def review_fn(system: str, prompt: str) -> tuple[str, float]:
            raise RuntimeError("LLM down")

        results = run_contract_discovery(
            [self._bundle()], review_fn=review_fn, max_cost_usd=1.0,
        )
        assert results == []

    def test_budget_exhaustion_breaks(self):
        call_count = 0

        def review_fn(system: str, prompt: str) -> tuple[str, float]:
            nonlocal call_count
            call_count += 1
            raise RuntimeError("budget exceeded")

        bundles = [self._bundle() for _ in range(5)]
        run_contract_discovery(
            bundles, review_fn=review_fn, max_cost_usd=10.0,
        )
        assert call_count == 1


# ── weakness record compatibility ───────────────────────────────────

class TestWeaknessRecordCompatibility:
    def test_discovery_weakness_creates_valid_record(self):
        try:
            from core.audit.composition import WeaknessRecord
        except ImportError:
            import pytest
            pytest.skip("composition module not available on this branch")

        weakness = {
            "property": "length <= 256",
            "guard_type": "bounds",
            "mechanism": "CWE-120 buffer overflow",
            "cwe_class": "CWE-120",
            "source": "contract_perspective",
            "guarded_by": ["src/main.c:handle_request"],
        }
        record = WeaknessRecord(
            function="parse_input",
            file="src/parse.c",
            guard_type=weakness["guard_type"],
            assumed_property=weakness["property"],
            mechanism=weakness["mechanism"],
            guarded_by=tuple(weakness["guarded_by"]),
            cwe_class=weakness["cwe_class"],
            source=weakness["source"],
        )
        assert record.guard_type == "bounds"
        assert record.source == "contract_perspective"
        assert record.fid == "src/parse.c:parse_input"


# ── journal round-trip ──────────────────────────────────────────────

class TestJournalRoundTrip:
    def test_write_and_read_back(self, tmp_path: Path):
        weaknesses = [{
            "property": "length <= 256",
            "guard_type": "bounds",
            "mechanism": "unbounded copy",
            "cwe_class": "CWE-120",
            "source": "contract_perspective",
            "guarded_by": [],
        }]
        write_discovery_weaknesses(
            tmp_path,
            "src/parse.c:parse_input",
            weaknesses,
            run_id="test-run",
        )

        from core.coverage.journal import load_entries
        entries = load_entries(tmp_path)
        assert len(entries) >= 1
        entry = entries[-1]
        assert entry.file == "src/parse.c"
        assert entry.function == "parse_input"
        assert entry.verdict == "weakness"
        assert entry.weaknesses is not None
        assert len(entry.weaknesses) == 1
        assert entry.weaknesses[0]["guard_type"] == "bounds"

    def test_composition_reads_discovery_weaknesses(self, tmp_path: Path):
        try:
            from core.audit.composition import build_weakness_inventory
        except ImportError:
            import pytest
            pytest.skip("composition module not available on this branch")

        weaknesses = [{
            "property": "return value is non-null",
            "guard_type": "null_safety",
            "mechanism": "null dereference",
            "cwe_class": "CWE-476",
            "source": "contract_perspective",
            "guarded_by": [],
        }]
        write_discovery_weaknesses(
            tmp_path,
            "src/parse.c:parse_input",
            weaknesses,
            run_id="test-run",
        )

        inventory = build_weakness_inventory(tmp_path)
        assert len(inventory) == 1
        w = inventory[0]
        assert w.guard_type == "null_safety"
        assert w.source == "contract_perspective"
        assert w.function == "parse_input"
        assert w.file == "src/parse.c"

    def test_empty_weaknesses_no_write(self, tmp_path: Path):
        write_discovery_weaknesses(
            tmp_path,
            "src/parse.c:parse_input",
            [],
            run_id="test-run",
        )
        journal_files = list(tmp_path.glob("review-journal*"))
        assert journal_files == []


# ── callee body-size filter ────────────────────────────────────────

class TestCalleeSignatureRequired:
    def test_callee_without_signature_excluded(self, tmp_path: Path):
        """Callees lacking a parsed signature are excluded — they are
        likely false extractions (macro calls mistaken for definitions)."""
        cl = _checklist(
            (
                "src/main.c",
                [{"name": "caller", "line_start": 1, "line_end": 30}],
                [{"line": 15, "chain": ["macro_fn"], "caller": "caller"}],
            ),
            (
                "src/util.c",
                [{"name": "macro_fn", "line_start": 1, "line_end": 20,
                  "signature": None}],
                [],
            ),
        )
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "main.c").write_text(
            "\n".join(f"line {i}" for i in range(35)),
        )
        (tmp_path / "src" / "util.c").write_text(
            "\n".join(f"line {i}" for i in range(25)),
        )

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path,
        )
        assert bundles == []


class TestCalleeBodySizeFilter:
    def test_tiny_callee_excluded(self, tmp_path: Path):
        """Callees with < MIN_CALLEE_LINES body are excluded."""
        cl = _checklist(
            (
                "src/main.c",
                [{"name": "caller", "line_start": 1, "line_end": 30}],
                [{"line": 15, "chain": ["tiny"], "caller": "caller"}],
            ),
            (
                "src/util.c",
                [{"name": "tiny", "line_start": 1, "line_end": 3}],
                [],
            ),
        )
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "main.c").write_text(
            "\n".join(f"line {i}" for i in range(35)),
        )
        (tmp_path / "src" / "util.c").write_text("int tiny() { return 0; }\n")

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path,
        )
        assert bundles == []

    def test_adequate_callee_included(self, tmp_path: Path):
        """Callees at or above MIN_CALLEE_LINES are included."""
        from core.audit.discovery import MIN_CALLEE_LINES

        cl = _checklist(
            (
                "src/main.c",
                [{"name": "caller", "line_start": 1, "line_end": 30}],
                [{"line": 15, "chain": ["big"], "caller": "caller"}],
            ),
            (
                "src/big.c",
                [{"name": "big", "line_start": 1,
                  "line_end": 1 + MIN_CALLEE_LINES}],
                [],
            ),
        )
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "main.c").write_text(
            "\n".join(f"line {i}" for i in range(35)),
        )
        (tmp_path / "src" / "big.c").write_text(
            "\n".join(f"line {i}" for i in range(MIN_CALLEE_LINES + 5)),
        )

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path,
        )
        assert len(bundles) == 1


# ── two-pass callee diversity ──────────────────────────────────────

class TestTwoPassDiversity:
    def test_one_caller_per_callee_first(self, tmp_path: Path):
        """First pass picks one caller per unique callee."""
        # 3 callers in a.c all call the same callee in b.c
        # plus 1 caller calling a different callee in c.c
        cl = _checklist(
            (
                "src/a.c",
                [
                    {"name": "c1", "line_start": 1, "line_end": 20},
                    {"name": "c2", "line_start": 25, "line_end": 44},
                    {"name": "c3", "line_start": 50, "line_end": 69},
                ],
                [
                    {"line": 10, "chain": ["target"], "caller": "c1"},
                    {"line": 35, "chain": ["target"], "caller": "c2"},
                    {"line": 60, "chain": ["target"], "caller": "c3"},
                    {"line": 12, "chain": ["other_fn"], "caller": "c1"},
                ],
            ),
            (
                "src/b.c",
                [{"name": "target", "line_start": 1, "line_end": 20}],
                [],
            ),
            (
                "src/c.c",
                [{"name": "other_fn", "line_start": 1, "line_end": 20}],
                [],
            ),
        )
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "a.c").write_text(
            "\n".join(f"line {i}" for i in range(75)),
        )
        (tmp_path / "src" / "b.c").write_text(
            "\n".join(f"line {i}" for i in range(25)),
        )
        (tmp_path / "src" / "c.c").write_text(
            "\n".join(f"line {i}" for i in range(25)),
        )

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path, max_seams=2,
        )
        callee_fids = [b.callee_fid for b in bundles]
        # With max_seams=2 and first-pass diversity, we should get
        # one bundle for each unique callee (target + other_fn)
        assert len(set(callee_fids)) == 2

    def test_second_pass_fills_duplicates(self, tmp_path: Path):
        """Second pass fills remaining slots with duplicate callees."""
        cl = _checklist(
            (
                "src/a.c",
                [
                    {"name": "c1", "line_start": 1, "line_end": 20},
                    {"name": "c2", "line_start": 25, "line_end": 44},
                ],
                [
                    {"line": 10, "chain": ["target"], "caller": "c1"},
                    {"line": 35, "chain": ["target"], "caller": "c2"},
                ],
            ),
            (
                "src/b.c",
                [{"name": "target", "line_start": 1, "line_end": 20}],
                [],
            ),
        )
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "a.c").write_text(
            "\n".join(f"line {i}" for i in range(50)),
        )
        (tmp_path / "src" / "b.c").write_text(
            "\n".join(f"line {i}" for i in range(25)),
        )

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path, max_seams=10,
        )
        # First pass picks 1 (one per callee), second pass picks 1 more
        assert len(bundles) == 2
        assert all(b.callee_fid == "src/b.c:target" for b in bundles)


# ── call-site snippet ──────────────────────────────────────────────

class TestCallSiteSnippet:
    def test_word_boundary_avoids_substring_match(self, tmp_path: Path):
        src = tmp_path / "a.c"
        # Place fread far from read so context window doesn't overlap
        lines = (
            ["void caller() {"]
            + [f"    stmt_{i}();" for i in range(10)]
            + ["    fread(buf, 1, sz, fp);"]
            + [f"    stmt_{i}();" for i in range(10, 20)]
            + ["    read(fd, buf, sz);"]
            + ["}"]
        )
        src.write_text("\n".join(lines) + "\n")
        snippet = _extract_call_site_snippet(
            src, "read", 1, len(lines), target_root=tmp_path,
        )
        assert "read(fd" in snippet
        assert "fread" not in snippet


# ── orchestrator hook integration ──────────────────────────────────

class TestOrchestratorHookImport:
    def test_discovery_imports_resolve(self):
        """The orchestrator hook imports the right symbols."""
        from core.audit.discovery import (  # noqa: F401
            build_seam_bundles,
            run_contract_discovery,
            write_discovery_weaknesses,
        )

    def test_config_fields_exist(self):
        from core.audit.orchestrator import OrchestratorConfig
        cfg = OrchestratorConfig.__dataclass_fields__
        assert "open_discovery" in cfg
        assert "discovery_budget_fraction" in cfg
        assert cfg["open_discovery"].default is True
        assert cfg["discovery_budget_fraction"].default == 0.20

    def test_pipeline_opts_fields_exist(self):
        from core.audit.pipeline import AuditPipelineOpts
        fields = AuditPipelineOpts.__dataclass_fields__
        assert "open_discovery" in fields
        assert "discovery_budget_fraction" in fields


# ── CLI arg parsing ────────────────────────────────────────────────

class TestCLIArgParsing:
    def test_open_discovery_flag(self):
        result = run_standalone_cli(
            [sys.executable, "libexec/raptor-audit", "run", "--help"],
            capture_output=True, text=True, cwd=_REPO_ROOT, timeout=60,
        )
        assert "--no-open-discovery" in result.stdout

    def test_discovery_budget_flag(self):
        result = run_standalone_cli(
            [sys.executable, "libexec/raptor-audit", "run", "--help"],
            capture_output=True, text=True, cwd=_REPO_ROOT, timeout=60,
        )
        assert "--discovery-budget" in result.stdout


# ── end-to-end dry-run via CLI ─────────────────────────────────────

@pytest.mark.slow
class TestDryRunEndToEnd:
    # These intentionally retain full discovery CLI startup and preparation.
    def test_dry_run_with_synthetic_target(self, tmp_path: Path):
        """Full dry-run pipeline: checklist + source → bundle listing."""
        # Build a synthetic target codebase
        target = tmp_path / "target"
        (target / "src").mkdir(parents=True)
        (target / "lib").mkdir(parents=True)

        # Main module — handles network requests
        (target / "src" / "server.c").write_text("\n".join([
            "#include <stdio.h>",
            "#include <string.h>",
            "",
            "extern int parse_packet(char *buf, int len);",
            "extern void log_event(const char *msg);",
            "",
            "void handle_connection(int fd) {",
            "    char buf[4096];",
            "    int n = read(fd, buf, sizeof(buf));",
            "    if (n <= 0) return;",
            "    int result = parse_packet(buf, n);",
            "    if (result < 0) {",
            '        log_event("parse failed");',
            "        return;",
            "    }",
            "    // process the parsed data",
            "    char response[256];",
            "    snprintf(response, sizeof(response),",
            '             "OK: %d", result);',
            "    write(fd, response, strlen(response));",
            "}",
        ]) + "\n")

        # Parser module
        (target / "src" / "parser.c").write_text("\n".join([
            "#include <string.h>",
            "#include <stdlib.h>",
            "",
            "int parse_packet(char *buf, int len) {",
            "    if (len < 4) return -1;",
            "    int msg_type = buf[0];",
            "    int msg_len = *(int *)(buf + 1);",
            "    if (msg_len > len) return -1;",
            "    char *payload = malloc(msg_len);",
            "    if (!payload) return -1;",
            "    memcpy(payload, buf + 4, msg_len - 4);",
            "    // process payload",
            "    int result = atoi(payload);",
            "    free(payload);",
            "    return result;",
            "}",
        ]) + "\n")

        # Logger module
        (target / "lib" / "logger.c").write_text("\n".join([
            "#include <stdio.h>",
            "#include <time.h>",
            "",
            "void log_event(const char *msg) {",
            "    time_t now = time(NULL);",
            "    struct tm *t = localtime(&now);",
            "    char ts[64];",
            '    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", t);',
            '    fprintf(stderr, "[%s] %s\\n", ts, msg);',
            "}",
        ]) + "\n")

        # Build a matching checklist
        checklist = {
            "target_path": str(target),
            "files": [
                {
                    "path": "src/server.c",
                    "items": [
                        {
                            "name": "handle_connection",
                            "line_start": 7,
                            "line_end": 21,
                            "signature": "void handle_connection(int fd)",
                        },
                    ],
                    "call_graph": {
                        "calls": [
                            {
                                "line": 11,
                                "chain": ["parse_packet"],
                                "caller": "handle_connection",
                            },
                            {
                                "line": 13,
                                "chain": ["log_event"],
                                "caller": "handle_connection",
                            },
                        ],
                    },
                },
                {
                    "path": "src/parser.c",
                    "items": [
                        {
                            "name": "parse_packet",
                            "line_start": 4,
                            "line_end": 16,
                            "signature": "int parse_packet(char *buf, int len)",
                        },
                    ],
                    "call_graph": {"calls": []},
                },
                {
                    "path": "lib/logger.c",
                    "items": [
                        {
                            "name": "log_event",
                            "line_start": 4,
                            "line_end": 10,
                            "signature": "void log_event(const char *msg)",
                        },
                    ],
                    "call_graph": {"calls": []},
                },
            ],
        }

        run_dir = tmp_path / "run"
        run_dir.mkdir()
        (run_dir / "checklist.json").write_text(json.dumps(checklist))

        result = run_standalone_cli(
            [
                sys.executable, "-m", "core.audit.discovery",
                "--run-dir", str(run_dir),
                "--target", str(target),
                "--dry-run",
            ],
            capture_output=True, text=True,
            cwd=_REPO_ROOT, timeout=60,
        )
        assert result.returncode == 0, result.stderr
        assert "Seam bundles:" in result.stdout
        # Should find at least the server→parser seam
        assert "parse_packet" in result.stdout

    def test_dry_run_no_seams(self, tmp_path: Path):
        """Dry-run with a single-file project produces no bundles."""
        target = tmp_path / "target" / "src"
        target.mkdir(parents=True)
        (target / "main.c").write_text(
            "int main() { return 0; }\n",
        )
        checklist = {
            "files": [{
                "path": "src/main.c",
                "items": [{"name": "main", "line_start": 1, "line_end": 1}],
                "call_graph": {"calls": []},
            }],
        }
        run_dir = tmp_path / "run"
        run_dir.mkdir()
        (run_dir / "checklist.json").write_text(json.dumps(checklist))

        result = run_standalone_cli(
            [
                sys.executable, "-m", "core.audit.discovery",
                "--run-dir", str(run_dir),
                "--target", str(tmp_path / "target"),
                "--dry-run",
            ],
            capture_output=True, text=True,
            cwd=_REPO_ROOT, timeout=60,
        )
        assert result.returncode == 0
        assert "Seam bundles: 0" in result.stdout


# ── full pipeline mock ─────────────────────────────────────────────

class TestFullPipelineMock:
    def test_bundles_to_journal(self, tmp_path: Path):
        """Full pipeline: build bundles → mock LLM → journal write."""
        (tmp_path / "src").mkdir(parents=True)
        (tmp_path / "src" / "caller.c").write_text(
            "\n".join(f"line {i}" for i in range(65)),
        )
        (tmp_path / "src" / "callee.c").write_text(
            "\n".join(f"line {i}" for i in range(45)),
        )

        cl = _checklist(
            (
                "src/caller.c",
                [{"name": "do_request", "line_start": 1, "line_end": 30}],
                [{"line": 15, "chain": ["process_data"],
                  "caller": "do_request"}],
            ),
            (
                "src/callee.c",
                [{"name": "process_data", "line_start": 1, "line_end": 25}],
                [],
            ),
        )

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path,
        )
        assert len(bundles) == 1

        response = json.dumps({
            "findings": [{
                "guard_type": "validation",
                "assumed_property": "input is sanitised",
                "mechanism": "no sanitisation on data parameter",
                "cwe_class": "CWE-20",
                "standalone": True,
            }],
        })

        def review_fn(system: str, prompt: str) -> tuple[str, float]:
            assert "contract" in system.lower() or "contract" in prompt.lower()
            return response, 0.02

        results = run_contract_discovery(
            bundles, review_fn=review_fn, max_cost_usd=1.0,
        )
        assert len(results) == 1
        assert len(results[0].weaknesses) == 1

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        for dr in results:
            callee_fid = dr.seam_or_field.split("->")[-1].strip()
            write_discovery_weaknesses(
                out_dir, callee_fid, dr.weaknesses,
                run_id="integration-test",
            )

        from core.coverage.journal import load_entries
        entries = load_entries(out_dir)
        assert len(entries) == 1
        assert entries[0].verdict == "weakness"
        assert entries[0].function == "process_data"
        assert entries[0].file == "src/callee.c"

    def test_source_unreadable_skipped(self, tmp_path: Path):
        """Bundles with unreadable source files are silently skipped."""
        cl = _checklist(
            (
                "src/caller.c",
                [{"name": "caller", "line_start": 1, "line_end": 30}],
                [{"line": 15, "chain": ["callee"], "caller": "caller"}],
            ),
            (
                "src/callee.c",
                [{"name": "callee", "line_start": 1, "line_end": 20}],
                [],
            ),
        )
        # Don't write the source files — they don't exist

        bundles = build_seam_bundles(
            cl, None, set(), target_path=tmp_path,
        )
        assert bundles == []


# ── state machine discovery ────────────────────────────────────────

def _make_field_census(fields):
    return {"tier": "t0", "telemetry": {}, "fields": fields, "functions": {}}


class TestScoreField:
    def test_state_name_scores_higher(self):
        score_state, _ = _score_field(
            "conn_state", [], [], {"a.c", "b.c"},
        )
        score_generic, _ = _score_field(
            "count", [], [], {"a.c", "b.c"},
        )
        assert score_state > score_generic

    def test_cross_file_rw_bonus(self):
        writes = [{"file": "a.c", "line": 1}]
        reads = [{"file": "b.c", "line": 2}]
        score, reason = _score_field("x", writes, reads, {"a.c", "b.c"})
        assert "cross-file-rw" in reason


class TestBuildStateMachineBundles:
    def test_filters_by_min_files(self, tmp_path):
        (tmp_path / "a.c").write_text(
            "\n".join(f"line {i}" for i in range(30)),
        )
        fc = _make_field_census({
            "single_file_field": {
                "field": "single_file_field",
                "tier": "t0",
                "sites_capped": False,
                "writes": [
                    {"file": "a.c", "line": 5, "function": "f1", "code": "x=1;"},
                    {"file": "a.c", "line": 10, "function": "f2", "code": "x=2;"},
                    {"file": "a.c", "line": 15, "function": "f3", "code": "x=3;"},
                ],
                "reads": [],
            },
        })
        bundles = build_state_machine_bundles(
            fc, target_path=tmp_path,
        )
        assert bundles == []

    def test_cross_file_field_produces_bundle(self, tmp_path):
        for name in ["a.c", "b.c"]:
            (tmp_path / name).write_text(
                "\n".join(f"line {i}" for i in range(30)),
            )
        fc = _make_field_census({
            "state": {
                "field": "state",
                "tier": "t0",
                "sites_capped": False,
                "writes": [
                    {"file": "a.c", "line": 5, "function": "init", "code": "state=0;"},
                    {"file": "a.c", "line": 15, "function": "update", "code": "state=1;"},
                ],
                "reads": [
                    {"file": "b.c", "line": 10, "function": "check", "code": "if(state)"},
                ],
            },
        })
        bundles = build_state_machine_bundles(
            fc, target_path=tmp_path,
        )
        assert len(bundles) == 1
        b = bundles[0]
        assert b.field_name == "state"
        assert len(b.handler_sites) == 3
        writes = [s for s in b.handler_sites if s.access == "write"]
        reads = [s for s in b.handler_sites if s.access == "read"]
        assert len(writes) == 2
        assert len(reads) == 1


class TestParseSmFindings:
    def test_valid_json(self):
        bundle = StateMachineBundle(
            field_name="state",
            handler_sites=[],
            annotation="test",
            priority_score=1.0,
            priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {
                "guard_type": "ordering",
                "assumed_property": "init before use",
                "mechanism": "write without lock",
                "cwe_class": "CWE-362",
                "standalone": True,
            },
        ]})
        result = _parse_sm_findings(raw, bundle)
        assert result.source == "state_machine"
        assert len(result.weaknesses) == 1
        assert result.weaknesses[0]["guard_type"] == "ordering"
        assert len(result.hypotheses) == 1

    def test_empty_findings(self):
        bundle = StateMachineBundle(
            field_name="x",
            handler_sites=[],
            annotation="test",
            priority_score=0.0,
            priority_reason="test",
        )
        result = _parse_sm_findings('{"findings": []}', bundle)
        assert result.weaknesses == []
        assert result.hypotheses == []

    def test_non_str_cwe_class_single_threaded(self):
        # A non-str cwe_class must not raise at the race-CWE
        # startswith filter; it coerces to no-CWE and the finding
        # survives the single-threaded post-filter.
        bundle = StateMachineBundle(
            field_name="state",
            handler_sites=[],
            annotation="test",
            priority_score=1.0,
            priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {
                "guard_type": "ordering",
                "assumed_property": "init before use",
                "mechanism": "write without lock",
                "cwe_class": {"id": "CWE-362"},
                "standalone": True,
            },
        ]})
        result = _parse_sm_findings(raw, bundle, single_threaded=True)
        assert len(result.weaknesses) == 1
        assert result.weaknesses[0]["cwe_class"] is None

    @pytest.mark.parametrize("raw", [
        '[{"findings": []}]',
        '"no findings"',
        "null",
        "42",
    ])
    def test_non_object_json_is_response_failure(self, raw: str):
        # Non-object top-level JSON is this response's parse failure —
        # it must not raise out of the parser.
        bundle = StateMachineBundle(
            field_name="x",
            handler_sites=[],
            annotation="test",
            priority_score=0.0,
            priority_reason="test",
        )
        result = _parse_sm_findings(raw, bundle)
        assert result.weaknesses == []
        assert result.hypotheses == []


class TestRunStateMachineDiscovery:
    def test_mock_llm(self):
        bundle = StateMachineBundle(
            field_name="conn_state",
            handler_sites=[
                HandlerSite(
                    file="net.c", function="connect",
                    line=10, code="conn_state=1;",
                    access="write", context="conn_state=1;",
                ),
                HandlerSite(
                    file="io.c", function="on_data",
                    line=20, code="if(conn_state)",
                    access="read", context="if(conn_state)",
                ),
            ],
            annotation="test annotation",
            priority_score=3.0,
            priority_reason="state-name; cross-file-rw",
        )
        response = json.dumps({"findings": [
            {
                "guard_type": "concurrency",
                "assumed_property": "atomic state transitions",
                "mechanism": "no locking around state write",
                "cwe_class": "CWE-362",
                "standalone": True,
            },
        ]})

        def mock_review(system, prompt):
            return response, 0.01

        results = run_state_machine_discovery(
            [bundle], review_fn=mock_review, max_cost_usd=1.0,
        )
        assert len(results) == 1
        assert len(results[0].weaknesses) == 1
        assert results[0].weaknesses[0]["source"] == "state_machine"
        assert results[0].cost_usd == 0.01

    def test_concurrency_hint_flows_to_prompt(self):
        """Verify that concurrency_hint reaches the generated prompt."""
        bundle = StateMachineBundle(
            field_name="state",
            handler_sites=[
                HandlerSite(
                    file="a.c", function="set_state",
                    line=1, code="state=1;",
                    access="write", context="state=1;",
                ),
                HandlerSite(
                    file="b.c", function="get_state",
                    line=1, code="if(state)",
                    access="read", context="if(state)",
                ),
            ],
            annotation="",
            priority_score=1.0,
            priority_reason="test",
        )
        prompt = _build_sm_prompt(bundle, concurrency_hint=_HINT_SINGLE_THREADED)
        assert "single-threaded" in prompt
        assert "Do NOT report race conditions" in prompt

        prompt_mt = _build_sm_prompt(bundle, concurrency_hint=_HINT_MULTI_THREADED)
        assert "uses threads" in prompt_mt

    def test_hint_passed_through_run(self):
        """Verify run_state_machine_discovery derives the hint from the bool."""
        bundle = StateMachineBundle(
            field_name="flags",
            handler_sites=[
                HandlerSite(
                    file="x.c", function="set_flags",
                    line=1, code="flags=1;",
                    access="write", context="flags=1;",
                ),
                HandlerSite(
                    file="y.c", function="check_flags",
                    line=1, code="if(flags)",
                    access="read", context="if(flags)",
                ),
            ],
            annotation="",
            priority_score=1.0,
            priority_reason="test",
        )
        captured_prompts = []

        def mock_review(system, prompt):
            captured_prompts.append(prompt)
            return '{"findings": []}', 0.001

        run_state_machine_discovery(
            [bundle],
            review_fn=mock_review,
            max_cost_usd=1.0,
            single_threaded=True,
        )
        assert len(captured_prompts) == 1
        assert "single-threaded" in captured_prompts[0]

        captured_prompts.clear()
        run_state_machine_discovery(
            [bundle],
            review_fn=mock_review,
            max_cost_usd=1.0,
            single_threaded=False,
        )
        assert len(captured_prompts) == 1
        assert "uses threads" in captured_prompts[0]


class TestDetectSingleThreaded:
    def test_no_threading_primitives(self, tmp_path):
        src = tmp_path / "main.c"
        src.write_text("int main() { return 0; }\n")
        assert detect_single_threaded(tmp_path) is True

    def test_pthread_detected(self, tmp_path):
        src = tmp_path / "server.c"
        src.write_text("void start() { pthread_create(&t, NULL, fn, NULL); }\n")
        assert detect_single_threaded(tmp_path) is False


class TestCwe362PostFilter:
    def test_cwe362_stripped_when_single_threaded(self):
        bundle = StateMachineBundle(
            field_name="state",
            handler_sites=[
                HandlerSite(
                    file="a.c", function="f", line=1,
                    code="x", access="write", context="x",
                ),
                HandlerSite(
                    file="b.c", function="g", line=1,
                    code="y", access="read", context="y",
                ),
            ],
            annotation="", priority_score=1.0, priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "ordering", "assumed_property": "p",
             "mechanism": "m", "cwe_class": "CWE-362", "standalone": True},
            {"guard_type": "validation", "assumed_property": "q",
             "mechanism": "n", "cwe_class": "CWE-908", "standalone": True},
        ]})
        result = _parse_sm_findings(raw, bundle, single_threaded=True)
        assert len(result.weaknesses) == 1
        assert result.weaknesses[0]["cwe_class"] == "CWE-908"

    def test_cwe362_with_title_suffix_stripped(self):
        """Model may emit 'CWE-362: Concurrent Modification...' — prefix match."""
        bundle = StateMachineBundle(
            field_name="state",
            handler_sites=[
                HandlerSite(
                    file="a.c", function="f", line=1,
                    code="x", access="write", context="x",
                ),
                HandlerSite(
                    file="b.c", function="g", line=1,
                    code="y", access="read", context="y",
                ),
            ],
            annotation="", priority_score=1.0, priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "ordering", "assumed_property": "p",
             "mechanism": "m",
             "cwe_class": "CWE-362: Concurrent Modification of Shared Resource",
             "standalone": True},
        ]})
        result = _parse_sm_findings(raw, bundle, single_threaded=True)
        assert len(result.weaknesses) == 0

    def test_cwe362_kept_when_multi_threaded(self):
        bundle = StateMachineBundle(
            field_name="state",
            handler_sites=[
                HandlerSite(
                    file="a.c", function="f", line=1,
                    code="x", access="write", context="x",
                ),
                HandlerSite(
                    file="b.c", function="g", line=1,
                    code="y", access="read", context="y",
                ),
            ],
            annotation="", priority_score=1.0, priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "concurrency", "assumed_property": "p",
             "mechanism": "m", "cwe_class": "CWE-362", "standalone": True},
        ]})
        result = _parse_sm_findings(raw, bundle, single_threaded=False)
        assert len(result.weaknesses) == 1
        assert result.weaknesses[0]["cwe_class"] == "CWE-362"


# ── sweep target selection ─────────────────────────────────────────


class TestSweepTargetScoring:
    def test_sink_score(self):
        score, reason = _score_sweep_target(
            "a.c:foo", {"line_start": 1, "line_end": 20},
            sinks={"a.c:foo"}, entry_reachable=set(),
            weakness_fids=set(), fan_in=Counter(),
            cross_dir_callers=set(),
        )
        assert score >= 3
        assert "sink" in reason

    def test_weakness_score(self):
        score, _ = _score_sweep_target(
            "a.c:foo", {"line_start": 1, "line_end": 20},
            sinks=set(), entry_reachable=set(),
            weakness_fids={"a.c:foo"}, fan_in=Counter(),
            cross_dir_callers=set(),
        )
        assert score >= 2

    def test_complexity_score(self):
        score, reason = _score_sweep_target(
            "a.c:foo", {"line_start": 1, "line_end": 60},
            sinks=set(), entry_reachable=set(),
            weakness_fids=set(), fan_in=Counter(),
            cross_dir_callers=set(),
        )
        assert score >= 1
        assert "complex" in reason

    def test_combined_scores(self):
        score, _ = _score_sweep_target(
            "a.c:foo", {"line_start": 1, "line_end": 60},
            sinks={"a.c:foo"}, entry_reachable=set(),
            weakness_fids={"a.c:foo"}, fan_in=Counter({"a.c:foo": 7}),
            cross_dir_callers={"a.c:foo"},
        )
        assert score >= 8


class TestBuildSweepTargets:
    def test_basic_selection(self, tmp_path: Path):
        target = tmp_path / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "main.c").write_text(
            "\n".join([
                "extern int parse(char *buf, int len);",
                "",
                "void handle_request(int fd) {",
                "    char buf[4096];",
                "    int n = read(fd, buf, sizeof(buf));",
                "    if (n <= 0) return;",
                "    int result = parse(buf, n);",
                "    if (result < 0) return;",
                "    write(fd, &result, sizeof(result));",
                "    // more processing",
                "    int x = result * 2;",
                "    write(fd, &x, sizeof(x));",
                "}",
            ]) + "\n",
        )
        checklist = {
            "target_path": str(target),
            "files": [{
                "path": "src/main.c",
                "items": [{
                    "name": "handle_request",
                    "line_start": 3,
                    "line_end": 13,
                    "signature": "void handle_request(int fd)",
                }],
                "call_graph": {"calls": []},
            }],
        }
        targets = build_sweep_targets(
            checklist, None, set(),
            target_path=target,
        )
        assert len(targets) >= 1
        assert targets[0].fid == "src/main.c:handle_request"
        assert "handle_request" in targets[0].annotation

    def test_small_functions_excluded(self, tmp_path: Path):
        target = tmp_path / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "tiny.c").write_text(
            "int add(int a, int b) {\n    return a + b;\n}\n",
        )
        checklist = {
            "target_path": str(target),
            "files": [{
                "path": "src/tiny.c",
                "items": [{
                    "name": "add",
                    "line_start": 1,
                    "line_end": 3,
                }],
                "call_graph": {"calls": []},
            }],
        }
        targets = build_sweep_targets(
            checklist, None, set(),
            target_path=target,
        )
        assert len(targets) == 0

    def test_max_targets_cap(self, tmp_path: Path):
        target = tmp_path / "target"
        (target / "src").mkdir(parents=True)
        lines = "\n".join(f"    int x{i} = {i};" for i in range(20))
        for i in range(5):
            (target / "src" / f"mod{i}.c").write_text(
                f"void func{i}(void) {{\n{lines}\n}}\n",
            )
        checklist = {
            "target_path": str(target),
            "files": [{
                "path": f"src/mod{i}.c",
                "items": [{
                    "name": f"func{i}",
                    "line_start": 1,
                    "line_end": 22,
                }],
                "call_graph": {"calls": []},
            } for i in range(5)],
        }
        targets = build_sweep_targets(
            checklist, None, set(),
            target_path=target,
            max_targets=2,
        )
        assert len(targets) == 2


# ── discovery finding parser ───────────────────────────────────────


class TestParseDiscoveryFindings:
    def test_valid_json(self):
        target = SweepTarget(
            fid="a.c:foo", source="", callers_source="",
            annotation="", priority_score=1.0, priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "bounds", "assumed_property": "len < 256",
             "mechanism": "overflow", "cwe_class": "CWE-120",
             "standalone": True},
        ]})
        result = _parse_discovery_findings(raw, target, "assumption_mining")
        assert len(result.weaknesses) == 1
        assert result.weaknesses[0]["guard_type"] == "bounds"
        assert result.weaknesses[0]["source"] == "assumption_mining"
        assert result.source == "assumption_mining"

    def test_empty_findings(self):
        target = SweepTarget(
            fid="a.c:foo", source="", callers_source="",
            annotation="", priority_score=1.0, priority_reason="test",
        )
        raw = json.dumps({"findings": []})
        result = _parse_discovery_findings(raw, target, "assumption_mining")
        assert len(result.weaknesses) == 0

    def test_fenced_json(self):
        target = SweepTarget(
            fid="a.c:foo", source="", callers_source="",
            annotation="", priority_score=1.0, priority_reason="test",
        )
        raw = (
            "Here is my analysis:\n\n```json\n"
            + json.dumps({"findings": [
                {"guard_type": "null_safety",
                 "assumed_property": "ptr != NULL",
                 "mechanism": "null deref",
                 "cwe_class": "CWE-476", "standalone": False},
            ]})
            + "\n```"
        )
        result = _parse_discovery_findings(raw, target, "assumption_mining")
        assert len(result.weaknesses) == 1
        assert result.source == "assumption_mining"

    def test_invalid_json(self):
        target = SweepTarget(
            fid="a.c:foo", source="", callers_source="",
            annotation="", priority_score=1.0, priority_reason="test",
        )
        result = _parse_discovery_findings(
            "not json", target, "assumption_mining",
        )
        assert len(result.weaknesses) == 0

    @pytest.mark.parametrize("raw", [
        '[{"findings": []}]',
        '"no findings"',
        "null",
        "42",
    ])
    def test_non_object_json_is_response_failure(self, raw: str):
        # Non-object top-level JSON is this response's parse failure —
        # it must not raise out of the parser.
        target = SweepTarget(
            fid="a.c:foo", source="", callers_source="",
            annotation="", priority_score=1.0, priority_reason="test",
        )
        result = _parse_discovery_findings(raw, target, "assumption_mining")
        assert result.weaknesses == []
        assert result.hypotheses == []


# ── assumption mining ──────────────────────────────────────────────


class TestParseAssumptions:
    def test_filters_explicit(self):
        raw = json.dumps({"assumptions": [
            {"property": "x > 0", "explicit": True, "consequence": "crash"},
            {"property": "buf != NULL", "explicit": False,
             "consequence": "null deref"},
        ]})
        implicit = _parse_assumptions(raw)
        assert len(implicit) == 1
        assert implicit[0]["property"] == "buf != NULL"

    def test_all_explicit(self):
        raw = json.dumps({"assumptions": [
            {"property": "x > 0", "explicit": True, "consequence": "crash"},
        ]})
        implicit = _parse_assumptions(raw)
        assert len(implicit) == 0

    def test_empty(self):
        raw = json.dumps({"assumptions": []})
        assert _parse_assumptions(raw) == []

    def test_invalid_json(self):
        assert _parse_assumptions("not json") == []

    @pytest.mark.parametrize("raw", [
        '["x"]',
        '"no assumptions"',
        "null",
        "42",
    ])
    def test_non_object_json_is_response_failure(self, raw: str):
        # Non-object top-level JSON is this response's parse failure —
        # it must not raise out of the parser.
        assert _parse_assumptions(raw) == []

    def test_fenced_json(self):
        inner = json.dumps({"assumptions": [
            {"property": "p", "explicit": False, "consequence": "c"},
        ]})
        raw = f"Analysis:\n\n```json\n{inner}\n```"
        assert len(_parse_assumptions(raw)) == 1


class TestRunAssumptionMining:
    def test_two_pass(self):
        target = SweepTarget(
            fid="a.c:process", source="void process(char *buf) { }",
            callers_source="Caller: main.c:main\n  Signature: int main()",
            annotation="## Function: process (a.c)",
            priority_score=3.0, priority_reason="test",
        )

        call_count = 0

        def mock_review(system: str, prompt: str) -> tuple[str, float]:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return json.dumps({"assumptions": [
                    {"property": "buf is non-NULL",
                     "explicit": False, "consequence": "null deref"},
                    {"property": "buf is valid UTF-8",
                     "explicit": True, "consequence": "encoding error"},
                ]}), 0.01
            return json.dumps({"findings": [
                {"guard_type": "null_safety",
                 "assumed_property": "buf is non-NULL",
                 "mechanism": "main() passes buf without NULL check",
                 "cwe_class": "CWE-476", "standalone": False},
            ]}), 0.01

        results = run_assumption_mining(
            [target], review_fn=mock_review,
        )
        assert call_count == 2
        assert len(results) == 1
        assert len(results[0].weaknesses) == 1
        assert results[0].weaknesses[0]["source"] == "assumption_mining"
        assert results[0].cost_usd > 0

    def test_no_implicit_skips_pass2(self):
        target = SweepTarget(
            fid="a.c:safe", source="int safe(int x) { return x; }",
            callers_source="", annotation="",
            priority_score=1.0, priority_reason="test",
        )

        call_count = 0

        def mock_review(system: str, prompt: str) -> tuple[str, float]:
            nonlocal call_count
            call_count += 1
            return json.dumps({"assumptions": [
                {"property": "x is int", "explicit": True,
                 "consequence": "type error"},
            ]}), 0.01

        results = run_assumption_mining(
            [target], review_fn=mock_review,
        )
        assert call_count == 1
        assert len(results) == 0


# ── synthetic fixture ground-truth tests ──────────────────────────

_FIXTURE_ROOT = Path(__file__).resolve().parents[1] / (
    "corpus/tests/fixtures/discovery"
)


class TestAllocFixtureSeams:
    """Verify build_seam_bundles finds ground-truth contract seams
    in the alloc/consumer fixture pair."""

    @staticmethod
    def _alloc_checklist() -> dict:
        return _checklist(
            (
                "alloc/alloc.c",
                [
                    {"name": "pool_alloc", "line_start": 11,
                     "line_end": 24,
                     "signature": "struct pool_hdr *pool_alloc("
                                  "size_t nbytes, int raw)"},
                    {"name": "pool_alloc_zeroed", "line_start": 26,
                     "line_end": 29,
                     "signature": "struct pool_hdr *pool_alloc_zeroed("
                                  "size_t nbytes)"},
                    {"name": "pool_free", "line_start": 31,
                     "line_end": 35,
                     "signature": "void pool_free("
                                  "struct pool_hdr *h)"},
                ],
                [
                    {"line": 28, "chain": ["pool_alloc"],
                     "caller": "pool_alloc_zeroed"},
                ],
            ),
            (
                "alloc/consumer.c",
                [
                    {"name": "process_raw", "line_start": 17,
                     "line_end": 26,
                     "signature": "int process_raw("
                                  "const char *src, size_t len)"},
                    {"name": "fast_copy", "line_start": 28,
                     "line_end": 35,
                     "signature": "int fast_copy("
                                  "const char *src, size_t len)"},
                    {"name": "summarise", "line_start": 42,
                     "line_end": 50,
                     "signature": "int summarise("
                                  "struct pool_hdr *h, "
                                  "struct wire_hdr *out)"},
                ],
                [
                    {"line": 19, "chain": ["pool_alloc"],
                     "caller": "process_raw"},
                    {"line": 24, "chain": ["pool_free"],
                     "caller": "process_raw"},
                    {"line": 31, "chain": ["pool_alloc"],
                     "caller": "fast_copy"},
                    {"line": 33, "chain": ["pool_free"],
                     "caller": "fast_copy"},
                ],
            ),
        )

    def test_finds_cross_file_seams(self):
        checklist = self._alloc_checklist()
        seams = _extract_cross_file_seams(checklist)
        fids = {(c, e) for c, e in seams}
        assert ("alloc/consumer.c:process_raw",
                "alloc/alloc.c:pool_alloc") in fids
        assert ("alloc/consumer.c:fast_copy",
                "alloc/alloc.c:pool_alloc") in fids

    def test_builds_bundles_with_source(self):
        checklist = self._alloc_checklist()
        bundles = build_seam_bundles(
            checklist, None, set(),
            target_path=_FIXTURE_ROOT,
        )
        assert len(bundles) >= 2
        callee_names = {b.callee_fid.split(":")[-1] for b in bundles}
        assert "pool_alloc" in callee_names
        for b in bundles:
            if "pool_alloc" in b.callee_fid:
                assert "raw" in b.callee_source


class TestSessionFixtureStateMachine:
    """Verify build_state_machine_bundles finds ground-truth
    state field in the session fixture."""

    @staticmethod
    def _session_field_census() -> dict:
        return {
            "fields": {
                "state": {
                    "writes": [
                        {"file": "session/setup.c",
                         "func": "session_create", "line": 14,
                         "value": "STATE_NEW"},
                        {"file": "session/setup.c",
                         "func": "session_auth", "line": 11,
                         "value": "STATE_AUTH"},
                        {"file": "session/setup.c",
                         "func": "session_auth", "line": 18,
                         "value": "STATE_OPEN"},
                        {"file": "session/teardown.c",
                         "func": "session_close", "line": 5,
                         "value": "STATE_CLOSED"},
                    ],
                    "reads": [
                        {"file": "session/setup.c",
                         "func": "session_auth", "line": 5},
                        {"file": "session/handler.c",
                         "func": "session_send", "line": 3},
                        {"file": "session/handler.c",
                         "func": "session_recv", "line": 3},
                        {"file": "session/teardown.c",
                         "func": "session_close", "line": 2},
                    ],
                },
            },
        }

    def test_session_field_qualifies(self):
        census = self._session_field_census()
        bundles = build_state_machine_bundles(
            census, target_path=_FIXTURE_ROOT,
        )
        assert len(bundles) >= 1
        field_names = {b.field_name for b in bundles}
        assert "state" in field_names

    def test_session_handlers_include_all_files(self):
        census = self._session_field_census()
        bundles = build_state_machine_bundles(
            census, target_path=_FIXTURE_ROOT,
        )
        state_bundle = next(
            b for b in bundles if b.field_name == "state"
        )
        handler_files = {h.file for h in state_bundle.handler_sites}
        assert "session/setup.c" in handler_files
        assert "session/handler.c" in handler_files
        assert "session/teardown.c" in handler_files


# ── grounding filter unit tests ──────────────────────────────────────


class TestSourceIdentifiers:
    def test_extracts_function_and_field_names(self):
        src = "int pool_alloc(size_t nbytes, int raw) { h->size = nbytes; }"
        idents = _source_identifiers(src)
        assert "pool_alloc" in idents
        assert "nbytes" in idents
        assert "size" in idents
        assert "raw" in idents

    def test_excludes_c_keywords_and_noise(self):
        src = "int void char return const struct sizeof"
        idents = _source_identifiers(src)
        assert "int" not in idents
        assert "void" not in idents
        assert "return" not in idents
        assert "const" not in idents

    def test_excludes_short_tokens(self):
        src = "int fd; char *p; h->x = 0;"
        idents = _source_identifiers(src)
        assert "fd" not in idents
        assert "p" not in idents


class TestFilterGroundedFindings:
    def test_keeps_grounded_finding(self):
        findings = [
            {
                "assumed_property": "h->size is initialised",
                "mechanism": "process_raw() calls pool_alloc(len, 1) "
                             "which skips memset",
            },
        ]
        idents = frozenset({"pool_alloc", "process_raw", "size", "nbytes"})
        kept = _filter_grounded_findings(findings, idents)
        assert len(kept) == 1

    def test_drops_ungrounded_finding(self):
        findings = [
            {
                "assumed_property": "buffer is valid and properly aligned",
                "mechanism": "caller must ensure memory model guarantees "
                             "are met",
            },
        ]
        idents = frozenset({"pool_alloc", "process_raw", "size", "nbytes"})
        kept = _filter_grounded_findings(findings, idents)
        assert len(kept) == 0

    def test_empty_idents_keeps_all(self):
        findings = [{"assumed_property": "anything", "mechanism": "vague"}]
        kept = _filter_grounded_findings(findings, frozenset())
        assert len(kept) == 1

    def test_mixed_grounded_and_noise(self):
        findings = [
            {
                "assumed_property": "h->size is initialised",
                "mechanism": "process_raw skips init",
            },
            {
                "assumed_property": "no concurrent access",
                "mechanism": "caller must hold lock",
            },
            {
                "assumed_property": "pool_alloc returns non-NULL",
                "mechanism": "fast_copy does not check return",
            },
        ]
        idents = frozenset({
            "pool_alloc", "process_raw", "fast_copy", "size", "nbytes",
        })
        kept = _filter_grounded_findings(findings, idents)
        assert len(kept) == 2
        props = {f["assumed_property"] for f in kept}
        assert "no concurrent access" not in props


    def test_property_key_grounds_a_finding(self):
        """Producers store the property text under "property".

        Reading only the legacy "assumed_property" key left the
        property leg of the grounding test empty, so a finding grounded
        solely via its property text was dropped (finding loss).
        """
        findings = [
            {
                "property": "h->payload_size is initialised before use",
                "mechanism": "a caller may skip zeroing it",
            },
        ]
        idents = frozenset({"payload_size", "use"})
        kept = _filter_grounded_findings(findings, idents)
        assert len(kept) == 1

    def test_legacy_assumed_property_key_still_grounds(self):
        findings = [
            {
                "assumed_property": "h->payload_size is initialised",
                "mechanism": "a caller may skip zeroing it",
            },
        ]
        idents = frozenset({"payload_size"})
        kept = _filter_grounded_findings(findings, idents)
        assert len(kept) == 1


class TestNormaliseGuardType:
    """Guard-type normalisation maps LLM synonyms to canonical values."""

    def test_canonical_values_pass_through(self):
        for gt in _GUARD_TYPES:
            assert _normalise_guard_type(gt) == gt

    def test_aliases_map_to_canonical(self):
        assert _normalise_guard_type("null_check") == "null_safety"
        assert _normalise_guard_type("lifecycle") == "lifetime"
        assert _normalise_guard_type("init") == "validation"
        assert _normalise_guard_type("type") == "validation"

    def test_case_insensitive(self):
        assert _normalise_guard_type("Null_Check") == "null_safety"
        assert _normalise_guard_type("BOUNDS") == "bounds"

    def test_strips_whitespace(self):
        assert _normalise_guard_type("  bounds  ") == "bounds"
        assert _normalise_guard_type(" null_check ") == "null_safety"

    def test_unknown_returns_empty(self):
        assert _normalise_guard_type("made_up") == ""
        assert _normalise_guard_type("") == ""

    def test_parse_findings_normalises(self):
        bundle = SeamBundle(
            caller_fid="a.c:caller",
            callee_fid="b.c:callee",
            caller_source="void caller(void){}",
            callee_source="void callee(void){}",
            call_site_snippet="callee();",
            annotation="test",
            priority_score=1.0,
            priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "null_check", "assumed_property": "p",
             "mechanism": "m", "cwe_class": "CWE-476", "standalone": False,
             "confidence": "high"},
            {"guard_type": "lifecycle", "assumed_property": "q",
             "mechanism": "n", "cwe_class": "CWE-416", "standalone": True,
             "confidence": "low"},
        ]})
        result = _parse_findings(raw, bundle)
        types = [w["guard_type"] for w in result.weaknesses]
        assert types == ["null_safety", "lifetime"]
        assert result.weaknesses[0]["confidence"] == "high"
        assert result.weaknesses[1]["confidence"] == "low"

    def test_parse_sm_findings_normalises(self):
        bundle = StateMachineBundle(
            field_name="state",
            handler_sites=[HandlerSite("f.c", "fn", 1, "x=1", "write", "ctx")],
            annotation="test",
            priority_score=1.0,
            priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "init", "assumed_property": "p",
             "mechanism": "m", "cwe_class": "CWE-908", "standalone": True,
             "confidence": "medium"},
        ]})
        result = _parse_sm_findings(raw, bundle)
        assert result.weaknesses[0]["guard_type"] == "validation"
        assert result.weaknesses[0]["confidence"] == "medium"

    def test_parse_discovery_findings_normalises(self):
        target = SweepTarget(
            fid="f.c:fn", source="test", callers_source="",
            annotation="", priority_score=1.0, priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "type", "assumed_property": "p",
             "mechanism": "m", "standalone": True, "confidence": "high"},
        ]})
        result = _parse_discovery_findings(raw, target, source_tag="test")
        assert result.weaknesses[0]["guard_type"] == "validation"
        assert result.weaknesses[0]["confidence"] == "high"

    def test_missing_confidence_defaults_medium(self):
        bundle = SeamBundle(
            caller_fid="a.c:caller",
            callee_fid="b.c:callee",
            caller_source="void caller(void){}",
            callee_source="void callee(void){}",
            call_site_snippet="callee();",
            annotation="test",
            priority_score=1.0,
            priority_reason="test",
        )
        raw = json.dumps({"findings": [
            {"guard_type": "bounds", "assumed_property": "p",
             "mechanism": "m", "cwe_class": "CWE-120", "standalone": True},
        ]})
        result = _parse_findings(raw, bundle)
        assert result.weaknesses[0]["confidence"] == "medium"


class TestNormaliseConfidence:
    """Confidence normalisation validates and defaults."""

    def test_valid_values(self):
        assert _normalise_confidence("high") == "high"
        assert _normalise_confidence("medium") == "medium"
        assert _normalise_confidence("low") == "low"

    def test_case_insensitive(self):
        assert _normalise_confidence("HIGH") == "high"
        assert _normalise_confidence("Low") == "low"

    def test_strips_whitespace(self):
        assert _normalise_confidence("  high  ") == "high"

    def test_unknown_defaults_medium(self):
        assert _normalise_confidence("") == "medium"
        assert _normalise_confidence("refuted") == "medium"
        assert _normalise_confidence("unknown") == "medium"


# ── workflow extraction (A3) + B1b ───────────────────────────────


def _call_edges(*triples: tuple[str, str, str, str]) -> list[dict]:
    """Build call_edges from (caller_file, caller, callee_file, callee)."""
    return [
        {"caller_file": cf, "caller": cn, "callee_file": ef, "callee": en}
        for cf, cn, ef, en in triples
    ]


def _workflow_checklist() -> dict:
    """Three-file checklist with an entry point → handler → DB writer chain."""
    return _checklist(
        (
            "src/api.py",
            [{"name": "create_order", "line_start": 1, "line_end": 30}],
            [{"line": 10, "chain": ["process_payment"],
              "caller": "create_order"}],
        ),
        (
            "src/payment.py",
            [{"name": "process_payment", "line_start": 1, "line_end": 40}],
            [{"line": 20, "chain": ["save_receipt"],
              "caller": "process_payment"}],
        ),
        (
            "src/db.py",
            [{"name": "save_receipt", "line_start": 1, "line_end": 25}],
            [],
        ),
    )


class TestDetectSideEffects:
    """Side-effect detection from function source."""

    def test_detects_db_write(self, tmp_path):
        src = tmp_path / "src" / "db.py"
        src.parent.mkdir(parents=True)
        src.write_text(
            "def save_receipt(order):\n"
            "    db.session.commit()\n"
            "    return True\n",
        )
        info = {"file": "src/db.py", "name": "save_receipt",
                "line_start": 1, "line_end": 3}
        hits = _detect_side_effects("src/db.py:save_receipt", info, tmp_path)
        assert len(hits) == 1
        assert hits[0].category == "db_write"
        assert hits[0].callee_name == "commit"

    def test_detects_network(self, tmp_path):
        src = tmp_path / "src" / "notify.py"
        src.parent.mkdir(parents=True)
        src.write_text(
            "def send_alert(msg):\n"
            "    requests.post(url, data=msg)\n",
        )
        info = {"file": "src/notify.py", "name": "send_alert",
                "line_start": 1, "line_end": 2}
        hits = _detect_side_effects("src/notify.py:send_alert", info, tmp_path)
        assert len(hits) == 1
        assert hits[0].category == "network"

    def test_detects_file_write(self, tmp_path):
        src = tmp_path / "src" / "log.py"
        src.parent.mkdir(parents=True)
        src.write_text(
            "def log_event(event):\n"
            "    f.write(json.dumps(event))\n",
        )
        info = {"file": "src/log.py", "name": "log_event",
                "line_start": 1, "line_end": 2}
        hits = _detect_side_effects("src/log.py:log_event", info, tmp_path)
        assert len(hits) == 1
        assert hits[0].category == "file_write"

    def test_no_false_positives_on_reads(self, tmp_path):
        src = tmp_path / "src" / "reader.py"
        src.parent.mkdir(parents=True)
        src.write_text(
            "def read_config(path):\n"
            "    with open(path) as f:\n"
            "        return json.load(f)\n",
        )
        info = {"file": "src/reader.py", "name": "read_config",
                "line_start": 1, "line_end": 3}
        hits = _detect_side_effects("src/reader.py:read_config", info, tmp_path)
        assert len(hits) == 0

    def test_one_category_per_line(self, tmp_path):
        src = tmp_path / "src" / "multi.py"
        src.parent.mkdir(parents=True)
        src.write_text(
            "def do_both():\n"
            "    db.execute(requests.post(url).text)\n",
        )
        info = {"file": "src/multi.py", "name": "do_both",
                "line_start": 1, "line_end": 2}
        hits = _detect_side_effects("src/multi.py:do_both", info, tmp_path)
        # Should detect first match only (post comes before execute in line,
        # but the pattern iteration order matters — db_write is checked first)
        assert len(hits) == 1

    def test_known_false_positives_are_tolerated(self, tmp_path):
        """Known FP patterns: string.replace, matplotlib save, comments."""
        src = tmp_path / "src" / "fp.py"
        src.parent.mkdir(parents=True)
        src.write_text(
            "def clean_text(s):\n"
            "    out = s.replace('\\n', ' ')\n"
            "    # TODO: delete this workaround\n"
            "    fig.save('plot.png')\n"
            "    return out\n",
        )
        info = {"file": "src/fp.py", "name": "clean_text",
                "line_start": 1, "line_end": 5}
        hits = _detect_side_effects("src/fp.py:clean_text", info, tmp_path)
        # These ARE false positives (replace → file_write, delete → db_write,
        # save → db_write) but the regex detector is intentionally imprecise.
        # The grounding filter in the LLM stage catches hallucinated findings
        # from these FP seeds. This test documents the known FP rate so
        # future precision improvements can measure against it.
        categories = [h.category for h in hits]
        assert "file_write" in categories  # from replace
        assert "db_write" in categories    # from delete or save
        assert len(hits) >= 2


class TestWalkForwardCallees:
    """BFS call-graph walk from entry points."""

    def test_walks_chain(self):
        edges = _call_edges(
            ("a.py", "main", "b.py", "handler"),
            ("b.py", "handler", "c.py", "save"),
        )
        fwd = _build_forward_index(edges)
        idx = {"a.py:main": {}, "b.py:handler": {}, "c.py:save": {}}
        result = _walk_forward_callees("a.py:main", fwd, idx)
        assert result == ["b.py:handler", "c.py:save"]

    def test_skips_unknown_callees(self):
        edges = _call_edges(
            ("a.py", "main", "b.py", "handler"),
            ("b.py", "handler", "ext.py", "unknown"),
        )
        fwd = _build_forward_index(edges)
        idx = {"a.py:main": {}, "b.py:handler": {}}
        result = _walk_forward_callees("a.py:main", fwd, idx)
        assert result == ["b.py:handler"]

    def test_no_cycles(self):
        edges = _call_edges(
            ("a.py", "f", "b.py", "g"),
            ("b.py", "g", "a.py", "f"),
        )
        fwd = _build_forward_index(edges)
        idx = {"a.py:f": {}, "b.py:g": {}}
        result = _walk_forward_callees("a.py:f", fwd, idx)
        assert result == ["b.py:g"]

    def test_depth_limit(self):
        edges = _call_edges(
            ("a.py", "f0", "a.py", "f1"),
            ("a.py", "f1", "a.py", "f2"),
        )
        fwd = _build_forward_index(edges)
        idx = {"a.py:f0": {}, "a.py:f1": {}, "a.py:f2": {}}
        result = _walk_forward_callees("a.py:f0", fwd, idx, max_depth=1)
        assert result == ["a.py:f1"]


class TestScoreWorkflow:
    """Workflow scoring prioritises mixed categories and sinks."""

    def test_mixed_categories_boost(self):
        effects = [
            SideEffectSite("a:f", "commit", "db_write", 10, ""),
            SideEffectSite("b:g", "post", "network", 20, ""),
        ]
        score, reason = _score_workflow("entry:main", effects,
                                        sinks=set(), weakness_fids=set())
        assert score >= 3  # 1 (2 effects) + 2 (mixed)
        assert "mixed-categories" in reason

    def test_sink_on_path_boost(self):
        effects = [
            SideEffectSite("a:f", "commit", "db_write", 10, ""),
            SideEffectSite("b:g", "post", "network", 20, ""),
        ]
        score, _ = _score_workflow("entry:main", effects,
                                   sinks={"a:f"}, weakness_fids=set())
        assert score >= 5

    def test_minimum_effects(self):
        effects = [
            SideEffectSite("a:f", "commit", "db_write", 10, ""),
        ]
        score, _ = _score_workflow("entry:main", effects,
                                   sinks=set(), weakness_fids=set())
        assert score == 0


class TestBuildWorkflowBundles:
    """Integration: bundle assembly from checklist + call edges."""

    def test_no_entry_points(self):
        cl = _workflow_checklist()
        edges = _call_edges(
            ("src/api.py", "create_order", "src/payment.py", "process_payment"),
        )
        bundles = build_workflow_bundles(
            cl, None, set(), edges,
            target_path=Path("/nonexistent"),
        )
        assert bundles == []

    def test_builds_bundle_with_side_effects(self, tmp_path):
        # Write source files with side effects
        api = tmp_path / "src" / "api.py"
        api.parent.mkdir(parents=True)
        api.write_text(
            "def create_order(req):\n"
            "    payment = process_payment(req.card)\n"
            "    db.session.commit()\n"
            "    send_email(req.user)\n"
            "    return payment\n",
        )
        pay = tmp_path / "src" / "payment.py"
        pay.write_text(
            "def process_payment(card):\n"
            "    result = gateway.charge(card)\n"
            "    save_receipt(result)\n"
            "    return result\n",
        )
        db = tmp_path / "src" / "db.py"
        db.write_text(
            "def save_receipt(receipt):\n"
            "    db.execute(insert_sql, receipt)\n"
            "    db.session.commit()\n",
        )

        cl = _checklist(
            (
                "src/api.py",
                [{"name": "create_order", "line_start": 1, "line_end": 5}],
                [{"line": 2, "chain": ["process_payment"],
                  "caller": "create_order"}],
            ),
            (
                "src/payment.py",
                [{"name": "process_payment", "line_start": 1, "line_end": 4}],
                [{"line": 3, "chain": ["save_receipt"],
                  "caller": "process_payment"}],
            ),
            (
                "src/db.py",
                [{"name": "save_receipt", "line_start": 1, "line_end": 3}],
                [],
            ),
        )
        edges = _call_edges(
            ("src/api.py", "create_order",
             "src/payment.py", "process_payment"),
            ("src/payment.py", "process_payment",
             "src/db.py", "save_receipt"),
        )
        entry_points = {"src/api.py:create_order"}

        bundles = build_workflow_bundles(
            cl, None, entry_points, edges,
            target_path=tmp_path,
        )
        assert len(bundles) == 1
        b = bundles[0]
        assert b.entry_fid == "src/api.py:create_order"
        assert len(b.side_effects) >= 2
        categories = {se.category for se in b.side_effects}
        assert "db_write" in categories or "external_api" in categories

    def test_equal_scores_order_by_entry_fid(self, tmp_path):
        """Equal-score workflows come out in fid order, not set order.

        entry_points is a set — without the fid tie-break the bundle
        order (and the scored[:max_workflows] cut) followed hash-seeded
        iteration order, varying run to run.
        """
        names = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]
        specs = []
        for n in names:
            src = tmp_path / f"{n}.py"
            src.write_text(
                f"def run_{n}(req):\n"
                "    db.session.commit()\n"
                "    send_email(req.user)\n",
            )
            specs.append((
                f"{n}.py",
                [{"name": f"run_{n}", "line_start": 1, "line_end": 3}],
                [],
            ))
        cl = _checklist(*specs)
        entry_points = {f"{n}.py:run_{n}" for n in names}

        bundles = build_workflow_bundles(
            cl, None, entry_points, [],
            target_path=tmp_path,
        )
        fids = [b.entry_fid for b in bundles]
        assert fids == sorted(fids)
        assert len(fids) == len(names)


class TestRunWorkflowDiscovery:
    """LLM dispatch for workflow perspective."""

    def test_parses_findings(self):
        bundle = WorkflowBundle(
            entry_fid="api.py:create_order",
            side_effects=[
                SideEffectSite("db.py:save", "commit", "db_write", 10, ""),
                SideEffectSite("net.py:send", "post", "network", 20, ""),
            ],
            path_fids=["api.py:create_order", "db.py:save", "net.py:send"],
            entry_source="def create_order():\n    send_email(user)\n    commit()",
            side_effect_sources=[
                "def save(): commit()",
                "def send(): send_email(msg)",
            ],
            annotation="## Workflow analysis: api.py:create_order\n...",
            priority_score=5.0,
            priority_reason="test",
        )

        response = json.dumps({"findings": [
            {
                "guard_type": "ordering",
                "assumed_property": "payment committed before email sent",
                "mechanism": "send_email at L15 fires before "
                             "commit at L20 — email goes out even on "
                             "rollback",
                "cwe_class": "CWE-662",
                "standalone": True,
                "confidence": "high",
            },
        ]})

        def fake_review(system, prompt):
            return response, 0.01

        results = run_workflow_discovery(
            [bundle], review_fn=fake_review, max_cost_usd=1.0,
        )
        assert len(results) == 1
        r = results[0]
        assert len(r.weaknesses) == 1
        assert r.weaknesses[0]["guard_type"] == "ordering"
        assert r.weaknesses[0]["source"] == "workflow_perspective"
        assert r.cost_usd == 0.01

    def test_cost_cap(self):
        bundle = WorkflowBundle(
            entry_fid="a:f",
            side_effects=[
                SideEffectSite("b:g", "commit", "db_write", 10, ""),
                SideEffectSite("c:h", "post", "network", 20, ""),
            ],
            path_fids=["a:f", "b:g", "c:h"],
            entry_source="def f(): ...",
            side_effect_sources=[],
            annotation="...",
            priority_score=1.0,
            priority_reason="test",
        )

        def expensive_review(system, prompt):
            return '{"findings": []}', 10.0

        results = run_workflow_discovery(
            [bundle, bundle, bundle],
            review_fn=expensive_review,
            max_cost_usd=0.5,
        )
        # First call completes before the cap is checked on next iteration
        assert len(results) == 1

    def test_grounding_filter_drops_hallucinated_findings(self):
        bundle = WorkflowBundle(
            entry_fid="api.py:create_order",
            side_effects=[
                SideEffectSite("db.py:save", "commit", "db_write", 10, ""),
                SideEffectSite("net.py:send", "post", "network", 20, ""),
            ],
            path_fids=["api.py:create_order", "db.py:save", "net.py:send"],
            entry_source="def create_order(req): save(req)",
            side_effect_sources=["def save(r): commit(r)"],
            annotation="...",
            priority_score=5.0,
            priority_reason="test",
        )

        response = json.dumps({"findings": [
            {
                "guard_type": "ordering",
                "assumed_property": "commit before email",
                "mechanism": "save at L10 fires before commit at L20",
                "cwe_class": "CWE-662",
                "standalone": True,
                "confidence": "high",
            },
            {
                "guard_type": "concurrency",
                "assumed_property": "no race on hallucinated_function",
                "mechanism": "hallucinated_function is called without lock",
                "cwe_class": "CWE-367",
                "standalone": True,
                "confidence": "high",
            },
        ]})

        def fake_review(system, prompt):
            return response, 0.01

        results = run_workflow_discovery(
            [bundle], review_fn=fake_review, max_cost_usd=1.0,
        )
        assert len(results) == 1
        # The first finding references "save" and "commit" (in the source);
        # the second references only "hallucinated_function" (not in source).
        assert len(results[0].weaknesses) == 1
        assert results[0].weaknesses[0]["guard_type"] == "ordering"


class TestRenderWorkflowAnnotation:
    """Annotation rendering maps side-effect source correctly."""

    def test_renders_correct_source_per_function(self):
        entry_info = {"file": "api.py", "line_start": 1}
        effects = [
            SideEffectSite("db.py:save", "commit", "db_write", 10, ""),
            SideEffectSite("net.py:send", "post", "network", 20, ""),
            # Duplicate fid — should appear in summary but not duplicate source
            SideEffectSite("db.py:save", "execute", "db_write", 12, ""),
        ]
        se_source_map = {
            "db.py:save": "def save(r): commit(r)",
            "net.py:send": "def send(m): post(url, m)",
        }
        func_index = {
            "api.py:create": {"file": "api.py"},
            "db.py:save": {"file": "db.py"},
            "net.py:send": {"file": "net.py"},
        }

        result = _render_workflow_annotation(
            "api.py:create", entry_info, "def create(): ...",
            effects, se_source_map, func_index,
        )

        # Both side-effect functions appear exactly once
        assert result.count("### Side-effect function: db.py:save") == 1
        assert result.count("### Side-effect function: net.py:send") == 1
        # Correct source mapped to each
        assert "def save(r): commit(r)" in result
        assert "def send(m): post(url, m)" in result
        # Source appears AFTER the correct heading
        save_pos = result.index("db.py:save")
        save_src_pos = result.index("def save(r)")
        assert save_src_pos > save_pos
        send_pos = result.index("net.py:send")
        send_src_pos = result.index("def send(m)")
        assert send_src_pos > send_pos

    def test_missing_source_skips_section(self):
        entry_info = {"file": "api.py", "line_start": 1}
        effects = [
            SideEffectSite("db.py:save", "commit", "db_write", 10, ""),
            SideEffectSite("net.py:send", "post", "network", 20, ""),
        ]
        # Only db.py:save has source; net.py:send missing
        se_source_map = {"db.py:save": "def save(r): commit(r)"}
        func_index = {
            "db.py:save": {"file": "db.py"},
            "net.py:send": {"file": "net.py"},
        }

        result = _render_workflow_annotation(
            "api.py:create", entry_info, "def create(): ...",
            effects, se_source_map, func_index,
        )

        assert "### Side-effect function: db.py:save" in result
        assert "### Side-effect function: net.py:send" not in result


class TestBuildWorkflowBundlesMultiEntry:
    """Multi-entry-point bundle building."""

    def test_multiple_entry_points_independent(self, tmp_path):
        api = tmp_path / "src" / "api.py"
        api.parent.mkdir(parents=True)
        api.write_text(
            "def create_order(req):\n"
            "    db.session.commit()\n"
            "    send_email(req.user)\n",
        )
        admin = tmp_path / "src" / "admin.py"
        admin.write_text(
            "def delete_user(uid):\n"
            "    db.execute(delete_sql)\n"
            "    audit_log.write(uid)\n",
        )

        cl = _checklist(
            (
                "src/api.py",
                [{"name": "create_order", "line_start": 1, "line_end": 3}],
                [],
            ),
            (
                "src/admin.py",
                [{"name": "delete_user", "line_start": 1, "line_end": 3}],
                [],
            ),
        )
        edges = _call_edges()  # no cross-file edges needed
        entry_points = {
            "src/api.py:create_order",
            "src/admin.py:delete_user",
        }

        bundles = build_workflow_bundles(
            cl, None, entry_points, edges,
            target_path=tmp_path,
        )
        assert len(bundles) == 2
        fids = {b.entry_fid for b in bundles}
        assert "src/api.py:create_order" in fids
        assert "src/admin.py:delete_user" in fids

    def test_path_fids_are_deduplicated(self, tmp_path):
        src = tmp_path / "src" / "api.py"
        src.parent.mkdir(parents=True)
        # Two side effects in same function → fid appears twice in effects
        src.write_text(
            "def handler(req):\n"
            "    db.commit()\n"
            "    db.execute(sql)\n",
        )

        cl = _checklist(
            (
                "src/api.py",
                [{"name": "handler", "line_start": 1, "line_end": 3}],
                [],
            ),
        )
        bundles = build_workflow_bundles(
            cl, None, {"src/api.py:handler"}, _call_edges(),
            target_path=tmp_path,
        )
        assert len(bundles) == 1
        # path_fids should have no duplicates
        assert len(bundles[0].path_fids) == len(set(bundles[0].path_fids))


# ── focused-lens sweep ──────────────────────────────────────────────

from core.audit.discovery import run_focused_lens_sweep


class TestFocusedLensSweep:
    """Tests for the focused-lens discovery sweep."""

    def _make_target(self, fid="a.c:foo", source="int foo(int x) { return x; }"):
        return SweepTarget(
            fid=fid,
            source=source,
            callers_source="",
            annotation=f"## Function: foo (a.c)\n\n```c\n{source}\n```",
            priority_score=5.0,
            priority_reason="test",
        )

    def test_three_lenses_called(self):
        calls = []

        def review_fn(system, prompt):
            calls.append(prompt)
            return '{"findings": []}', 0.001

        target = self._make_target()
        results = run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=1.0,
        )
        assert len(calls) == 3
        assert len(results) == 3
        assert {r.source for r in results} == {
            "caller_interaction", "type_contract", "error_path",
        }

    def test_lens_subset(self):
        calls = []

        def review_fn(system, prompt):
            calls.append(prompt)
            return '{"findings": []}', 0.001

        target = self._make_target()
        results = run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=1.0,
            lenses=["caller"],
        )
        assert len(calls) == 1
        assert results[0].source == "caller_interaction"

    def test_budget_cap(self):
        call_count = 0

        def review_fn(system, prompt):
            nonlocal call_count
            call_count += 1
            return '{"findings": []}', 0.50

        target = self._make_target()
        run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=0.60,
        )
        assert call_count <= 2

    def test_cross_tu_context_in_caller_lens(self):
        captured = []

        def review_fn(system, prompt):
            captured.append(prompt)
            return '{"findings": []}', 0.001

        target = self._make_target()
        ctx = {
            "callers": [
                {"file": "b.c", "name": "bar", "line_start": 10,
                 "call_site": "  10  foo(user_input);"},
            ],
            "caller_contract": {
                "sites": [{"caller": "bar", "preconditions": ["x > 0"]}],
            },
        }
        run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=1.0,
            lenses=["caller"],
            contexts={"a.c:foo": ctx},
        )
        assert len(captured) == 1
        assert "b.c:bar" in captured[0]
        assert "foo(user_input)" in captured[0]

    def test_cross_tu_types_in_type_lens(self):
        captured = []

        def review_fn(system, prompt):
            captured.append(prompt)
            return '{"findings": []}', 0.001

        target = self._make_target()
        ctx = {
            "type_definitions": [
                {"name": "msg_header", "file": "include/msg.h",
                 "line": 15, "source": "struct msg_header { uint16_t len; };"},
            ],
        }
        run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=1.0,
            lenses=["type"],
            contexts={"a.c:foo": ctx},
        )
        assert len(captured) == 1
        assert "msg_header" in captured[0]
        assert "include/msg.h" in captured[0]

    def test_callees_in_error_lens(self):
        captured = []

        def review_fn(system, prompt):
            captured.append(prompt)
            return '{"findings": []}', 0.001

        target = self._make_target()
        ctx = {
            "callers": [],
            "callees": [
                {"file": "c.c", "name": "cleanup", "line_start": 5,
                 "signature": "void cleanup(ctx_t *c)"},
            ],
        }
        run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=1.0,
            lenses=["error"],
            contexts={"a.c:foo": ctx},
        )
        assert len(captured) == 1
        assert "c.c:cleanup" in captured[0]

    def test_findings_grounded_and_deduped(self):
        call_idx = [0]

        def review_fn(system, prompt):
            call_idx[0] += 1
            return json.dumps({"findings": [
                {"guard_type": "bounds", "assumed_property": "x < 256",
                 "mechanism": "foo overflow on x",
                 "cwe_class": "CWE-120", "standalone": True,
                 "confidence": "high"},
            ]}), 0.001

        target = self._make_target(
            source="int foo(int x) { char buf[256]; buf[x] = 0; return x; }",
        )
        results = run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=1.0,
        )
        all_w = [w for r in results for w in r.weaknesses]
        assert len(all_w) >= 1
        assert all_w[0]["guard_type"] == "bounds"

    def test_no_context_falls_back_to_callers_source(self):
        captured = []

        def review_fn(system, prompt):
            captured.append(prompt)
            return '{"findings": []}', 0.001

        target = SweepTarget(
            fid="a.c:foo",
            source="int foo(int x) { return x; }",
            callers_source="bar(a.c:10): foo(42);",
            annotation="## foo\n```c\nint foo(int x) { return x; }\n```",
            priority_score=5.0,
            priority_reason="test",
        )
        run_focused_lens_sweep(
            [target], review_fn=review_fn, max_cost_usd=1.0,
            lenses=["caller"],
        )
        assert "bar(a.c:10): foo(42);" in captured[0]
