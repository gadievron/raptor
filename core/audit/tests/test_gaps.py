"""Tests for core.audit.gaps — gap computation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.audit.gaps import (
    PRIORITY_DEAD_CODE,
    PRIORITY_ENTRY_POINT,
    PRIORITY_FULLY_COVERED,
    PRIORITY_NO_TOOL_COVERAGE,
    PRIORITY_PARTIAL_TOOL_COVERAGE,
    _build_sink_reachability,
    compute_gaps,
    load_checklist,
    load_context_map,
    write_gaps,
)


# Fixture target root: a path an unprivileged process CANNOT create
# (making a top-level directory needs root), unlike the previous
# "/tmp/target" — /tmp is world-writable, so any other process on the
# host could materialise the fixture path and flip compute_gaps's
# is_file() probes mid-test.
_TARGET = "/raptor-nonexistent-test-target"


def _sample_checklist():
    return {
        "target_path": _TARGET,
        "files": [
            {
                "path": "src/handler.c",
                "items": [
                    {"name": "parse_request", "line_start": 10, "line_end": 50},
                    {"name": "handle_error", "line_start": 55, "line_end": 70},
                    {"name": "tiny_helper", "line_start": 72, "line_end": 75},
                ],
            },
            {
                "path": "src/auth.c",
                "items": [
                    {"name": "check_password", "line_start": 5, "line_end": 30},
                ],
            },
        ],
    }


def _sample_coverage_records():
    return [
        # Scanner examination: feeds the file-tool priority tiers
        # only — the files{} shape earns no review credit.
        {
            "tool": "semgrep",
            "files": {
                "src/handler.c": {
                    "functions": {
                        "parse_request": {"status": "clean"},
                    },
                },
            },
            "files_examined": ["src/handler.c"],
        },
        # The review lane: a stamped review-grade row suppresses.
        {
            "tool": "llm",
            "functions_analysed": [
                _reviewed_row("src/handler.c", "parse_request"),
            ],
        },
    ]


def _reviewed_row(file, function, tool="llm", **fields):
    """A functions_analysed row as a LEGITIMATE writer produces it:
    stamped at creation (core.coverage.journal_mac coverage-row
    domain, tool-bound). The gap fold refuses unstamped hashless
    rows — see test_coverage_record_provenance.py for the tiers."""
    from core.coverage import journal_mac
    row = {"file": file, "function": function, **fields}
    token = journal_mac.mint_coverage_row(row, tool)
    assert token, "hermetic XDG key must be mintable"
    row[journal_mac.TOKEN_KEY] = token
    return row


class TestComputeGaps:
    def test_basic_gaps(self):
        gaps = compute_gaps(_sample_checklist(), [])
        assert len(gaps) == 4

    def test_covered_functions_excluded(self):
        # Legacy projection credit is an explicit compatibility policy.
        gaps = compute_gaps(
            _sample_checklist(), _sample_coverage_records(),
            require_c_foundation=False,
        )
        names = {g["name"] for g in gaps}
        assert "parse_request" not in names
        assert "handle_error" in names
        assert "check_password" in names

    def test_a_file_that_coccinelle_never_finishes_is_reviewed_once(self):
        """The record of the scan stays the same; only the review settles it."""
        scan = {"tool": "coccinelle", "files_examined": [],
                "files_unfinished": ["src/handler.c"]}
        review = {"tool": "llm", "functions_analysed": [
            _reviewed_row("src/handler.c", "parse_request")]}

        def chosen(*records):
            return {gap["name"] for gap in compute_gaps(
                _sample_checklist(), list(records), require_c_foundation=False)}

        assert "parse_request" in chosen(scan)
        assert "parse_request" not in chosen(scan, review)
        assert "parse_request" not in chosen(scan, review, scan)
        examined = {**scan, "files_examined": ["src/handler.c"]}
        assert chosen(scan) == chosen(examined)

    def test_sorted_by_priority(self):
        gaps = compute_gaps(_sample_checklist(), _sample_coverage_records())
        priorities = [g["priority"] for g in gaps]
        assert priorities == sorted(priorities)

    def test_no_tool_coverage_highest_priority(self):
        gaps = compute_gaps(_sample_checklist(), _sample_coverage_records())
        auth_gap = next(g for g in gaps if g["name"] == "check_password")
        assert auth_gap["priority"] == PRIORITY_NO_TOOL_COVERAGE

    def test_partial_coverage_medium_priority(self):
        gaps = compute_gaps(_sample_checklist(), _sample_coverage_records())
        handler_gap = next(g for g in gaps if g["name"] == "handle_error")
        assert handler_gap["priority"] == PRIORITY_PARTIAL_TOOL_COVERAGE

    def test_trivial_function_deprioritized(self):
        gaps = compute_gaps(_sample_checklist(), [])
        tiny_gap = next(g for g in gaps if g["name"] == "tiny_helper")
        assert tiny_gap["priority"] == PRIORITY_FULLY_COVERED

    def test_trivial_entry_point_demoted(self):
        checklist = {
            "files": [
                {
                    "path": "a.c",
                    "items": [
                        {"name": "big_handler", "line_start": 1, "line_end": 100},
                        {"name": "tiny_wrapper", "line_start": 101, "line_end": 104},
                    ],
                },
            ],
        }
        context_map = {
            "entry_points": [
                {"file": "a.c", "name": "big_handler"},
                {"file": "a.c", "name": "tiny_wrapper"},
            ],
        }
        gaps = compute_gaps(checklist, [], context_map=context_map)
        big = next(g for g in gaps if g["name"] == "big_handler")
        tiny = next(g for g in gaps if g["name"] == "tiny_wrapper")
        assert big["priority"] == PRIORITY_ENTRY_POINT
        assert tiny["priority"] == PRIORITY_NO_TOOL_COVERAGE

    def test_strategy_filter(self):
        gaps = compute_gaps(
            _sample_checklist(), [],
            strategy_filter="auth",
        )
        names = {g["name"] for g in gaps}
        assert "check_password" in names
        for g in gaps:
            assert "auth" in g["strategies"]

    def test_budget_limits_results(self):
        gaps = compute_gaps(_sample_checklist(), [], budget=2)
        assert len(gaps) == 2

    def test_strategies_assigned(self):
        gaps = compute_gaps(_sample_checklist(), [])
        for g in gaps:
            assert "general" in g["strategies"]

    def test_context_map_sinks_boost_priority(self):
        context_map = {
            "entry_points": [
                {
                    "file": "src/auth.c",
                    "name": "check_password",
                    "reachable_sinks": ["os.system"],
                },
            ],
        }
        gaps = compute_gaps(
            _sample_checklist(), _sample_coverage_records(),
            context_map=context_map,
        )
        auth_gap = next(g for g in gaps if g["name"] == "check_password")
        assert auth_gap["priority"] <= PRIORITY_NO_TOOL_COVERAGE
        assert "reachable_sinks" in auth_gap

    def test_empty_checklist(self):
        gaps = compute_gaps({}, [])
        assert gaps == []

    def test_all_covered(self):
        records = [{
            "tool": "audit",
            "functions_analysed": [
                _reviewed_row("src/handler.c", "parse_request",
                              tool="audit"),
                _reviewed_row("src/handler.c", "handle_error",
                              tool="audit"),
                _reviewed_row("src/handler.c", "tiny_helper",
                              tool="audit"),
                _reviewed_row("src/auth.c", "check_password",
                              tool="audit"),
            ],
        }]
        gaps = compute_gaps(
            _sample_checklist(), records, require_c_foundation=False,
        )
        assert len(gaps) == 0

    def test_checked_by_no_longer_excludes(self):
        """Post-migration: ``checked_by`` on checklist items is no
        longer consulted by ``compute_gaps``. LLM-review existence
        flows via the coverage store (imported from the review
        journal at run completion), not via checklist mutation.
        A stale ``checked_by`` on a checklist item should NOT
        suppress a gap — otherwise pre-migration state would ghost-
        skip functions after the migration."""
        checklist = {
            "files": [
                {
                    "path": "src/handler.c",
                    "items": [
                        {"name": "f1", "line_start": 1, "line_end": 20},
                        {"name": "f2", "line_start": 25, "line_end": 40,
                         "checked_by": ["audit"]},
                    ],
                },
            ],
        }
        gaps = compute_gaps(checklist, [])
        names = {g["name"] for g in gaps}
        assert "f1" in names
        assert "f2" in names  # not excluded by legacy checked_by

    def test_scope_filters_to_prefix(self):
        gaps = compute_gaps(_sample_checklist(), [], scope="src/auth")
        names = {g["name"] for g in gaps}
        assert "check_password" in names
        assert "parse_request" not in names
        assert "handle_error" not in names

    def test_scope_none_includes_all(self):
        gaps = compute_gaps(_sample_checklist(), [])
        assert len(gaps) == 4

    def test_scope_no_match_returns_empty(self):
        gaps = compute_gaps(_sample_checklist(), [], scope="nonexistent/")
        assert gaps == []

    def test_scope_dot_slash_prefix_matches(self):
        # "./ipc" is the same checklist-relative path as "ipc";
        # unnormalised it matched zero files and the run reported 0
        # gaps — indistinguishable from full coverage.
        for scope in ("./src/auth", "././src/auth", "./src/auth/"):
            gaps = compute_gaps(_sample_checklist(), [], scope=scope)
            assert {g["name"] for g in gaps} == {"check_password"}, scope

    def test_scope_absolute_under_target_matches(self):
        # target_path is _TARGET in _sample_checklist.
        gaps = compute_gaps(
            _sample_checklist(), [], scope=f"{_TARGET}/src/auth",
        )
        assert {g["name"] for g in gaps} == {"check_password"}

    def test_scope_absolute_target_root_means_whole_tree(self):
        for scope in (_TARGET, _TARGET + "/"):
            gaps = compute_gaps(_sample_checklist(), [], scope=scope)
            assert len(gaps) == 4, scope

    def test_scope_absolute_outside_target_errors_loudly(self):
        # An absolute scope that is not under the target can never
        # match a checklist path — silence here read as "0 gaps =
        # fully covered", so it must refuse instead.
        with pytest.raises(ValueError, match="outside"):
            compute_gaps(_sample_checklist(), [], scope="/abs/elsewhere")

    def test_scope_absolute_without_target_path_errors_loudly(self):
        checklist = _sample_checklist()
        checklist.pop("target_path")
        with pytest.raises(ValueError, match="never match"):
            compute_gaps(checklist, [], scope=f"{_TARGET}/src/auth")

    def test_scope_target_root_means_whole_tree(self):
        # "." is the parent of a repo-root file (a top-level
        # index.js / main.c); the prefix matcher can never match it, so a
        # root entry silently excluded EVERY gap — corpus groups with
        # repo-root labels reviewed 0 functions
        # (error:not_reviewed:pin_matched_no_gap).
        for scope in (".", "./", ["."], [".", "src/auth"]):
            gaps = compute_gaps(_sample_checklist(), [], scope=scope)
            assert len(gaps) == 4, scope

    def test_scope_root_basename_naming_real_subdir_is_kept(self, tmp_path):
        """A scope entry spelling the root's basename but naming a REAL
        subdirectory (pkg/pkg/ nesting) must keep scoping that subdir —
        dropping it as a root alias silently excluded its gaps whenever
        other scope entries remained."""
        root = tmp_path / "zlib"
        (root / "zlib").mkdir(parents=True)
        checklist = {
            "target_path": str(root),
            "files": [
                {"path": "zlib/a.c",
                 "items": [{"name": "inner", "line_start": 1, "line_end": 9}]},
                {"path": "src/b.c",
                 "items": [{"name": "outer", "line_start": 1, "line_end": 9}]},
            ],
        }
        gaps = compute_gaps(checklist, [], scope=["zlib", "src"])
        assert {g["file"] for g in gaps} == {"zlib/a.c", "src/b.c"}

    def test_scope_root_basename_proven_alias_means_whole_tree(self, tmp_path):
        """When the root exists and provably has no child of that name,
        the entry is the root alias and still means the whole tree."""
        root = tmp_path / "zlib"
        (root / "src").mkdir(parents=True)
        checklist = {
            "target_path": str(root),
            "files": [
                {"path": "src/b.c",
                 "items": [{"name": "outer", "line_start": 1, "line_end": 9}]},
                {"path": "top.c",
                 "items": [{"name": "main", "line_start": 1, "line_end": 9}]},
            ],
        }
        gaps = compute_gaps(checklist, [], scope=["zlib"])
        assert {g["file"] for g in gaps} == {"src/b.c", "top.c"}

    def test_root_alias_unverifiable_root_is_not_proven(self, tmp_path):
        from core.audit.gaps import _proven_root_alias
        assert _proven_root_alias(tmp_path / "missing-root", "zlib") is False

    def test_binary_absent_deprioritized(self):
        checklist = {
            "files": [
                {
                    "path": "src/handler.c",
                    "items": [
                        {
                            "name": "live_fn",
                            "line_start": 10,
                            "line_end": 50,
                            "metadata": {
                                "binary_oracle": {
                                    "classification": "symbol_present",
                                },
                            },
                        },
                        {
                            "name": "dead_fn",
                            "line_start": 55,
                            "line_end": 100,
                            "metadata": {
                                "binary_oracle": {
                                    "classification": "absent",
                                    # Suppression-grade evidence: the
                                    # priority read applies the same
                                    # tier/suppression_grade discipline
                                    # as the reachability chokepoint.
                                    "binaries": [{"tier": "full"}],
                                },
                            },
                        },
                    ],
                },
            ],
        }
        gaps = compute_gaps(checklist, [])
        live = next(g for g in gaps if g["name"] == "live_fn")
        dead = next(g for g in gaps if g["name"] == "dead_fn")
        assert dead["priority"] == PRIORITY_DEAD_CODE
        assert live["priority"] < dead["priority"]

    def test_binary_absent_without_suppression_grade_not_deprioritized(self):
        # Mirror of core.analysis.reachability.binary_oracle_absent's
        # soundness gate (the authority for the discipline): an
        # ``absent`` classification with no per-binary records, with a
        # symbol-only contributor, or with a guessed-build contributor
        # (suppression_grade false) is not suppression-grade evidence
        # and must NOT deprioritise the function.
        for bo in (
            {"classification": "absent"},
            {"classification": "absent",
             "binaries": [{"tier": "symbol_only"}]},
            {"classification": "absent",
             "binaries": [{"tier": "full", "suppression_grade": False}]},
            {"classification": "absent",
             "binaries": [{"tier": "full"},
                          {"tier": "symbol_only"}]},
        ):
            checklist = {
                "files": [
                    {
                        "path": "src/handler.c",
                        "items": [
                            {
                                "name": "maybe_dead",
                                "line_start": 10,
                                "line_end": 50,
                                "metadata": {"binary_oracle": bo},
                            },
                        ],
                    },
                ],
            }
            gaps = compute_gaps(checklist, [])
            fn = next(g for g in gaps if g["name"] == "maybe_dead")
            assert fn["priority"] != PRIORITY_DEAD_CODE, bo

    def test_binary_absent_sorted_last(self):
        checklist = {
            "files": [
                {
                    "path": "src/handler.c",
                    "items": [
                        {
                            "name": "dead_fn",
                            "line_start": 10,
                            "line_end": 100,
                            "metadata": {
                                "binary_oracle": {
                                    "classification": "absent",
                                    # Suppression-grade evidence: the
                                    # priority read applies the same
                                    # tier/suppression_grade discipline
                                    # as the reachability chokepoint.
                                    "binaries": [{"tier": "full"}],
                                },
                            },
                        },
                        {
                            "name": "normal_fn",
                            "line_start": 110,
                            "line_end": 200,
                        },
                    ],
                },
            ],
        }
        gaps = compute_gaps(checklist, [])
        assert gaps[-1]["name"] == "dead_fn"

    def test_binary_absent_beats_size_and_sink_promotions(self):
        # Oracle-absent code is dead regardless of body size or the
        # sinks it lexically mentions — pre-fix the large-sloc and
        # sink-reachability arms ran first and handed absent
        # functions the TOP tier.
        checklist = {
            "files": [
                {
                    "path": "src/handler.c",
                    "items": [
                        {
                            "name": "huge_dead",
                            "line_start": 1,
                            "line_end": 400,
                            "metadata": {
                                "binary_oracle": {
                                    "classification": "absent",
                                    # Suppression-grade evidence: the
                                    # priority read applies the same
                                    # tier/suppression_grade discipline
                                    # as the reachability chokepoint.
                                    "binaries": [{"tier": "full"}],
                                },
                            },
                        },
                        {
                            "name": "sinky_dead",
                            "line_start": 410,
                            "line_end": 460,
                            "metadata": {
                                "binary_oracle": {
                                    "classification": "absent",
                                    # Suppression-grade evidence: the
                                    # priority read applies the same
                                    # tier/suppression_grade discipline
                                    # as the reachability chokepoint.
                                    "binaries": [{"tier": "full"}],
                                },
                            },
                        },
                    ],
                },
            ],
        }
        context_map = {
            "sinks": [{
                "file": "src/handler.c",
                "function": "sinky_dead",
                "target": "system",
            }],
        }
        gaps = compute_gaps(checklist, [], context_map=context_map)
        for gap in gaps:
            assert gap["priority"] == PRIORITY_DEAD_CODE, gap["name"]

    def test_unmeasured_entry_point_keeps_top_tier(self):
        # sloc == 0 means UNMEASURED (checklist item without a
        # line_end), not trivial — the small-entry demotion must not
        # swallow it. Counterpart of test_trivial_entry_point_demoted
        # (the measured-small direction of the same threshold).
        checklist = {
            "files": [{
                "path": "a.c",
                "items": [{"name": "handler", "line_start": 10}],
            }],
        }
        context_map = {
            "entry_points": [{"file": "a.c", "name": "handler"}],
        }
        gaps = compute_gaps(checklist, [], context_map=context_map)
        assert gaps[0]["name"] == "handler"
        assert gaps[0]["priority"] == PRIORITY_ENTRY_POINT

    def test_degenerate_coverage_record_does_not_crash(self):
        # On-disk records with null files/functions values must
        # degrade to "no coverage from this record", not crash the
        # whole gap computation.
        records = [
            {"tool": "semgrep", "files": None, "files_examined": None},
            {"tool": "audit", "files": {"src/handler.c": None}},
        ]
        gaps = compute_gaps(_sample_checklist(), records)
        assert {g["name"] for g in gaps} == {
            "parse_request", "handle_error", "tiny_helper",
            "check_password",
        }

    def test_function_source_never_reads_outside_target(
        self, tmp_path, monkeypatch,
    ):
        # Absolute checklist paths and symlink escapes must be
        # rejected (treated as unreadable) — pre-fix the raw join let
        # an absolute path read any file on the host into the
        # parser-shape classifier.
        outside = tmp_path / "outside.c"
        outside.write_text("int f(char *p) {\n    return p[0];\n}\n")
        target = tmp_path / "target"
        target.mkdir()
        (target / "link.c").symlink_to(outside)

        captured = []
        import core.audit.parser_shape as ps_mod
        real = ps_mod.parser_shape

        def spy(source, **kw):
            captured.append(source)
            return real(source, **kw)

        monkeypatch.setattr(ps_mod, "parser_shape", spy)

        checklist = {
            "target_path": str(target),
            "files": [
                {
                    "path": str(outside),  # absolute — rejected
                    "items": [
                        {"name": "f", "line_start": 1, "line_end": 3},
                    ],
                },
                {
                    "path": "link.c",  # symlink escape — rejected
                    "items": [
                        {"name": "f", "line_start": 1, "line_end": 3},
                    ],
                },
            ],
        }
        gaps = compute_gaps(checklist, [])
        assert len(gaps) == 2
        assert captured == [None, None]


class TestAnnotationsDirWiring:
    """--annotations-dir on gap computation: stale annotations merge
    in as re-review gaps (the parameter was a documented no-op)."""

    @staticmethod
    def _target_with_annotation(tmp_path):
        target = tmp_path / "target"
        target.mkdir()
        (target / "auth.c").write_text(
            "int f() { return 1; }\n", encoding="utf-8")
        ann_dir = tmp_path / "annotations"
        ann_dir.mkdir()
        # Stored hash cannot match the current source hash prefix.
        (ann_dir / "auth.c.md").write_text(
            "## old_fn\n"
            "<!-- meta: status=clean hash=0000000000 "
            "start_line=1 end_line=1 -->\n\n"
            "Reviewed before the rewrite.\n",
            encoding="utf-8",
        )
        checklist = {
            "target_path": str(target),
            "files": [{
                "path": "auth.c",
                "items": [
                    {"name": "f", "line_start": 1, "line_end": 1},
                ],
            }],
        }
        return checklist, ann_dir

    def test_stale_annotation_merged_as_gap(self, tmp_path):
        from core.audit.gaps import PRIORITY_STALE
        checklist, ann_dir = self._target_with_annotation(tmp_path)
        gaps = compute_gaps(checklist, [], annotations_dir=ann_dir)
        stale = [g for g in gaps if g.get("is_stale")]
        assert [(g["name"], g["priority"]) for g in stale] == [
            ("old_fn", PRIORITY_STALE),
        ]
        # Sorted into the stale tier, ahead of the trivial helper.
        assert gaps[0]["name"] == "old_fn"

    def test_stale_annotation_respects_scope(self, tmp_path):
        checklist, ann_dir = self._target_with_annotation(tmp_path)
        gaps = compute_gaps(
            checklist, [], annotations_dir=ann_dir, scope="other",
        )
        assert gaps == []

    def test_no_annotations_dir_unchanged(self, tmp_path):
        checklist, _ann_dir = self._target_with_annotation(tmp_path)
        gaps = compute_gaps(checklist, [])
        assert not any(g.get("is_stale") for g in gaps)


class TestLoadChecklist:
    def test_load_existing(self, tmp_path: Path):
        checklist_path = tmp_path / "checklist.json"
        data = {"target_path": "/tmp/t", "files": []}
        checklist_path.write_text(json.dumps(data))

        result = load_checklist(tmp_path)
        assert result["target_path"] == "/tmp/t"

    def test_load_missing(self, tmp_path: Path):
        result = load_checklist(tmp_path)
        assert result == {}

    def test_load_malformed_returns_empty(self, tmp_path: Path):
        (tmp_path / "checklist.json").write_text("{not json")
        assert load_checklist(tmp_path) == {}

    def test_load_non_dict_returns_empty(self, tmp_path: Path):
        # A JSON array is corrupt for every consumer that calls .get()
        # on the checklist — the shared accessor normalises it to {}.
        (tmp_path / "checklist.json").write_text("[1, 2, 3]")
        assert load_checklist(tmp_path) == {}

    def test_load_routes_through_shared_accessor(self, tmp_path: Path,
                                                 monkeypatch):
        # The audit read side must share the inventory writers' flock +
        # project-symlink resolution (torn-read protection), and relay
        # the caller's frame_sink so frame provenance survives the hop.
        import core.inventory as inv
        calls = []

        def _spy(output_dir, *, frame_sink=None):
            calls.append((Path(output_dir), frame_sink))
            return {"spied": True}

        def _sink(_tier: str) -> None:
            pass

        monkeypatch.setattr(inv, "read_checklist", _spy)
        assert load_checklist(
            tmp_path, frame_sink=_sink) == {"spied": True}
        assert calls == [(tmp_path, _sink)]

    def test_load_reads_project_checklist_through_symlink(
            self, tmp_path: Path):
        project = tmp_path / "project"
        run_dir = project / "run-001"
        run_dir.mkdir(parents=True)
        (project / "checklist.json").write_text(
            json.dumps({"version": "project-level"}))
        (run_dir / "checklist.json").symlink_to("../checklist.json")

        assert load_checklist(run_dir)["version"] == "project-level"


class TestLoadContextMap:
    def test_load_existing(self, tmp_path: Path):
        cm_path = tmp_path / "context-map.json"
        data = {"entry_points": [], "sink_details": []}
        cm_path.write_text(json.dumps(data))

        result = load_context_map(tmp_path)
        assert result is not None
        assert "entry_points" in result

    def test_load_missing(self, tmp_path: Path):
        result = load_context_map(tmp_path)
        assert result is None


class TestFuzzPriority:
    def test_heavy_fuzz_no_crashes_deprioritized(self):
        fuzz = {
            "files": {
                "src/handler.c": {
                    "functions": {
                        "parse_request": {
                            "iterations": 50_000,
                            "crashes": 0,
                        },
                    },
                },
            },
        }
        gaps = compute_gaps(_sample_checklist(), [], fuzz_coverage=fuzz)
        fuzzed = next(g for g in gaps if g["name"] == "parse_request")
        unfuzzed = next(g for g in gaps if g["name"] == "handle_error")
        assert fuzzed["priority"] >= unfuzzed["priority"]

    def test_fuzz_with_crashes_not_deprioritized(self):
        fuzz = {
            "files": {
                "src/handler.c": {
                    "functions": {
                        "parse_request": {
                            "iterations": 50_000,
                            "crashes": 3,
                        },
                    },
                },
            },
        }
        gaps = compute_gaps(_sample_checklist(), [], fuzz_coverage=fuzz)
        fuzzed = next(g for g in gaps if g["name"] == "parse_request")
        unfuzzed = next(g for g in gaps if g["name"] == "handle_error")
        assert fuzzed["priority"] == unfuzzed["priority"]

    def test_no_fuzz_data_no_change(self):
        gaps_no_fuzz = compute_gaps(_sample_checklist(), [])
        gaps_with_fuzz = compute_gaps(_sample_checklist(), [], fuzz_coverage={})
        assert len(gaps_no_fuzz) == len(gaps_with_fuzz)
        for a, b in zip(gaps_no_fuzz, gaps_with_fuzz):
            assert a["priority"] == b["priority"]


class TestWriteGaps:
    def test_writes_json(self, tmp_path: Path):
        gaps = [{"file": "a.c", "name": "foo", "priority": 0}]
        path = write_gaps(gaps, tmp_path)
        assert path.exists()

        with open(path) as f:
            data = json.load(f)
        assert data["count"] == 1
        assert len(data["gaps"]) == 1


# ``TestMarkChecked`` removed — ``mark_checked`` was deleted at
# Phase-3 completion (annotation → journal migration). Checklist is
# a pure inventory snapshot post-migration; LLM review state lives
# exclusively in the review journal. See amendment §2.


# ---------------------------------------------------------------------------
# Dead-code flag propagation
# ---------------------------------------------------------------------------


def test_lexical_dead_propagated():
    checklist = {
        "files": [{
            "path": "a.py",
            "items": [
                {"name": "dead_fn", "line_start": 5, "line_end": 10,
                 "lexical_dead": True},
                {"name": "live_fn", "line_start": 15, "line_end": 20},
            ],
        }],
    }
    gaps = compute_gaps(checklist, [])
    by_name = {g["name"]: g for g in gaps}
    assert by_name["dead_fn"].get("lexical_dead") is True
    assert "lexical_dead" not in by_name["live_fn"]


def test_module_aborts_on_load_propagated():
    checklist = {
        "files": [{
            "path": "b.py",
            "module_aborts_on_load": {"line": 3, "summary": "raise ImportError"},
            "items": [
                {"name": "before_abort", "line_start": 1, "line_end": 2},
                {"name": "after_abort", "line_start": 5, "line_end": 10},
            ],
        }],
    }
    gaps = compute_gaps(checklist, [])
    by_name = {g["name"]: g for g in gaps}
    assert "module_aborts_on_load" not in by_name["before_abort"]
    assert by_name["after_abort"].get("module_aborts_on_load") is True


def test_module_abort_boundary_function_stays_reviewable():
    """A definition AT the abort line is not proven unreachable — the
    reachability witness uses the strict line > abort_line, and the
    mark demotes the gap to dead, so the boundary must not demote."""
    checklist = {
        "files": [{
            "path": "b.py",
            "module_aborts_on_load": {"line": 3, "summary": "raise ImportError"},
            "items": [
                {"name": "at_abort", "line_start": 3, "line_end": 4},
            ],
        }],
    }
    gaps = compute_gaps(checklist, [])
    assert "module_aborts_on_load" not in gaps[0]
    assert "dead" not in gaps[0]


def test_build_excluded_propagated():
    checklist = {
        "files": [{
            "path": "c.go",
            "build_excluded": {"line": 1, "summary": "//go:build ignore"},
            "items": [
                {"name": "excluded_fn", "line_start": 5, "line_end": 15},
            ],
        }],
    }
    gaps = compute_gaps(checklist, [])
    assert gaps[0].get("build_excluded") is True


def test_dead_flag_set_for_all_dead_code_signals():
    checklist = {
        "files": [
            {
                "path": "a.py",
                "items": [
                    {"name": "lexical", "line_start": 5, "line_end": 10,
                     "lexical_dead": True},
                    {"name": "live", "line_start": 15, "line_end": 20},
                ],
            },
            {
                "path": "b.py",
                "module_aborts_on_load": {"line": 3, "summary": "raise"},
                "items": [
                    {"name": "after_abort", "line_start": 5, "line_end": 10},
                ],
            },
            {
                "path": "c.go",
                "build_excluded": {"line": 1, "summary": "//go:build ignore"},
                "items": [
                    {"name": "excluded", "line_start": 5, "line_end": 15},
                ],
            },
        ],
    }
    gaps = compute_gaps(checklist, [])
    by_name = {g["name"]: g for g in gaps}
    assert by_name["lexical"].get("dead") is True
    assert by_name["after_abort"].get("dead") is True
    assert by_name["excluded"].get("dead") is True
    assert "dead" not in by_name["live"]


class TestCoveredKeyInjectivity:
    """Colon-bearing filenames must not alias another function's
    coverage — the covered-set keys use the injective encoding."""

    def _checklist(self):
        return {
            "target_path": _TARGET,
            "files": [
                {
                    "path": "src/a.c:evil",
                    "items": [
                        {"name": "f", "line_start": 1, "line_end": 20},
                    ],
                },
                {
                    "path": "src/a.c",
                    "items": [
                        {"name": "evil:f", "line_start": 1, "line_end": 20},
                    ],
                },
            ],
        }

    def test_coverage_record_does_not_alias(self):
        records = [{
            "tool": "llm",
            "functions_analysed": [_reviewed_row("src/a.c:evil", "f")],
            "files_examined": ["src/a.c:evil"],
        }]
        gaps = compute_gaps(self._checklist(), records)
        remaining = {(g["file"], g["name"]) for g in gaps}
        assert ("src/a.c", "evil:f") in remaining
        assert ("src/a.c:evil", "f") not in remaining

    def test_journal_fold_does_not_alias(self, tmp_path):
        from core.coverage.journal import ReviewJournalEntry, append_entry, now_iso
        append_entry(tmp_path, ReviewJournalEntry(
            ts=now_iso(),
            run_id="test",
            file="src/a.c:evil",
            function="f",
            verdict="clean",
            source_hash="",
        ))
        gaps = compute_gaps(self._checklist(), [], out_dir=tmp_path)
        remaining = {(g["file"], g["name"]) for g in gaps}
        assert ("src/a.c", "evil:f") in remaining
        assert ("src/a.c:evil", "f") not in remaining


class TestModernRecordCoveredSet:
    """functions_analysed from per-tool records suppresses gaps.

    Pre-fix only the legacy files{...functions{}} shape was parsed, so an
    operator --mark (coverage-llm.json) or a coverage-journal.json review
    never suppressed the reviewed function.
    """

    def test_functions_analysed_suppresses(self):
        records = [{
            "tool": "llm",
            "functions_analysed": [
                _reviewed_row("src/handler.c", "parse_request"),
            ],
        }]
        gaps = compute_gaps(
            _sample_checklist(), records, require_c_foundation=False,
        )
        names = {g["name"] for g in gaps}
        assert "parse_request" not in names
        assert "handle_error" in names

    @pytest.mark.parametrize("tool", ["llm", "audit"])
    def test_default_c_policy_resurfaces_projection_without_changing_history(self, tool):
        records = [{
            "tool": tool,
            "functions_analysed": [
                _reviewed_row("src/handler.c", "parse_request", tool=tool),
            ],
        }]
        original = json.loads(json.dumps(records))

        current = compute_gaps(_sample_checklist(), records)
        legacy = compute_gaps(
            _sample_checklist(), records, require_c_foundation=False,
        )

        assert "parse_request" in {gap["name"] for gap in current}
        assert "parse_request" not in {gap["name"] for gap in legacy}
        assert records == original

    def test_scanned_depth_labels_never_suppress(self):
        # read / understand are llm-extent but scanned depth — review
        # targets, not reviews. Unknown labels are conservative too.
        for tool in ("read", "understand", "mystery-tool"):
            records = [{
                "tool": tool,
                "functions_analysed": [
                    {"file": "src/handler.c", "function": "parse_request"},
                ],
            }]
            gaps = compute_gaps(_sample_checklist(), records)
            assert "parse_request" in {g["name"] for g in gaps}, tool

    def test_files_examined_alone_never_suppresses(self):
        records = [{"tool": "llm", "files_examined": ["src/handler.c"]}]
        gaps = compute_gaps(_sample_checklist(), records)
        assert "parse_request" in {g["name"] for g in gaps}

    def test_error_status_entries_do_not_suppress(self):
        records = [{
            "tool": "journal",
            "functions_analysed": [
                {"file": "src/handler.c", "function": "parse_request",
                 "status": "error"},
            ],
        }]
        gaps = compute_gaps(_sample_checklist(), records)
        assert "parse_request" in {g["name"] for g in gaps}


def test_runtime_records_never_suppress_gaps():
    # coverage-fuzz.json carries the nested files{...functions{}} shape
    # for its dedicated consumers AND (post tool-field fix) loads as a
    # coverage record. A fuzzer REACHING a function is reachability
    # evidence, not a review — it must not suppress the gap.
    records = [{
        "tool": "fuzz",
        "files": {"src/handler.c": {"functions": {
            "parse_request": {"reached": True, "iterations": 5},
        }}},
        "files_examined": ["src/handler.c"],
        "functions_analysed": [
            {"file": "src/handler.c", "function": "parse_request"},
        ],
    }]
    gaps = compute_gaps(_sample_checklist(), records)
    assert "parse_request" in {g["name"] for g in gaps}


class TestFindChecklistItem:
    def _checklist(self, items_key: str = "items"):
        return {"files": [
            {"path": "src/a.c", items_key: [
                {"name": "foo", "line_start": 10, "line_end": 20},
                {"name": "bar", "line_start": 30, "line_end": 40},
            ]},
            {"path": "src/b.c", items_key: [
                {"name": "baz", "line_start": 1, "line_end": 5},
            ]},
        ]}

    def test_finds_item_modern_shape(self):
        from core.audit.gaps import find_checklist_item
        item = find_checklist_item(self._checklist(), "src/a.c", "bar")
        assert item is not None
        assert item["line_start"] == 30

    def test_finds_item_legacy_functions_shape(self):
        from core.audit.gaps import find_checklist_item
        item = find_checklist_item(
            self._checklist("functions"), "src/a.c", "foo",
        )
        assert item is not None
        assert item["line_end"] == 20

    def test_missing_function_returns_none(self):
        from core.audit.gaps import find_checklist_item
        assert find_checklist_item(
            self._checklist(), "src/a.c", "nope",
        ) is None

    def test_missing_file_returns_none(self):
        from core.audit.gaps import find_checklist_item
        assert find_checklist_item(
            self._checklist(), "src/z.c", "foo",
        ) is None

    def test_none_and_empty_checklists(self):
        from core.audit.gaps import find_checklist_item
        assert find_checklist_item(None, "src/a.c", "foo") is None
        assert find_checklist_item({}, "src/a.c", "foo") is None

    def test_first_matching_file_entry_wins(self):
        # Duplicate path entries: only the first is consulted — the
        # break-after-match behaviour every hand-rolled copy had.
        from core.audit.gaps import find_checklist_item
        cl = {"files": [
            {"path": "src/a.c", "items": [{"name": "foo", "line_start": 1}]},
            {"path": "src/a.c", "items": [{"name": "bar", "line_start": 2}]},
        ]}
        assert find_checklist_item(cl, "src/a.c", "bar") is None

    def test_tolerates_non_dict_entries(self):
        from core.audit.gaps import find_checklist_item
        cl = {"files": ["junk", {"path": "src/a.c", "items": [
            "junk", {"name": "foo", "line_start": 1},
        ]}]}
        item = find_checklist_item(cl, "src/a.c", "foo")
        assert item is not None


class TestBuildSinkReachability:
    def test_name_spelled_entry_point(self):
        cm = {"entry_points": [
            {"file": "src/a.c", "name": "handler",
             "reachable_sinks": ["system"]},
        ]}
        assert _build_sink_reachability(cm) == {"src/a.c:handler": ["system"]}

    def test_function_spelled_entry_point(self):
        """The context map carries either "name" or "function" for an
        entry point — the "function" spelling must keep its sinks
        keyed to the function, not to an empty name."""
        cm = {"entry_points": [
            {"file": "src/a.c", "function": "handler",
             "reachable_sinks": ["system"]},
        ]}
        assert _build_sink_reachability(cm) == {"src/a.c:handler": ["system"]}
