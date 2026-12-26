"""Tests for core.audit.report — summary report generation."""

from __future__ import annotations

import json
from pathlib import Path

from core.audit.report import (
    _compute_stats,
    _count_remaining_gaps,
    _normalised_gap_count_view,
    _evidence_distribution,
    _find_unrecorded_reads,
    _format_summary,
    format_summary,
    generate_report,
    write_markdown_report,
    write_report,
)


class TestComputeStats:
    def test_counts_statuses(self):
        audit_data = {
            "files": {
                "a.c": {
                    "functions": {
                        "f1": {"status": "clean"},
                        "f2": {"status": "suspicious"},
                        "f3": {"status": "finding"},
                    },
                },
                "b.c": {
                    "functions": {
                        "g1": {"status": "clean"},
                        "g2": {"status": "error"},
                    },
                },
            },
        }
        stats = _compute_stats(audit_data)
        assert stats["reviewed"] == 5
        assert stats["clean"] == 2
        assert stats["suspicious"] == 1
        assert stats["finding"] == 1
        assert stats["error"] == 1

    def test_empty(self):
        stats = _compute_stats({"files": {}})
        assert stats["reviewed"] == 0

    def test_mechanical_entries_counted_separately(self):
        # The observed contradiction: report said 14 reviewed /
        # 8 suspicious, console said 9 / 3 — five post-loop mechanical
        # journal entries were silently counted as LLM reviews. One
        # rule now: reviewed = LLM reviews; mechanical stated apart.
        audit_data = {
            "functions_analysed": (
                [
                    {"file": "a.c", "function": f"f{i}", "status": "clean"}
                    for i in range(6)
                ]
                + [
                    {"file": "a.c", "function": f"s{i}",
                     "status": "suspicious"}
                    for i in range(3)
                ]
                + [
                    {"file": "b.c", "function": f"m{i}",
                     "status": "suspicious", "mechanical": True}
                    for i in range(5)
                ]
            ),
        }
        stats = _compute_stats(audit_data)
        assert stats["reviewed"] == 9
        assert stats["suspicious"] == 3
        assert stats["mechanical"] == 5

    def test_mechanical_share_stated_in_summary(self):
        report = {
            "stats": {
                "reviewed": 9, "clean": 6, "suspicious": 3,
                "finding": 0, "error": 0, "mechanical": 5,
            },
            "findings_count": 0,
            "gaps_remaining": 0,
            "findings": [],
        }
        summary = _format_summary(report)
        assert "Functions LLM-reviewed: 9 (+5 mechanical post-loop)" in summary
        assert "Suspicious: 3" in summary

    def test_load_review_state_marks_mechanical_entries(self, monkeypatch):
        from core.coverage.journal import ReviewJournalEntry

        from core.audit import journal as journal_mod
        from core.audit.report import _load_review_state

        def _entry(func, *, strategies=(), body=""):
            return ReviewJournalEntry(
                run_id="owned", file="a.c", function=func, verdict="suspicious",
                source_hash="h", strategies=list(strategies), body=body,
                line_start=1, ts="2026-01-01T00:00:00Z",
            )

        entries = {
            "a.c:llm": _entry("llm", strategies=["taint"], body="deep dive"),
            "a.c:mech": _entry(
                "mech",
                strategies=["post-loop-mechanical"],
                body="[mechanical] resource exhaustion",
            ),
        }
        monkeypatch.setattr(
            journal_mod, "load_entries",
            lambda out_dir: list(entries.values()),
        )
        state = _load_review_state(Path("/nonexistent"))
        by_name = {
            f["function"]: f for f in state["functions_analysed"]
        }
        assert by_name["llm"]["mechanical"] is False
        assert by_name["mech"]["mechanical"] is True

    def test_load_review_state_carries_site_span(self, monkeypatch):
        # The verdict-override join binds a finding's line to the
        # journal site whose span contains it — the records must
        # carry both span ends, not just line_start.
        from core.coverage.journal import ReviewJournalEntry

        from core.audit import journal as journal_mod
        from core.audit.report import _load_review_state

        entry = ReviewJournalEntry(
            run_id="owned", file="a.c", function="f1", verdict="clean",
            source_hash="h", strategies=["taint"], body="deep dive",
            line_start=40, line_end=60, ts="2026-01-01T00:00:00Z",
        )
        monkeypatch.setattr(
            journal_mod, "load_entries", lambda out_dir: [entry],
        )
        state = _load_review_state(Path("/nonexistent"))
        (rec,) = state["functions_analysed"]
        assert rec["line_start"] == 40
        assert rec["line_end"] == 60

    def test_functions_analysed_format(self):
        audit_data = {
            "functions_analysed": [
                {"file": "a.c", "function": "f1", "status": "clean"},
                {"file": "a.c", "function": "f2", "status": "finding"},
                {"file": "b.c", "function": "g1", "status": "suspicious"},
            ],
        }
        stats = _compute_stats(audit_data)
        assert stats["reviewed"] == 3
        assert stats["clean"] == 1
        assert stats["finding"] == 1
        assert stats["suspicious"] == 1


class TestCountRemainingGaps:
    def test_basic(self):
        gaps_data = {"count": 10}
        audit_data = {
            "files": {
                "a.c": {"functions": {"f1": {}, "f2": {}, "f3": {}}},
            },
        }
        remaining = _count_remaining_gaps(gaps_data, audit_data)
        assert remaining == 7

    def test_all_covered(self):
        gaps_data = {"count": 3}
        audit_data = {
            "files": {
                "a.c": {"functions": {"f1": {}, "f2": {}, "f3": {}}},
            },
        }
        remaining = _count_remaining_gaps(gaps_data, audit_data)
        assert remaining == 0

    def test_empty_gaps(self):
        remaining = _count_remaining_gaps({}, {"files": {}})
        assert remaining == 0

    def test_functions_analysed_format(self):
        gaps_data = {"count": 10}
        audit_data = {
            "functions_analysed": [
                {"file": "a.c", "function": "f1", "status": "clean"},
                {"file": "a.c", "function": "f2", "status": "finding"},
            ],
        }
        remaining = _count_remaining_gaps(gaps_data, audit_data)
        assert remaining == 8

    def test_mechanical_entries_not_counted_as_reviewed(self):
        """One counting rule with _compute_stats: post-loop mechanical
        journal echoes are not LLM reviews and leave the gap open."""
        gaps_data = {"count": 10}
        audit_data = {
            "functions_analysed": [
                {"file": "a.c", "function": "f1", "status": "clean"},
                {"file": "a.c", "function": "f2", "status": "suspicious",
                 "mechanical": True},
                {"file": "a.c", "function": "f3", "status": "suspicious",
                 "mechanical": True},
            ],
        }
        remaining = _count_remaining_gaps(gaps_data, audit_data)
        assert remaining == 9


class TestNormalisedGapCountView:
    """gaps.json is a run artifact — hostile shapes must degrade, not
    raise out of report generation, and must leave gaps counted as
    remaining (fail toward reporting)."""

    def test_non_dict_artifact_degrades_empty(self):
        assert _normalised_gap_count_view(["not", "a", "dict"]) == {
            "gaps": [], "count": 0,
        }

    def test_string_count_is_coerced(self):
        view = _normalised_gap_count_view({"count": "10", "gaps": None})
        assert view == {"gaps": [], "count": 10}
        # The legacy subtraction arm now sees an int, not a str.
        assert _count_remaining_gaps(view, {"functions_analysed": []}) == 10

    def test_unparseable_count_degrades_to_zero(self):
        view = _normalised_gap_count_view({"count": "many"})
        assert view == {"gaps": [], "count": 0}

    def test_non_dict_rows_are_filtered(self):
        view = _normalised_gap_count_view(
            {"gaps": ["bogus", {"file": "a.c", "name": "f"}]},
        )
        assert view == {"gaps": [{"file": "a.c", "name": "f"}], "count": 1}
        # The per-row .get arm never sees the non-dict row.
        assert _count_remaining_gaps(view, {"functions_analysed": []}) == 1

    def test_negative_count_clamped(self):
        view = _normalised_gap_count_view({"count": -3, "gaps": []})
        assert view == {"gaps": [], "count": 0}

    def test_generate_report_survives_hostile_gaps_json(self, tmp_path):
        (tmp_path / "gaps.json").write_text(
            json.dumps({"count": "10", "gaps": None}),
        )
        report = generate_report(tmp_path)
        assert report["gaps_remaining"] == 10


class TestFormatSummary:
    def test_basic_summary(self):
        report = {
            "stats": {"reviewed": 10, "clean": 7, "suspicious": 2, "finding": 1, "error": 0},
            "findings_count": 1,
            "gaps_remaining": 5,
            "findings": [
                {"title": "Buffer overflow", "file": "a.c", "line": 42, "severity": "high"},
            ],
        }
        summary = _format_summary(report)
        assert "Functions LLM-reviewed: 10" in summary
        assert "Clean: 7" in summary
        assert "Suspicious: 2" in summary
        assert "Finding: 1" in summary
        assert "Buffer overflow" in summary
        assert "Gaps remaining: 5" in summary

    def test_no_findings(self):
        report = {
            "stats": {"reviewed": 5, "clean": 5, "suspicious": 0, "finding": 0, "error": 0},
            "findings_count": 0,
            "gaps_remaining": 0,
            "findings": [],
        }
        summary = _format_summary(report)
        assert "Finding: 0" in summary
        assert "Findings" not in summary.split("Tool-confirmed")[0]


class TestToolchainScreenSurfacing:
    @staticmethod
    def _screen_record(function: str) -> str:
        return json.dumps({
            "rule_id": "audit:toolchain-screen",
            "verdict": "toolchain_glance_screened",
            "file_path": "binary:libx",
            "function": function,
            "dropped": False,
        })

    def test_loader_counts_screen_records(self, tmp_path: Path):
        from core.audit.report import _load_toolchain_screen

        (tmp_path / "suppressions.jsonl").write_text(
            "\n".join([
                self._screen_record("std::vector<int>::push_back(int)"),
                self._screen_record("__cxa_throw"),
                json.dumps({"rule_id": "audit:glance-escalation-cap"}),
            ]) + "\n"
        )
        assert _load_toolchain_screen(tmp_path) == 2

    def test_loader_zero_without_records(self, tmp_path: Path):
        from core.audit.report import _load_toolchain_screen

        assert _load_toolchain_screen(tmp_path) == 0
        (tmp_path / "suppressions.jsonl").write_text(
            json.dumps({"rule_id": "audit:vendored-triage"}) + "\n"
        )
        assert _load_toolchain_screen(tmp_path) == 0

    def test_report_field_and_summary_line(self, tmp_path: Path):
        (tmp_path / "suppressions.jsonl").write_text(
            self._screen_record("std::vector<int>::push_back(int)")
            + "\n"
        )
        report = generate_report(tmp_path)
        assert report["toolchain_glance_screened"] == 1
        assert "Toolchain screen: 1 binary toolchain" in report["summary"]
        assert "by-design name-evidence screen" in report["summary"]

    def test_no_summary_line_without_records(self, tmp_path: Path):
        report = generate_report(tmp_path)
        assert "toolchain_glance_screened" not in report
        assert "Toolchain screen:" not in report["summary"]


class TestGenerateReport:
    def test_basic_report(self, tmp_path: Path):
        # Post-migration: review state comes from the review journal,
        # not coverage-audit.json. Seed two entries and verify the
        # report reads them via ``_load_review_state``.
        from core.coverage.journal import (
            ReviewJournalEntry,
            append_entry,
            now_iso,
        )
        append_entry(tmp_path, ReviewJournalEntry(
            ts=now_iso(), run_id="test", file="a.c", function="f1",
            verdict="clean", source_hash="",
        ))
        append_entry(tmp_path, ReviewJournalEntry(
            ts=now_iso(), run_id="test", file="a.c", function="f2",
            verdict="finding", source_hash="",
        ))
        (tmp_path / "findings.json").write_text(json.dumps([
            {"title": "UAF", "file": "a.c", "line": 10, "severity": "high"},
        ]))
        (tmp_path / "gaps.json").write_text(json.dumps({"count": 5, "gaps": []}))

        report = generate_report(tmp_path)
        assert report["stats"]["reviewed"] == 2
        assert report["findings_count"] == 1
        assert report["gaps_remaining"] == 3
        assert "summary" in report

    def test_empty_run(self, tmp_path: Path):
        report = generate_report(tmp_path)
        assert report["stats"]["reviewed"] == 0
        assert report["findings_count"] == 0


class TestUnrecordedReads:
    def test_finds_unrecorded_functions(self, tmp_path: Path):
        target = tmp_path / "target"
        target.mkdir()
        (target / "a.c").write_text("int f1() {} int f2() {} int f3() {}")

        (tmp_path / "coverage-audit.json").write_text(json.dumps({
            "files": {
                "a.c": {"functions": {"f1": {"status": "clean"}}},
            },
        }))
        (tmp_path / "checklist.json").write_text(json.dumps({
            "files": [
                {
                    "path": "a.c",
                    "items": [
                        {"name": "f1", "kind": "function", "line_start": 1},
                        {"name": "f2", "kind": "function", "line_start": 2},
                        {"name": "f3", "kind": "function", "line_start": 3},
                    ],
                },
            ],
        }))
        (tmp_path / ".reads-manifest").write_text(
            str(target / "a.c") + "\n"
        )

        audit_data = json.loads(
            (tmp_path / "coverage-audit.json").read_text()
        )
        result = _find_unrecorded_reads(tmp_path, audit_data, target)
        assert len(result) == 1
        assert result[0]["file"] == "a.c"
        assert "f2" in result[0]["functions"]
        assert "f3" in result[0]["functions"]
        assert "f1" not in result[0]["functions"]

    def test_no_manifest(self, tmp_path: Path):
        result = _find_unrecorded_reads(tmp_path, {"files": {}}, None)
        assert result == []

    def _checklist_and_target(self, tmp_path: Path) -> Path:
        target = tmp_path / "target"
        target.mkdir()
        (target / "a.c").write_text("int f1() {}")
        (tmp_path / "checklist.json").write_text(json.dumps({
            "files": [
                {
                    "path": "a.c",
                    "items": [
                        {"name": "f1", "kind": "function",
                         "line_start": 1},
                    ],
                },
            ],
        }))
        return target

    def test_fifo_manifest_does_not_block(self, tmp_path: Path):
        # The manifest sits in the sandbox write grant: a planted
        # FIFO wedged report finalize forever on a raw open(). The
        # chokepoint reader refuses non-regular files.
        import os as _os
        import time as _time

        target = self._checklist_and_target(tmp_path)
        _os.mkfifo(tmp_path / ".reads-manifest")
        t0 = _time.monotonic()
        result = _find_unrecorded_reads(tmp_path, {"files": {}}, target)
        assert _time.monotonic() - t0 < 2.0, "FIFO plant blocked finalize"
        assert result == []

    def test_symlink_manifest_not_followed(self, tmp_path: Path):
        # A symlink plant pulled a foreign file into the comparison —
        # the chokepoint reader refuses the link inode.
        target = self._checklist_and_target(tmp_path)
        foreign = tmp_path / "foreign-listing"
        foreign.write_text(str(target / "a.c") + "\n")
        (tmp_path / ".reads-manifest").symlink_to(foreign)
        result = _find_unrecorded_reads(tmp_path, {"files": {}}, target)
        assert result == []

    def test_all_recorded(self, tmp_path: Path):
        target = tmp_path / "target"
        target.mkdir()
        (target / "a.c").write_text("int f1() {}")

        (tmp_path / "coverage-audit.json").write_text(json.dumps({
            "files": {
                "a.c": {"functions": {"f1": {"status": "clean"}}},
            },
        }))
        (tmp_path / "checklist.json").write_text(json.dumps({
            "files": [
                {
                    "path": "a.c",
                    "items": [
                        {"name": "f1", "kind": "function", "line_start": 1},
                    ],
                },
            ],
        }))
        (tmp_path / ".reads-manifest").write_text(
            str(target / "a.c") + "\n"
        )

        audit_data = json.loads(
            (tmp_path / "coverage-audit.json").read_text()
        )
        result = _find_unrecorded_reads(tmp_path, audit_data, target)
        assert result == []

    def test_file_not_in_checklist(self, tmp_path: Path):
        target = tmp_path / "target"
        target.mkdir()
        (target / "b.c").write_text("int g1() {}")

        (tmp_path / "coverage-audit.json").write_text(json.dumps({
            "files": {},
        }))
        (tmp_path / "checklist.json").write_text(json.dumps({
            "files": [
                {
                    "path": "a.c",
                    "items": [
                        {"name": "f1", "kind": "function", "line_start": 1},
                    ],
                },
            ],
        }))
        (tmp_path / ".reads-manifest").write_text(
            str(target / "b.c") + "\n"
        )

        result = _find_unrecorded_reads(tmp_path, {"files": {}}, target)
        assert result == []

    def test_summary_includes_unrecorded(self):
        report = {
            "stats": {"reviewed": 1, "clean": 1, "suspicious": 0,
                      "finding": 0, "dormant": 0, "error": 0},
            "findings_count": 0,
            "gaps_remaining": 10,
            "findings": [],
            "unrecorded_reads": [
                {"file": "a.c", "functions": ["f2", "f3"]},
            ],
        }
        summary = _format_summary(report)
        assert "Unrecorded reads" in summary
        assert "2 functions" in summary
        assert "a.c" in summary
        assert "--related-to" in summary


class TestWriteReport:
    def test_writes_json(self, tmp_path: Path):
        report = {
            "stats": {"reviewed": 1, "clean": 1},
            "findings_count": 0,
            "gaps_remaining": 0,
            "findings": [],
            "summary": "All clean.",
        }
        path = write_report(report, tmp_path)
        assert path.exists()

        with open(path) as f:
            data = json.load(f)
        assert data["stats"]["reviewed"] == 1
        assert "summary" not in data


class TestFormatSummaryPublic:
    def test_uses_precomputed_summary(self):
        report = {"summary": "All clean."}
        assert format_summary(report) == "All clean."

    def test_delegates_to_format_summary_when_missing(self):
        report = {
            "stats": {
                "reviewed": 5, "clean": 3, "suspicious": 1,
                "finding": 1, "dormant": 0, "error": 0,
            },
            "findings_count": 1,
            "gaps_remaining": 10,
            "findings": [{"severity": "high", "title": "test"}],
        }
        result = format_summary(report)
        assert "5" in result
        assert isinstance(result, str)

    def test_empty_report_returns_string(self):
        result = format_summary({})
        assert isinstance(result, str)


class TestEvidenceDistribution:
    def test_counts_tiers(self):
        findings = [
            {"evidence_tier": "observed_runtime"},
            {"evidence_tier": "xref_backed"},
            {"evidence_tier": "xref_backed"},
            {"evidence_tier": "heuristic"},
        ]
        dist = _evidence_distribution(findings)
        assert dist["observed_runtime"] == 1
        assert dist["xref_backed"] == 2
        assert dist["heuristic"] == 1

    def test_empty(self):
        assert _evidence_distribution([]) == {}

    def test_missing_tier_defaults_to_heuristic(self):
        """Default key is the raw snake_case enum value — the old
        ALL-CAPS default split the count from real (lowercase) tiers."""
        findings = [{"title": "no tier field"}]
        dist = _evidence_distribution(findings)
        assert dist["heuristic"] == 1


class TestWriteMarkdownReport:
    def test_writes_file(self, tmp_path):
        report = {
            "stats": {"reviewed": 100, "clean": 90, "finding": 5,
                       "suspicious": 3, "dormant": 1, "error": 1},
            "findings_count": 5,
            "gaps_remaining": 400,
            "findings": [
                {
                    "id": "FIND-001",
                    "title": "Stack buffer overflow in parse_header",
                    "file": "src/http.c",
                    "line": 87,
                    "depth": "L2",
                    "evidence_tier": "observed_runtime",
                    "severity": "high",
                },
                {
                    "id": "FIND-002",
                    "title": "SQL injection in query_user",
                    "file": "src/db.c",
                    "line": 42,
                    "depth": "L1",
                    "evidence_tier": "xref_backed",
                    "severity": "high",
                },
            ],
        }
        path = write_markdown_report(
            report, tmp_path,
            target_path=Path("/src/project"),
            model="claude-opus-4-6",
            duration_minutes=47,
            cost_usd=412.30,
            capabilities={"joern": True, "frida": False, "r2": True},
            suppressions_count=12,
        )
        assert path.exists()
        content = path.read_text()

        assert "# Audit Report" in content
        assert "/src/project" in content
        assert "claude-opus-4-6" in content
        assert "47 minutes" in content
        assert "$412.30" in content
        assert "100 of 500" in content
        assert "FIND-001" in content
        assert "FIND-002" in content
        # Human output renders Title Case, never the raw enum casing.
        assert "Observed Runtime" in content
        assert "OBSERVED_RUNTIME" not in content
        assert "Xref Backed" in content
        assert "| joern | Yes |" in content
        assert "| frida | No |" in content
        assert "12 findings suppressed" in content

    def test_no_findings(self, tmp_path):
        report = {
            "stats": {"reviewed": 50},
            "findings_count": 0,
            "gaps_remaining": 0,
            "findings": [],
        }
        path = write_markdown_report(report, tmp_path)
        content = path.read_text()
        assert "No findings" in content

    def test_evidence_table(self, tmp_path):
        report = {
            "stats": {},
            "findings": [
                {"evidence_tier": "heuristic", "id": "F1", "title": "a",
                 "file": "a.c", "line": 1, "depth": "L0", "severity": "low"},
                {"evidence_tier": "heuristic", "id": "F2", "title": "b",
                 "file": "b.c", "line": 2, "depth": "L0", "severity": "low"},
            ],
        }
        path = write_markdown_report(report, tmp_path)
        content = path.read_text()
        assert "| Heuristic | 2 |" in content


class TestDarkSurfacing:
    """Dark outcomes must reach the operator: stats, summary, and a
    dedicated report section (previously tallied invisibly)."""

    def test_compute_stats_counts_dark(self):
        audit_data = {
            "functions_analysed": [
                {"file": "a.c", "function": "f1", "status": "dark"},
                {"file": "a.c", "function": "f2", "status": "clean"},
            ],
        }
        stats = _compute_stats(audit_data)
        assert stats["dark"] == 1

    def test_summary_lists_dark_findings(self):
        report = {
            "stats": {"reviewed": 2, "dark": 1},
            "findings_count": 0,
            "gaps_remaining": 0,
            "findings": [],
            "dark_findings": [
                {"title": "auth bypass in role check",
                 "file": "auth.py", "line": 12},
            ],
        }
        text = _format_summary(report)
        assert "Dark: 1" in text
        assert "need concrete verification" in text
        assert "auth bypass in role check" in text
        assert "/validate" in text

    def test_markdown_report_dark_section(self, tmp_path):
        report = {
            "stats": {},
            "findings": [],
            "dark_findings": [
                {"title": "auth bypass in role check",
                 "file": "auth.py", "line": 12},
            ],
        }
        path = write_markdown_report(report, tmp_path)
        content = path.read_text()
        assert "## Dark findings (1)" in content
        assert "needs_validation" in content
        assert "auth bypass in role check" in content

    def test_generate_report_loads_dark_from_graded_export(self, tmp_path):
        graded = {
            "findings": [
                {"status": "dark", "title": "idor in order lookup",
                 "file": "orders.py", "line": 4},
                {"status": "finding", "title": "overflow",
                 "file": "a.c", "line": 9},
            ],
            "stats": {"total": 2},
        }
        (tmp_path / "findings-graded.json").write_text(json.dumps(graded))
        report = generate_report(tmp_path)
        dark = report.get("dark_findings", [])
        assert len(dark) == 1
        assert dark[0]["title"] == "idor in order lookup"


class TestRemainingGapsSetDifference:
    """gaps_remaining is a SET difference over gap items, never an
    arithmetic subtraction — a 46-hour run reported '0 gaps left'
    over ~2,300 untouched priority-0 functions because journal
    reviews outside the gap list outnumbered the gap count."""

    def test_unreviewed_gap_counts_despite_review_surplus(self):
        from core.audit.report import _count_remaining_gaps
        gaps_data = {
            "count": 2,
            "gaps": [
                {"file": "a.c", "name": "reviewed_fn", "line_start": 10},
                {"file": "b.c", "name": "selected", "line_start": 234},
            ],
        }
        audit_data = {"functions_analysed": [
            {"file": "a.c", "function": "reviewed_fn",
             "line_start": 10, "status": "clean"},
            # Surplus reviews NOT in the gap list — pre-fix these
            # subtracted the remainder to zero.
            {"file": "z.c", "function": "extra1",
             "line_start": 1, "status": "clean"},
            {"file": "z.c", "function": "extra2",
             "line_start": 2, "status": "clean"},
        ]}
        assert _count_remaining_gaps(gaps_data, audit_data) == 1

    def test_same_named_prototype_does_not_cover_body(self):
        from core.audit.report import _count_remaining_gaps
        gaps_data = {"count": 1, "gaps": [
            {"file": "r.c", "name": "fn", "line_start": 57},
        ]}
        audit_data = {"functions_analysed": [
            {"file": "r.c", "function": "fn",
             "line_start": 48, "status": "clean"},
        ]}
        assert _count_remaining_gaps(gaps_data, audit_data) == 1

    def test_spanless_record_covers_coarsely(self):
        from core.audit.report import _count_remaining_gaps
        gaps_data = {"count": 1, "gaps": [
            {"file": "a.c", "name": "f", "line_start": 3},
        ]}
        audit_data = {"functions_analysed": [
            {"file": "a.c", "function": "f", "status": "clean"},
        ]}
        assert _count_remaining_gaps(gaps_data, audit_data) == 0

    def test_legacy_gapless_shape_keeps_arithmetic(self):
        from core.audit.report import _count_remaining_gaps
        assert _count_remaining_gaps(
            {"count": 5},
            {"functions_analysed": [
                {"file": "a.c", "function": "f", "status": "clean"}]},
        ) == 4


class TestEdgeObligationsBlock:
    """_load_edge_obligations journal join — latest verdict per edge."""

    @staticmethod
    def _write_obligations(out_dir: Path) -> None:
        (out_dir / "edge-obligations.json").write_text(json.dumps({
            "tier1": [{
                "caller_file": "src/a.c", "caller": "caller_fn",
                "callee_file": "src/b.c", "callee": "callee_fn",
            }],
            "tier2": [],
            "blind_spots": [],
        }))

    @staticmethod
    def _edge_entry(ts: str, verdict: str):
        from core.audit.edge_review import _edge_callee_id
        from core.coverage.journal import ReviewJournalEntry
        return ReviewJournalEntry(
            ts=ts, run_id="r1", file="src/a.c", function="caller_fn",
            verdict=verdict, source_hash="",
            edge_callee=_edge_callee_id("src/b.c", "callee_fn"),
        )

    def test_re_reviewed_finding_to_clean_drops_stale_row(self, tmp_path):
        from core.audit.report import _load_edge_obligations
        from core.coverage.journal import append_entry
        self._write_obligations(tmp_path)
        append_entry(tmp_path, self._edge_entry(
            "2026-01-01T00:00:00", "finding"))
        append_entry(tmp_path, self._edge_entry(
            "2026-01-02T00:00:00", "clean"))
        block = _load_edge_obligations(tmp_path)
        assert block is not None
        assert "edge_findings" not in block
        assert block["tier1_unreviewed"] == 0

    def test_latest_finding_listed_exactly_once(self, tmp_path):
        from core.audit.report import _load_edge_obligations
        from core.coverage.journal import append_entry
        self._write_obligations(tmp_path)
        append_entry(tmp_path, self._edge_entry(
            "2026-01-01T00:00:00", "clean"))
        append_entry(tmp_path, self._edge_entry(
            "2026-01-02T00:00:00", "finding"))
        block = _load_edge_obligations(tmp_path)
        assert block is not None
        assert block.get("edge_findings") == [{
            "caller": "src/a.c:caller_fn",
            "callee": self._edge_entry("t", "finding").edge_callee,
            "cwe": None,
        }]


class TestFormatSummaryFallback:
    def test_present_summary_returned_without_recompute(self):
        # The fallback must be lazy: with "summary" present the report
        # need not be _format_summary-shaped at all (a stats value the
        # recompute would choke on proves the fallback never ran).
        report = {"summary": "precomputed", "stats": ["not-a-dict"]}
        assert format_summary(report) == "precomputed"


class TestChannelHealthBlockSanitised:
    """trip_reason originates from channel error strings (tool stderr
    that can echo target-derived bytes) persisted in
    tier-diagnostics.json — the summary block must sanitise it and the
    channel name like every sibling block."""

    def _report(self, name: str, reason: str) -> dict:
        return {
            "stats": {
                "reviewed": 1, "clean": 1, "suspicious": 0,
                "finding": 0, "error": 0,
            },
            "findings_count": 0,
            "gaps_remaining": 0,
            "findings": [],
            "channel_health": {
                name: {
                    "tripped": True,
                    "trip_reason": reason,
                    "total_successes": 2,
                    "total_errors": 3,
                    "gated_spends": [],
                },
            },
        }

    def test_hostile_trip_reason_and_name_escaped(self):
        summary = _format_summary(self._report(
            "joern\x1b[2J",
            "query failed: \x1b]0;pwned\x07 /target/a.c",
        ))
        assert "\x1b" not in summary
        assert "\x07" not in summary
        assert "channel unhealthy" in summary

    def test_clean_reason_rendered(self):
        summary = _format_summary(
            self._report("joern", "consecutive dispatch failures"),
        )
        assert "consecutive dispatch failures" in summary
        assert "2 dispatch(es) completed before the trip" in summary


class TestSubstrateSkipBlock:
    """Report honesty block for substrate skips: a tier that could
    not look must be named, with its skip count and dominant
    unmodeled language — and stays silent on unaffected runs."""

    def _tier_diag(self, tmp_path: Path, data: dict) -> None:
        (tmp_path / "tier-diagnostics.json").write_text(
            json.dumps(data),
        )

    def test_block_names_tier_count_and_language(self, tmp_path: Path):
        self._tier_diag(tmp_path, {
            "coccinelle": {
                "confirmed": 0, "refuted": 0, "inconclusive": 0,
                "skipped": 283, "errors": 0, "wall_time_s": 0.0,
                "skipped_substrate": 283,
                "substrate_skip_languages": {"php": 280, "unknown": 3},
            },
            "semgrep": {
                "confirmed": 2, "refuted": 5, "inconclusive": 0,
                "skipped": 0, "errors": 0, "wall_time_s": 1.0,
            },
        })
        report = generate_report(tmp_path)
        assert report["substrate_skips"] == {
            "coccinelle": {
                "count": 283,
                "languages": {"php": 280, "unknown": 3},
            },
        }
        summary = report["summary"]
        assert "Substrate skips" in summary
        assert "coccinelle: 283 check(s) skipped" in summary
        assert "`php`" in summary
        assert "Skipped is not refuted" in summary

    def test_no_block_without_substrate_skips(self, tmp_path: Path):
        # Early-exit/health skips alone must not raise the banner.
        self._tier_diag(tmp_path, {
            "coccinelle": {
                "confirmed": 1, "refuted": 2, "inconclusive": 0,
                "skipped": 4, "errors": 0, "wall_time_s": 0.0,
            },
        })
        report = generate_report(tmp_path)
        assert "substrate_skips" not in report
        assert "Substrate skips" not in report["summary"]

    def test_hostile_language_value_escaped(self, tmp_path: Path):
        self._tier_diag(tmp_path, {
            "coccinelle": {
                "confirmed": 0, "refuted": 0, "inconclusive": 0,
                "skipped": 1, "errors": 0, "wall_time_s": 0.0,
                "skipped_substrate": 1,
                # ANSI bytes must be escaped AND an embedded backtick
                # must not terminate the rendered code span (live
                # markdown breakout).
                "substrate_skip_languages": {
                    "php\x1b[2J` **pwned**": 1,
                },
            },
        })
        summary = generate_report(tmp_path)["summary"]
        assert "\x1b" not in summary
        assert "Substrate skips" in summary
        assert "`php" in summary
        # The hostile payload stays inside one code span: no bare
        # backtick from the value survives to close it early.
        line = next(
            ln for ln in summary.splitlines() if "dominant" in ln
        )
        assert line.count("`") == 2
