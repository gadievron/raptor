"""Tests for the record-only sanitizer-cut scan post-pass."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.testing.module_bindings import patch_module_attribute

pytest.importorskip("tree_sitter")

from core.analysis.sanitizer_cut_postpass import (  # noqa: E402
    _candidate_source_lines,
    _locate_unique_source_line,
    run_postpass,
)
from core.testing.treesitter import requires_ts  # noqa: E402

_SAFE_JAVA = """import org.owasp.encoder.Encode;
import javax.servlet.http.HttpServletRequest;
import java.io.PrintWriter;
public class Test {
    void doPost(HttpServletRequest request, PrintWriter out) {
        String p = request.getParameter("q");
        String safe = Encode.forHtml(p);
        out.println(safe);
    }
}
"""

# Enforcement mechanics use a genuinely constant result; the encoder
# fixture separately verifies that unresolved context is never enforced.
_CONSTANT_JAVA = _SAFE_JAVA.replace('Encode.forHtml(p)', '"owned"')

_UNSAFE_JAVA = """import javax.servlet.http.HttpServletRequest;
import java.io.PrintWriter;
public class Test {
    void doPost(HttpServletRequest request, PrintWriter out) {
        String p = request.getParameter("q");
        out.println(p);
    }
}
"""

_AMBIGUOUS_JAVA = """import org.owasp.encoder.Encode;
import javax.servlet.http.HttpServletRequest;
import java.io.PrintWriter;
public class Test {
    void doPost(HttpServletRequest request, PrintWriter out) {
        String a = request.getParameter("a");
        String b = request.getParameter("b");
        String safe = Encode.forHtml(a);
        out.println(safe);
    }
}
"""


def _sarif(src: Path, *, cwe: str = "cwe-79", sink_line: int = 8,
           rule_id: str = "xss-rule") -> dict:
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Semgrep OSS",
                "rules": [{
                    "id": rule_id,
                    "properties": {"tags": [f"external/cwe/{cwe}"]},
                }],
            }},
            "results": [{
                "ruleId": rule_id,
                "level": "warning",
                "message": {"text": "finding"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": str(src)},
                    "region": {"startLine": sink_line,
                               "endLine": sink_line},
                }}],
            }],
        }],
    }


def _write(tmp_path: Path, source: str, sarif_kwargs: dict | None = None):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    src = repo / "Test.java"
    src.write_text(source)
    sarif_path = tmp_path / "scan.sarif"
    sarif_path.write_text(json.dumps(_sarif(src, **(sarif_kwargs or {}))))
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    return repo, src, sarif_path, out


class TestVerdictRecording:
    def test_encoder_without_context_records_candidate_only(self, tmp_path):
        repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        stats = run_postpass([sarif_path], repo, out)
        assert stats["recorded_suppress"] == 0
        assert stats["recorded_candidate"] == 1
        assert stats["enforced"] == 0 and stats["enforced_findings"] == []
        records = [json.loads(line) for line in (out / "suppressions.jsonl").read_text().splitlines()]
        assert len(records) == 1
        record = records[0]
        assert record["verdict"] == "sanitizer_candidate"
        assert record["dropped"] is False and record["enforced"] is False
        assert record["bindings"]
        assert all("html_text_or_quoted_attribute_sink_context_and_policy"
                   in binding["unverified_source_contracts"] for binding in record["bindings"])

    def test_constant_finding_records_full_proof(self, tmp_path):
        # Re-pinned 2026-08-19: enforcement is the corpus-earned,
        # operator-approved default — a full-proof suppress verdict now
        # records dropped: true and its identity for the scanner filter.
        repo, _, sarif_path, out = _write(tmp_path, _CONSTANT_JAVA)
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["recorded_suppress"] == 1
        assert stats["enforced"] == 1
        assert len(stats["enforced_findings"]) == 1
        records = [
            json.loads(line)
            for line in (out / "suppressions.jsonl").read_text().splitlines()
        ]
        assert len(records) == 1
        assert records[0]["verdict"] == "sanitizer_dominated"
        assert records[0]["dropped"] is True
        assert records[0]["enforced"] is True

    def test_record_only_mode_still_available(self, tmp_path):
        # The pre-flip contract survives behind enforce=False (the
        # scanner's --no-sanitizer-cut-enforce path): evidence only.
        repo, _, sarif_path, out = _write(tmp_path, _CONSTANT_JAVA)
        stats = run_postpass([sarif_path], repo, out, enforce=False)
        assert stats["recorded_suppress"] == 1
        assert stats["enforced"] == 0
        assert stats["enforced_findings"] == []
        records = [
            json.loads(line)
            for line in (out / "suppressions.jsonl").read_text().splitlines()
        ]
        assert records[0]["dropped"] is False
        assert records[0]["enforced"] is False

    def test_enforcement_bounded_by_spec(self, tmp_path, monkeypatch):
        # enforce=True can never exceed the earning contract: with the
        # spec reverted (the one-field rollback), the same call records
        # evidence only. Guards the reversibility promise.
        import dataclasses
        import core.analysis.reach_witness as rw
        reverted = dataclasses.replace(
            rw.VERDICTS["sanitizer_dominated"], earns_suppression=False,
        )
        monkeypatch.setitem(rw.VERDICTS, "sanitizer_dominated", reverted)
        repo, _, sarif_path, out = _write(tmp_path, _CONSTANT_JAVA)
        stats = run_postpass([sarif_path], repo, out, enforce=True)
        assert stats["recorded_suppress"] == 1
        assert stats["enforced"] == 0
        records = [
            json.loads(line)
            for line in (out / "suppressions.jsonl").read_text().splitlines()
        ]
        assert records[0]["dropped"] is False

    @requires_ts("java")
    def test_unsanitized_finding_records_nothing(self, tmp_path):
        repo, _, sarif_path, out = _write(
            tmp_path, _UNSAFE_JAVA, {"sink_line": 6},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["recorded_suppress"] == 0
        assert stats["refused_reasons"].get("no-suppress-verdict") == 1
        assert not (out / "suppressions.jsonl").exists()

    def test_never_mutates_inputs(self, tmp_path):
        repo, src, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        sarif_before = sarif_path.read_bytes()
        src_before = src.read_bytes()
        run_postpass([sarif_path], repo, out)
        assert sarif_path.read_bytes() == sarif_before
        assert src.read_bytes() == src_before


class TestSourceLocator:
    @requires_ts("java")
    def test_multi_source_all_must_suppress(self, tmp_path):
        # Both source candidates are examined; only a is the encoder
        # input. Context remains unverified, and the source-role
        # distinction is checked independently below.
        repo, src, sarif_path, out = _write(
            tmp_path, _AMBIGUOUS_JAVA, {"sink_line": 9},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["recorded_suppress"] == 0
        assert stats["recorded_candidate"] == 1
        assert not (out / "suppressions.jsonl").exists()
        from core.analysis.finding_resolver import ResolvedFinding, resolve_finding
        from core.dataflow.sanitizer_catalog import match_sanitizers_in_cfg

        sources = [resolve_finding({"cwe": "CWE-79", "file_path": str(src),
                                    "source_line": line, "sink_line": 9, "language": "java"})
                   for line in (6, 7)]
        assert all(isinstance(source, ResolvedFinding) for source in sources)
        assert sources[0].source_symbols == frozenset({"a"})
        assert sources[1].source_symbols == frozenset({"b"})
        bindings = match_sanitizers_in_cfg(sources[0].cfg, "CWE-79", "java")
        assert bindings
        assert any(binding.input_symbols == frozenset({"a"})
                   and binding.output_symbols == frozenset({"safe"}) for binding in bindings)

    def test_locator_unique_before_sink(self, tmp_path):
        f = tmp_path / "T.java"
        f.write_text(
            'a\nString p = req.getParameter("x");\nc\nsink\n'
            'String q = req.getParameter("y");\n'
        )
        cache: dict = {}
        assert _locate_unique_source_line(f, 4, "java", cache) == 2
        # both before the sink → not unique, but both are candidates
        assert _locate_unique_source_line(f, 6, "java", cache) is None
        assert _candidate_source_lines(f, 6, "java", cache) == [2, 5]

    def test_dataflow_source_preferred_over_locator(self, tmp_path):
        # Ambiguous file sources, but the SARIF carries codeFlows —
        # the trace's source line must win and the finding evaluates.
        repo = tmp_path / "repo"
        repo.mkdir()
        src = repo / "Test.java"
        src.write_text(_AMBIGUOUS_JAVA)
        sarif = _sarif(src, sink_line=9)
        result = sarif["runs"][0]["results"][0]
        result["codeFlows"] = [{"threadFlows": [{"locations": [
            {"location": {"physicalLocation": {
                "artifactLocation": {"uri": str(src)},
                "region": {"startLine": 6}}}},
            {"location": {"physicalLocation": {
                "artifactLocation": {"uri": str(src)},
                "region": {"startLine": 9}}}},
        ]}]}]
        sarif_path = tmp_path / "scan.sarif"
        sarif_path.write_text(json.dumps(sarif))
        out = tmp_path / "out"
        out.mkdir()
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        # the trace line short-circuits the locator: one candidate only
        assert stats["refused_reasons"].get("no-source-candidates") is None


class TestGating:
    def test_catalog_empty_java_class_examined(self, tmp_path):
        # b21 reverses the old skip: CWE-89 java has an empty catalog
        # (PreparedStatement is structural), but the constant-definers
        # and collection-guard pre-checks suppress WITHOUT call-shaped
        # sanitizers — java findings are examined regardless of
        # catalog coverage. Non-java catalog-empty classes still skip
        # (test_unsupported_language_skipped pins the language gate).
        repo, _, sarif_path, out = _write(
            tmp_path, _SAFE_JAVA, {"cwe": "cwe-89", "rule_id": "sqli"},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1

    def test_unsupported_language_skipped(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        src = repo / "t.js"
        src.write_text("sink(x);\n")
        sarif_path = tmp_path / "scan.sarif"
        sarif_path.write_text(json.dumps(_sarif(src, sink_line=1)))
        out = tmp_path / "out"
        out.mkdir()
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 0

    def test_file_outside_target_refused(self, tmp_path):
        repo, src, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        outside = tmp_path / "elsewhere.java"
        outside.write_text(_SAFE_JAVA)
        sarif_path.write_text(json.dumps(_sarif(outside)))
        stats = run_postpass([sarif_path], repo, out)
        assert stats["refused_reasons"].get(
            "file-outside-target-or-missing") == 1
        assert not (out / "suppressions.jsonl").exists()


class TestBudget:
    def test_zero_budget_skips_everything(self, tmp_path):
        repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        stats = run_postpass([sarif_path], repo, out, budget_seconds=0.0)
        assert stats["budget_exhausted_skips"] == 1
        assert stats["examined"] == 0
        assert not (out / "suppressions.jsonl").exists()

    @requires_ts("java")
    def test_budget_expiry_inside_candidate_loop_skips_finding(
            self, tmp_path, monkeypatch):
        """The wall budget is consulted PER CANDIDATE too: a finding
        whose evaluation is in flight when the budget runs out is
        skipped (never suppressed on partial candidate verdicts).
        Clock: 0 at start and the finding-level check, expired from
        the first candidate check on."""
        import core.analysis.sanitizer_cut_postpass as scp
        repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        ticks = iter([0.0, 0.0])

        def fake_monotonic():
            return next(ticks, 1e9)

        patch_module_attribute(monkeypatch, scp, "time", "monotonic", fake_monotonic)
        stats = run_postpass([sarif_path], repo, out,
                             budget_seconds=180.0)
        assert stats["budget_exhausted_skips"] == 1
        assert stats["recorded_suppress"] == 0
        assert stats["enforced"] == 0
        assert not (out / "suppressions.jsonl").exists()


class TestScannerWiring:
    def test_flag_and_gate_present(self):
        src = (
            Path(__file__).resolve().parents[3]
            / "packages" / "static-analysis" / "scanner.py"
        ).read_text()
        assert '"--no-sanitizer-cut-postpass"' in src
        assert "SANITIZER_CUT_POSTPASS_ENABLED" in src
        assert "not args.no_sanitizer_cut_postpass" in src

    def test_config_default_on(self):
        from core.config import RaptorConfig
        assert RaptorConfig.SANITIZER_CUT_POSTPASS_ENABLED is True

    def test_scanner_hands_over_the_merged_document(self):
        # The scanner just built and wrote combined.sarif — it hands
        # the in-memory document to the post-pass instead of letting
        # it re-read the file.
        src = (
            Path(__file__).resolve().parents[3]
            / "packages" / "static-analysis" / "scanner.py"
        ).read_text()
        assert "preloaded_documents=(" in src
        assert "{str(merged): merged_data} if merged_exists else None" in src


class TestPreloadedDocuments:
    def test_preloaded_document_is_not_reread(self, tmp_path, monkeypatch):
        repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        document = json.loads(sarif_path.read_text())

        import core.sarif.parser as sarif_parser

        def _no_reread(path):
            raise AssertionError("preloaded document must not be re-read")

        monkeypatch.setattr(
            sarif_parser, "parse_sarif_findings_cached", _no_reread)
        stats = run_postpass(
            [sarif_path], repo, out,
            preloaded_documents={str(sarif_path): document})
        # The finding came out of the handed-over document.
        assert stats["examined"] == 1
        # And its parse was published for later consumers of the file.
        sidecar = sarif_path.parent / (
            f".{sarif_path.name}.findings-cache.json")
        cached = json.loads(sidecar.read_text())
        assert len(cached["findings"]) == 1

    def test_unpreloaded_paths_use_the_findings_cache(self, tmp_path,
                                                      monkeypatch):
        repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        import core.sarif.parser as sarif_parser
        calls: list[Path] = []
        real = sarif_parser.parse_sarif_findings_cached
        monkeypatch.setattr(
            sarif_parser, "parse_sarif_findings_cached",
            lambda path: calls.append(path) or real(path))
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert calls == [sarif_path]


class TestConstantGate:
    _TRICK = """import javax.servlet.http.HttpServletRequest;
public class Test {
    void doPost(HttpServletRequest request, java.io.PrintWriter out) {
        String param = request.getParameter("q");
        int num = 106;
        String bar = (7 * 18) + num > 200 ? "safe" : param;
        out.println(bar);
    }
}
"""

    @requires_ts("java")
    def test_dead_branch_ternary_suppresses_via_constancy(self, tmp_path):
        repo, _, sarif_path, out = _write(
            tmp_path, self._TRICK, {"sink_line": 7},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["recorded_suppress"] == 1
        import json as _json
        rec = _json.loads(
            (out / "suppressions.jsonl").read_text().splitlines()[0],
        )
        assert "constant sink argument" in rec["reason"]
        # Re-pinned 2026-08-19: full-proof suppress verdicts enforce by
        # default (corpus-earned, operator-approved).
        assert rec["dropped"] is True

    def test_sibling_arg_inversion_never_suppresses(self, tmp_path):
        src = """import javax.servlet.http.HttpServletRequest;
public class Test {
    void doPost(HttpServletRequest request, java.io.PrintWriter out) {
        String zz = request.getParameter("q");
        String aa = "constant";
        out.printf(aa, zz);
    }
}
"""
        repo, _, sarif_path, out = _write(tmp_path, src, {"sink_line": 6})
        stats = run_postpass([sarif_path], repo, out)
        assert stats["recorded_suppress"] == 0


class TestGrammarAbsentDegradation:
    """Hermetic parser-absent contract (audit-suite degradation
    doctrine): a missing java grammar must degrade LOUDLY — the
    finding lands in the enumerated ``language-unsupported`` refusal
    bucket and one warning names the missing capability. Silent
    fold-in with ``resolver-refused`` would make degraded coverage
    indistinguishable from full coverage."""

    def test_java_grammar_absent_refuses_loudly(
            self, tmp_path, monkeypatch, caplog):
        import logging

        import core.analysis.cfg_builder_java as cbj

        monkeypatch.setattr(cbj, "_get_parser", lambda: None)
        repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        with caplog.at_level(
                logging.WARNING, logger="core.analysis.sanitizer_cut_postpass"):
            stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["recorded_suppress"] == 0
        assert stats["refused_reasons"].get("language-unsupported") == 1
        assert not (out / "suppressions.jsonl").exists()
        warnings = [r.message for r in caplog.records
                    if "grammar not installed" in r.message]
        assert len(warnings) == 1  # once per run, not per finding

    def test_python_leg_needs_no_grammar(self, tmp_path, monkeypatch):
        """The stdlib-ast python leg must be untouched by the probe."""
        import core.analysis.cfg_builder_java as cbj

        monkeypatch.setattr(cbj, "_get_parser", lambda: None)
        repo = tmp_path / "repo"
        repo.mkdir()
        src = repo / "app.py"
        src.write_text(
            "import html\n"
            "def handle():\n"
            "    x = request.args.get('q')\n"
            "    y = html.escape(x)\n"
            "    render(y)\n",
            encoding="utf-8",
        )
        sarif_path = tmp_path / "scan.sarif"
        sarif_path.write_text(json.dumps(_sarif(src, sink_line=5)))
        out = tmp_path / "out"
        out.mkdir()
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["refused_reasons"].get("language-unsupported") is None
        assert stats["recorded_suppress"] == 0
        assert stats["recorded_candidate"] == 1
        assert stats["enforced"] == 0


_WRAPPER_SOURCE_JAVA = """import org.owasp.encoder.Encode;
import java.io.PrintWriter;
public class Test {
    void doPost(Helper scr, PrintWriter out) {
        String p = scr.getTheParameter("q");
        String safe = Encode.forHtml(p);
        out.println(safe);
    }
}
"""


class TestLearnedSourcePatterns:
    """Run-scoped learned wrapper names extend the source locator."""

    def test_wrapper_source_refused_without_learned_names(self, tmp_path):
        repo, _, sarif_path, out = _write(
            tmp_path, _WRAPPER_SOURCE_JAVA, {"sink_line": 7},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["refused_reasons"].get("no-source-candidates") == 1
        assert stats["recorded_suppress"] == 0

    def test_wrapper_source_examined_with_learned_names(self, tmp_path):
        repo, _, sarif_path, out = _write(
            tmp_path, _WRAPPER_SOURCE_JAVA, {"sink_line": 7},
        )
        stats = run_postpass(
            [sarif_path], repo, out,
            extra_source_patterns=["getTheParameter"],
        )
        assert stats["refused_reasons"].get("no-source-candidates") is None
        assert stats["recorded_suppress"] == 0 and stats["recorded_candidate"] == 1
        assert stats["enforced"] == 0
        record = json.loads((out / "suppressions.jsonl").read_text())
        assert record["bindings"]
        assert all("html_text_or_quoted_attribute_sink_context_and_policy"
                   in binding["unverified_source_contracts"] for binding in record["bindings"])
        assert stats["mechanism_counts"]["learned-source-patterns"] == 1

    def test_invalid_learned_names_dropped_not_compiled(self, tmp_path):
        from core.analysis.sanitizer_cut_postpass import (
            _compile_extra_source_patterns,
        )
        pats = _compile_extra_source_patterns(
            ["ok_name", "bad name", "get(", "", None, "x" * 200],
        )
        assert pats == (r"\.ok_name\s*\(",)

    def test_default_behavior_unchanged_without_names(self, tmp_path):
        repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
        base = run_postpass([sarif_path], repo, out)
        assert "learned-source-patterns" not in base["mechanism_counts"]


_ENV_SOURCE_JAVA = """public class Test {
    void run() {
        String data = System.getenv("ADD");
        java.io.File f = new java.io.File(data);
    }
}
"""

_ENV_UNION_JAVA = """public class Test {
    private boolean flag = false;
    void run() {
        String data;
        if (flag) {
            data = System.getenv("ADD");
        } else {
            data = null;
        }
        java.io.File f = new java.io.File(data);
    }
}
"""

_SEPARATOR_UNION_JAVA = """import javax.servlet.http.HttpServletRequest;
public class Test {
    void doPost(HttpServletRequest request) throws Exception {
        String p = request.getParameter("q");
        String data;
        if (p.length() > 2) {
            data = java.io.File.separator;
        } else {
            data = "opt";
        }
        new java.io.FileInputStream(data);
    }
}
"""


class TestTfSystemReadBan:
    """b42 circularity ban: when a finding's own candidate sources
    include a system-read kind, taint-freedom must not discharge such
    reads — measured live as 17 Juliet ground-truth-bad
    environment-source findings suppressed via the TF tier, invisible
    to the damage metric because the records carried no line."""

    def test_env_source_finding_never_suppresses(self, tmp_path):
        repo, _, sarif_path, out = _write(
            tmp_path, _ENV_SOURCE_JAVA,
            {"cwe": "cwe-22", "sink_line": 4, "rule_id": "pathtrav"},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["recorded_suppress"] == 0
        assert not (out / "suppressions.jsonl").exists()
        assert stats["mechanism_counts"].get(
            "taint-free:banned-system-read-source") == 1

    def test_env_union_finding_never_suppresses(self, tmp_path):
        # The b42 union must not resurrect the suppression either:
        # {getenv, null} unions to taint-free ONLY where getenv is not
        # this finding's suspected source.
        repo, _, sarif_path, out = _write(
            tmp_path, _ENV_UNION_JAVA,
            {"cwe": "cwe-22", "sink_line": 10, "rule_id": "pathtrav"},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["recorded_suppress"] == 0

    def test_trace_env_source_banned_in_source_dense_file(self, tmp_path):
        # The trace-classification lookup must not ride the candidate
        # cap: with more than _MAX_CANDIDATE_SOURCES source-shaped
        # lines in the file, the capped view returns nothing, the
        # trace's getenv line classifies as no kind, and the TF tier
        # discharges the finding's own source — the b42 failure mode,
        # back through the trace door.
        env_dense = """public class Test {
    void run() {
        String data = System.getenv("ADD");
        java.io.File f = new java.io.File(data);
    }
    void other(javax.servlet.http.HttpServletRequest r) {
        String a1 = r.getParameter("a1");
        String a2 = r.getParameter("a2");
        String a3 = r.getParameter("a3");
        String a4 = r.getParameter("a4");
        String a5 = r.getParameter("a5");
    }
}
"""
        repo = tmp_path / "repo"
        repo.mkdir()
        src = repo / "Test.java"
        src.write_text(env_dense)
        sarif = _sarif(src, cwe="cwe-22", sink_line=4, rule_id="pathtrav")
        result = sarif["runs"][0]["results"][0]
        result["codeFlows"] = [{"threadFlows": [{"locations": [
            {"location": {"physicalLocation": {
                "artifactLocation": {"uri": str(src)},
                "region": {"startLine": 3}}}},
            {"location": {"physicalLocation": {
                "artifactLocation": {"uri": str(src)},
                "region": {"startLine": 4}}}},
        ]}]}]
        sarif_path = tmp_path / "scan.sarif"
        sarif_path.write_text(json.dumps(sarif))
        out = tmp_path / "out"
        out.mkdir()
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["recorded_suppress"] == 0
        assert stats["mechanism_counts"].get(
            "taint-free:banned-system-read-source") == 1

    def test_candidate_cap_still_bounds_traceless_findings(self, tmp_path):
        # Other direction of the threshold: without a trace, the same
        # source-dense file still refuses on candidate fan-out — the
        # single-line classification fix must not widen enumeration.
        dense = """public class Test {
    void run(javax.servlet.http.HttpServletRequest r) {
        String a1 = r.getParameter("a1");
        String a2 = r.getParameter("a2");
        String a3 = r.getParameter("a3");
        String a4 = r.getParameter("a4");
        String a5 = r.getParameter("a5");
        java.io.File f = new java.io.File(a1);
    }
}
"""
        repo, _, sarif_path, out = _write(
            tmp_path, dense,
            {"cwe": "cwe-22", "sink_line": 8, "rule_id": "pathtrav"},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["refused_reasons"].get("no-source-candidates") == 1

    def test_non_source_tf_union_still_suppresses(self, tmp_path):
        # File.separator is never a locator source kind: a servlet-
        # source finding whose sink value unions {separator, "/opt"}
        # keeps the taint-free suppression.
        repo, _, sarif_path, out = _write(
            tmp_path, _SEPARATOR_UNION_JAVA,
            {"cwe": "cwe-22", "sink_line": 11, "rule_id": "pathtrav"},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["examined"] == 1
        assert stats["recorded_suppress"] == 1
        records = [
            json.loads(line)
            for line in (out / "suppressions.jsonl").read_text().splitlines()
        ]
        # b42 record-line fix: the record must place itself at the
        # sink so line-scoped ground-truth entries can match it.
        assert records[0]["line"] == 11


class TestEnforcementBoundaries:
    """The flip's structural safety pins (operator-approved
    2026-08-19): candidates can never enforce; the SARIF filter is
    conservative and no-op-on-failure."""

    @requires_ts("java")
    def test_candidate_only_never_enforces(self, tmp_path):
        # A candidate_only verdict must record dropped: false even with
        # enforcement on — the enforce=True call is structurally
        # reachable only from the full-proof suppress branch.
        #
        # The fixture must PROVABLY land on candidate_only: the array
        # escapes to an unknown callee between sanitisation and sink,
        # so the cleaned value's identity at the sink is unprovable
        # (the earlier element-direct-read shape graduated to full
        # suppress, which silently skipped every assertion below).
        src = """import javax.servlet.http.HttpServletRequest;
import org.owasp.encoder.Encode;
public class Test {
    void doPost(HttpServletRequest request, java.io.PrintWriter out) {
        String p = request.getParameter("q");
        String[] arr = new String[2];
        arr[0] = Encode.forHtml(p);
        helper(arr);
        out.println(arr[0]);
    }
    void helper(String[] a) { }
}
"""
        repo, _, sarif_path, out = _write(tmp_path, src, {"sink_line": 9})
        stats = run_postpass([sarif_path], repo, out, enforce=True)
        # Precondition, asserted so a gate graduation can never make
        # this test vacuous again.
        assert stats["recorded_candidate"] == 1, (
            f"fixture no longer lands on candidate_only: {stats}"
        )
        assert stats["recorded_suppress"] == 0
        assert stats["enforced"] == 0
        assert stats["enforced_findings"] == []
        import json as _json
        recs = [
            _json.loads(line) for line in
            (out / "suppressions.jsonl").read_text().splitlines()
        ]
        assert recs, "candidate_only verdict must still be recorded"
        assert all(r["dropped"] is False for r in recs)
        assert all(r["enforced"] is False for r in recs)

    def test_filter_removes_exact_match_only(self, tmp_path):
        import json as _json
        from core.analysis.sanitizer_cut_postpass import (
            filter_enforced_from_sarif,
        )
        sarif = tmp_path / "combined.sarif"
        results = [
            {"ruleId": "r1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "src/A.java"},
                "region": {"startLine": 8}}}]},
            {"ruleId": "r1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "src/A.java"},
                "region": {"startLine": 9}}}]},
            {"ruleId": "r2", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "src/A.java"},
                "region": {"startLine": 8}}}]},
        ]
        sarif.write_text(_json.dumps(
            {"runs": [{"results": results}]}), encoding="utf-8")
        removed = filter_enforced_from_sarif(
            sarif, [{"rule_id": "r1", "file": "src/A.java", "line": 8}])
        assert removed == 1
        kept = _json.loads(sarif.read_text())["runs"][0]["results"]
        assert len(kept) == 2
        assert {(r["ruleId"],
                 r["locations"][0]["physicalLocation"]["region"]["startLine"])
                for r in kept} == {("r1", 9), ("r2", 8)}

    def test_filter_bare_basename_never_matches_across_dirs(
            self, tmp_path):
        """Both directions of the suffix-tolerance trade-off. A
        same-rule same-line namesake in a DIFFERENT directory must
        survive when either side is a bare basename — enforcement
        removal is a finding-drop. Legitimate abs-vs-relative drift
        (multi-component suffix) must still match."""
        import json as _json
        from core.analysis.sanitizer_cut_postpass import (
            filter_enforced_from_sarif,
        )
        sarif = tmp_path / "combined.sarif"
        results = [
            # Bare-basename uri, namesake of the enforced x/util.java.
            {"ruleId": "r1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "util.java"},
                "region": {"startLine": 8}}}]},
            # Different-dir namesake of the enforced file.
            {"ruleId": "r1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "other/util.java"},
                "region": {"startLine": 8}}}]},
            # Legitimate deeper-path form of the enforced identity.
            {"ruleId": "r1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "/repo/x/util.java"},
                "region": {"startLine": 8}}}]},
        ]
        sarif.write_text(_json.dumps(
            {"runs": [{"results": results}]}), encoding="utf-8")
        removed = filter_enforced_from_sarif(
            sarif, [{"rule_id": "r1", "file": "x/util.java", "line": 8}])
        assert removed == 1
        kept = _json.loads(sarif.read_text())["runs"][0]["results"]
        uris = {r["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"] for r in kept}
        assert uris == {"util.java", "other/util.java"}

    def test_filter_bare_basename_identity_requires_equality(
            self, tmp_path):
        # The reverse arm: an enforced identity recorded as a bare
        # basename must not remove same-named results across dirs —
        # only the exact-equality arm may fire for it.
        import json as _json
        from core.analysis.sanitizer_cut_postpass import (
            filter_enforced_from_sarif,
        )
        sarif = tmp_path / "combined.sarif"
        results = [
            {"ruleId": "r1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "x/util.java"},
                "region": {"startLine": 8}}}]},
            {"ruleId": "r1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "util.java"},
                "region": {"startLine": 8}}}]},
        ]
        sarif.write_text(_json.dumps(
            {"runs": [{"results": results}]}), encoding="utf-8")
        removed = filter_enforced_from_sarif(
            sarif, [{"rule_id": "r1", "file": "util.java", "line": 8}])
        assert removed == 1
        kept = _json.loads(sarif.read_text())["runs"][0]["results"]
        assert (kept[0]["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"]) == "x/util.java"

    def test_filter_noop_on_malformed_sarif(self, tmp_path):
        from core.analysis.sanitizer_cut_postpass import (
            filter_enforced_from_sarif,
        )
        sarif = tmp_path / "combined.sarif"
        sarif.write_text("not json", encoding="utf-8")
        assert filter_enforced_from_sarif(
            sarif, [{"rule_id": "r", "file": "f", "line": 1}]) == 0
        assert sarif.read_text() == "not json"

    def test_filter_empty_enforced_is_noop(self, tmp_path):
        from core.analysis.sanitizer_cut_postpass import (
            filter_enforced_from_sarif,
        )
        sarif = tmp_path / "combined.sarif"
        sarif.write_text("{}", encoding="utf-8")
        assert filter_enforced_from_sarif(sarif, []) == 0


_TWO_CANDIDATE_SAFE = """import org.owasp.encoder.Encode;
import javax.servlet.http.HttpServletRequest;
import java.io.PrintWriter;
public class Test {
    void doPost(HttpServletRequest request, PrintWriter out) {
        String a = request.getParameter("a");
        a = a + request.getParameter("b");
        String y = Encode.forHtml(a);
        out.println(y);
    }
}
"""


_TWO_CANDIDATE_CONSTANT = _TWO_CANDIDATE_SAFE.replace('Encode.forHtml(a)', '"owned"')


class TestMultiCandidateWitness:
    def test_full_proof_record_carries_every_candidate(self, tmp_path):
        # Two source candidates, both individually proven: the single
        # suppression record used to carry only the LAST candidate's
        # evidence as the whole finding's witness. The aggregate keeps
        # each candidate's source line attributable.
        repo, _, sarif_path, out = _write(
            tmp_path, _TWO_CANDIDATE_CONSTANT, {"sink_line": 9},
        )
        stats = run_postpass([sarif_path], repo, out)
        assert stats["recorded_suppress"] == 1
        recs = [
            json.loads(line) for line in
            (out / "suppressions.jsonl").read_text().splitlines()
        ]
        rec = next(r for r in recs if r["verdict"] == "sanitizer_dominated")
        srcs = rec.get("candidate_sources")
        assert srcs and len(srcs) == 2
        assert {c["source_line"] for c in srcs} == {6, 7}
        assert all(c["reason"] for c in srcs)

    def test_single_candidate_record_stays_flat(self, tmp_path):
        repo, _, sarif_path, out = _write(tmp_path, _CONSTANT_JAVA)
        run_postpass([sarif_path], repo, out)
        recs = [
            json.loads(line) for line in
            (out / "suppressions.jsonl").read_text().splitlines()
        ]
        rec = next(r for r in recs if r["verdict"] == "sanitizer_dominated")
        assert "candidate_sources" not in rec


class TestCappedReads:
    def test_file_growth_after_metadata_probe_refuses(self, tmp_path, monkeypatch):
        import os
        import sys
        import core.analysis.sanitizer_cut_postpass as scp

        target = (tmp_path / "growing.java").resolve()
        target.write_text("class A {}")
        monkeypatch.setattr(scp, "_MAX_SOURCE_READ_BYTES", 64)
        previous = sys.getprofile()
        if previous is not None:
            pytest.skip("profiling hook already owned")
        grew = []

        def grow_after_metadata(frame, event, arg):
            path_probe = (
                event == "return" and frame.f_code is Path.stat.__code__
                and frame.f_locals.get("self") == target
                and frame.f_back.f_code.co_name == "_read_source_capped"
            )
            descriptor_probe = (
                event == "c_return" and arg is os.fstat
                and frame.f_globals.get("__name__") == "core.security.capped_read"
                and frame.f_locals.get("path") == target
            )
            if not grew and (path_probe or descriptor_probe):
                target.write_bytes(b"x" * 65)
                grew.append(True)

        try:
            sys.setprofile(grow_after_metadata)
            result = scp._read_source_capped(target)
        finally:
            sys.setprofile(previous)
        assert grew, "owned source must grow after the actual metadata probe"
        assert result is None

    @pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
    def test_symlink_and_newline_read_semantics(self, tmp_path, newline):
        import core.analysis.sanitizer_cut_postpass as scp

        source = tmp_path / "source.java"
        source.write_bytes(("class A {}" + newline).encode())
        alias = tmp_path / "alias.java"
        alias.symlink_to(source)
        assert scp._read_source_capped(alias) == "class A {}\n"

    def test_oversized_file_reads_as_unreadable(self, tmp_path,
                                                monkeypatch):
        import core.analysis.sanitizer_cut_postpass as scp
        monkeypatch.setattr(scp, "_MAX_SOURCE_READ_BYTES", 64)
        big = tmp_path / "big.java"
        big.write_text("x" * 65)
        assert scp._read_source_capped(big) is None
        # And the kinds scan degrades to the unreadable path (None),
        # which the candidate locator turns into a refusal.
        assert scp._scan_file_for_kinds(big, "java", ()) is None

    def test_in_cap_file_reads_normally(self, tmp_path):
        import core.analysis.sanitizer_cut_postpass as scp
        small = tmp_path / "s.java"
        small.write_text("class A {}")
        assert scp._read_source_capped(small) == "class A {}"


@pytest.mark.parametrize("relative_alias", [False, True])
def test_same_line_distinct_findings_cannot_earn_line_bound_enforcement(tmp_path, relative_alias):
    from copy import deepcopy

    repo, _, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
    document = json.loads(sarif_path.read_text())
    first = document['runs'][0]['results'][0]
    second = deepcopy(first)
    first['locations'][0]['physicalLocation']['region']['startColumn'] = 3
    second['locations'][0]['physicalLocation']['region']['startColumn'] = 30
    if relative_alias:
        second['locations'][0]['physicalLocation']['artifactLocation']['uri'] = 'Test.java'
    document['runs'][0]['results'].append(second)
    sarif_path.write_text(json.dumps(document))
    stats = run_postpass([sarif_path], repo, out)
    assert stats['enforced'] == 0
    assert stats['enforced_findings'] == []
    assert stats['refused_reasons']['ambiguous-sink-location'] == 2
    assert not (out / 'suppressions.jsonl').exists()


def test_duplicate_scan_inputs_do_not_repeat_suppression_proof(tmp_path):
    repo, _, sarif_path, out = _write(tmp_path, _CONSTANT_JAVA)
    stats = run_postpass([sarif_path, sarif_path], repo, out)
    assert stats['examined'] == 1
    assert stats['enforced'] == 1
    records = (out / 'suppressions.jsonl').read_text().splitlines()
    assert len(records) == 1


def test_same_native_id_with_different_paths_is_not_an_exact_duplicate(tmp_path):
    from copy import deepcopy

    repo, src, sarif_path, out = _write(tmp_path, _SAFE_JAVA)
    document = json.loads(sarif_path.read_text())
    first = document['runs'][0]['results'][0]
    first['fingerprints'] = {'matchBasedId/v1': 'reused-native'}
    second = deepcopy(first)
    def flow(line):
        return [{'threadFlows': [{'locations': [
            {'location': {'physicalLocation': {
                'artifactLocation': {'uri': str(src)}, 'region': {'startLine': line},
            }}},
            {'location': first['locations'][0]},
        ]}]}]
    first['codeFlows'] = flow(5)
    second['codeFlows'] = flow(6)
    document['runs'][0]['results'].append(second)
    sarif_path.write_text(json.dumps(document))
    stats = run_postpass([sarif_path], repo, out)
    assert stats['enforced'] == 0
    assert stats['refused_reasons']['ambiguous-sink-location'] == 2
    assert not (out / 'suppressions.jsonl').exists()
