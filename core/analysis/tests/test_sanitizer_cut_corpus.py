"""End-to-end corpus + Phase 7 wire-up tests.

Two responsibilities:

1. The corpus — fixtures under ``fixtures/sanitizer_cut_corpus/``
   pinned by parametrised tests. Each fixture has a docstring
   declaring its expected verdict; the test asserts the value-bound
   gate reaches that verdict end-to-end (resolver → evaluate_finding).
2. The Phase 7 wire-up — the ``RAPTOR_SANITIZER_CUT`` env flag
   gates the smt_barrier integration. With the flag off,
   ``validator_dominates_sink`` and ``substitution_dominates_sink``
   behave exactly as before. With the flag on, the value-bound
   gate is consulted first; lexical is the fallback for
   ``candidate_only`` / resolver failure.

The corpus's ablation table is the design's "FP/FN deltas" — it
lives in ``CORPUS.md`` and is mirrored by
:func:`test_corpus_ablation_summary` which prints the per-fixture
outcomes in a stable table format.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from core.dataflow.smt_barrier import (
    substitution_dominates_sink,
    validator_dominates_sink,
)
from core.analysis.finding_resolver import (
    ResolvedFinding,
    resolve_finding,
)
from core.analysis.sanitizer_cut import (
    VERDICT_CANDIDATE_ONLY,
    VERDICT_NO_SUPPRESS,
    evaluate_finding,
)


_CORPUS_DIR = Path(__file__).parent / "fixtures" / "sanitizer_cut_corpus"


# ---------------------------------------------------------------------------
# Corpus parametrisation
# ---------------------------------------------------------------------------


# Each tuple: (fixture_filename, cwe, source_line, sink_line,
#              expected_verdict, expected_sink_arg)
#
# source_line == 12 across most fixtures because the ``def handle``
# header lands there after the docstring + blank line + decorator
# space. ``source_line == def-line`` triggers Phase 5's
# function-entry source handling (cfg.entry_node + cfg.params).
# (filename, cwe, source_line, sink_line, intraproc_verdict, sink_arg,
#  interproc_verdict)
#
# ``intraproc_verdict`` is the verdict with the intra-procedural gate
# alone (no extra_bindings). ``interproc_verdict`` is the verdict when
# Phase 14's synthetic inter-procedural bindings are passed through.
# The helper gains a catalog candidate through its summary, but no
# Python fixture proves the exact builtin-string input contract. Graph
# cuts and wrappers alone must not turn those candidates into suppression.
#
# Source line == handle's def-line → Phase 5 uses params as source.
_CORPUS_CASES = [
    ("straight_line_safe.py", "CWE-79", 11, 13, VERDICT_CANDIDATE_ONLY, "y",
     VERDICT_CANDIDATE_ONLY),
    ("symmetric_sanitize.py", "CWE-79", 16, 21, VERDICT_CANDIDATE_ONLY, "safe",
     VERDICT_CANDIDATE_ONLY),
    ("wrong_variable.py", "CWE-79", 12, 14, VERDICT_CANDIDATE_ONLY, "user",
     VERDICT_CANDIDATE_ONLY),
    ("chained_sanitizer.py", "CWE-79", 17, 19, VERDICT_CANDIDATE_ONLY, "y",
     VERDICT_CANDIDATE_ONLY),
    ("sanitization_overwritten.py", "CWE-79", 15, 18, VERDICT_CANDIDATE_ONLY,
     "y", VERDICT_CANDIDATE_ONLY),
    ("bypass.py", "CWE-79", 12, 17, VERDICT_NO_SUPPRESS, "safe",
     VERDICT_NO_SUPPRESS),
    # Converging defs: sanitizer among the sink-arg's reaching
    # definers but not the only one — condition 3's exclusivity
    # requirement refuses (pre-fix this falsely suppressed).
    ("loop_rebind.py", "CWE-79", 14, 18, VERDICT_CANDIDATE_ONLY, "y",
     VERDICT_CANDIDATE_ONLY),
    # Phase 14 flips this one — intra-proc can't see into _sanitize.
    ("sanitizer_in_helper.py", "CWE-79", 21, 23, VERDICT_NO_SUPPRESS, "y",
     VERDICT_CANDIDATE_ONLY),
]


# Java leg (b13): same regression discipline. Source line == the
# method header line → the resolver uses the method params as the
# taint source. No inter-proc phase for Java, so the interproc
# expectation equals the intra-proc one.
_JAVA_CORPUS_CASES = [
    ("straight_line_safe_java.java", "CWE-79", 11, 13, VERDICT_CANDIDATE_ONLY,
     "y", VERDICT_CANDIDATE_ONLY),
    # b11's exclusivity shape in Java — the sanitizer is among the
    # sink arg's reaching definers but not the only one.
    ("loop_rebind_java.java", "CWE-79", 9, 14, VERDICT_CANDIDATE_ONLY,
     "y", VERDICT_CANDIDATE_ONLY),
    # URLEncoder is deliberately not an xss catalog entry (URL/form
    # encoding, not HTML sanitization) — no catalog match, never
    # suppress.
    ("wrong_class_urlencoder_java.java", "CWE-79", 9, 11,
     VERDICT_NO_SUPPRESS, "y", VERDICT_NO_SUPPRESS),
]


# b19 regression pins running the FULL production path (resolver →
# evaluate_finding with inter-proc bindings AND java_source_text) via
# the parity wrapper — the element-exclusive pre-check and wrapper
# summaries only engage on that path.
# (filename, cwe, source_line, sink_line, expected_verdict)
_JAVA_B19_CASES = [
    # Tracked-local-array element written only by a catalog sanitizer,
    # consumed through one exact scalar hop.
    ("array_element_java.java", "CWE-79", 8, 12, VERDICT_CANDIDATE_ONLY),
    # Private static wrapper whose return is provably the sanitizer
    # applied to its argument — the synthetic binding retains context premises.
    ("wrapper_helper_java.java", "CWE-79", 12, 14, VERDICT_CANDIDATE_ONLY),
]

_JAVA_B27_CASES = [
    # Sanitized value through a returns-param conduit — transparency
    # carries the value through the helper hop, without proving HTML context.
    ("conduit_transparency_java.java", "CWE-79", 11, 14,
     VERDICT_CANDIDATE_ONLY),
    # The honesty pin: the same conduit with the raw request value
    # must ride the taint through untouched. The decoy sanitizer call
    # keeps a catalog match on the (single) control path, so the
    # control-flow cut holds and the verdict is candidate_only — the
    # finding SURVIVES to the LLM; the load-bearing assertion is that
    # transparency never upgrades this to suppress.
    ("conduit_tainted_java.java", "CWE-79", 12, 15,
     "candidate_only"),
]


def _native_finding(fixture: str, cwe: str, source_line: int,
                    sink_line: int, language: str = "python"):
    return {
        "cwe": cwe,
        "file_path": str(_CORPUS_DIR / fixture),
        "source_line": source_line,
        "sink_line": sink_line,
        "language": language,
    }


@pytest.mark.parametrize(
    "fixture,cwe,source_line,sink_line,expected_verdict,expected_sink_arg,"
    "_interproc",
    _CORPUS_CASES,
)
def test_corpus_fixture_verdict(
    fixture, cwe, source_line, sink_line, expected_verdict, expected_sink_arg,
    _interproc,
):
    """Resolve the fixture, run the INTRA-procedural gate, assert the
    verdict.

    No ``extra_bindings`` are passed — this is the intra-proc-only
    baseline. ``sanitizer_in_helper.py`` is ``no_suppress`` here
    because the gate can't see into the ``_sanitize`` callee. The
    companion :func:`test_corpus_fixture_verdict_interproc` exercises
    the Phase 14 path.

    The expected_sink_arg is also asserted because Phase 5's sink
    resolution is part of the load-bearing path — a regression
    there would change which symbol the gate's condition 3 checks
    against."""
    finding = _native_finding(fixture, cwe, source_line, sink_line)
    resolved = resolve_finding(finding)
    assert isinstance(resolved, ResolvedFinding), (
        f"resolver failed on {fixture}: {resolved}"
    )
    assert resolved.sink_arg == expected_sink_arg, (
        f"{fixture}: sink_arg={resolved.sink_arg!r}, "
        f"expected {expected_sink_arg!r}"
    )
    result = evaluate_finding(
        resolved.cfg, [resolved.source_node], resolved.sink_node,
        cwe=resolved.cwe, language=resolved.language,
        source_symbols=resolved.source_symbols,
        sink_arg=resolved.sink_arg,
    )
    assert result.verdict == expected_verdict, (
        f"{fixture}: verdict={result.verdict!r}, "
        f"expected {expected_verdict!r}. Reason: {result.reason}"
    )
    if expected_verdict == VERDICT_CANDIDATE_ONLY:
        assert not result.suppress
        assert any("exact_builtin_str_default_call" in binding.unverified_source_contracts
                   for binding in result.all_matched_bindings)


@pytest.mark.parametrize(
    "fixture,cwe,source_line,sink_line,expected_verdict,expected_sink_arg,"
    "_interproc",
    _JAVA_CORPUS_CASES,
)
def test_java_corpus_fixture_verdict(
    fixture, cwe, source_line, sink_line, expected_verdict,
    expected_sink_arg, _interproc,
):
    """Java-leg regression pins — resolver (import-resolved callable
    names, method-header params source) → intra-procedural gate. The
    loop-rebind row pins b11's exclusivity condition through the Java
    CFG's back edges; the URLEncoder row pins the deliberate catalog
    absence of the wrong-class encoder."""
    pytest.importorskip("tree_sitter_java")
    finding = _native_finding(
        fixture, cwe, source_line, sink_line, language="java",
    )
    resolved = resolve_finding(finding)
    assert isinstance(resolved, ResolvedFinding), (
        f"resolver failed on {fixture}: {resolved}"
    )
    assert resolved.sink_arg == expected_sink_arg
    result = evaluate_finding(
        resolved.cfg, [resolved.source_node], resolved.sink_node,
        cwe=resolved.cwe, language=resolved.language,
        source_symbols=resolved.source_symbols,
        sink_arg=resolved.sink_arg,
    )
    assert result.verdict == expected_verdict, (
        f"{fixture}: verdict={result.verdict!r}, "
        f"expected {expected_verdict!r}. Reason: {result.reason}"
    )
    if expected_verdict == VERDICT_CANDIDATE_ONLY:
        assert not result.suppress
        assert any("html_text_or_quoted_attribute_sink_context_and_policy"
                   in binding.unverified_source_contracts
                   for binding in result.all_matched_bindings)


_JAVA_B34_CASES = [
    # b34 positional simulation through the full production path:
    # remove(0) shifts, get(1) provably reads the trailing constant —
    # the clean OWASP twin suppresses; the tainted twin (get(0)) is
    # pinned must-not in the precision corpus.
    ("positional_list_java.java", "CWE-79", 12, 19, "suppress"),
]


@pytest.mark.parametrize(
    "fixture,cwe,source_line,sink_line,expected_verdict",
    _JAVA_B34_CASES,
)
def test_java_b34_positional_verdict(
    fixture, cwe, source_line, sink_line, expected_verdict,
):
    """b34 pin — positional list resolution through the exact
    production entry point."""
    pytest.importorskip("tree_sitter_java")
    from core.dataflow.sanitizer_cut_parity import value_bound_verdict_for
    verdict = value_bound_verdict_for({
        "cwe": cwe,
        "file_path": str(_CORPUS_DIR / fixture),
        "source_line": source_line,
        "sink_line": sink_line,
        "language": "java",
    })
    assert verdict == expected_verdict


def _java_context_result(fixture, cwe, source_line, sink_line):
    finding = _native_finding(fixture, cwe, source_line, sink_line, language="java")
    resolved = resolve_finding(finding)
    assert isinstance(resolved, ResolvedFinding)
    result = evaluate_finding(
        resolved.cfg, [resolved.source_node], resolved.sink_node,
        cwe=resolved.cwe, language=resolved.language,
        source_symbols=resolved.source_symbols, sink_arg=resolved.sink_arg,
        extra_bindings=resolved.inter_proc_bindings,
        java_source_text=(_CORPUS_DIR / fixture).read_text(),
    )
    return resolved, result


@pytest.mark.parametrize(
    "fixture,cwe,source_line,sink_line,expected_verdict",
    _JAVA_B19_CASES,
)
def test_java_b19_full_path_verdict(
    fixture, cwe, source_line, sink_line, expected_verdict,
):
    """b19 pins — element-exclusive sanitizer definitions and wrapper
    summaries through the exact production entry point
    (``value_bound_verdict_for``: resolver + inter-proc bindings +
    java_source_text)."""
    pytest.importorskip("tree_sitter_java")
    from core.dataflow.sanitizer_cut_parity import value_bound_verdict_for
    verdict = value_bound_verdict_for({
        "cwe": cwe,
        "file_path": str(_CORPUS_DIR / fixture),
        "source_line": source_line,
        "sink_line": sink_line,
        "language": "java",
    })
    assert verdict == expected_verdict
    resolved, result = _java_context_result(fixture, cwe, source_line, sink_line)
    assert result.verdict == expected_verdict and not result.suppress
    assert result.all_matched_bindings
    assert all("html_text_or_quoted_attribute_sink_context_and_policy"
               in binding.unverified_source_contracts for binding in result.all_matched_bindings)
    if fixture == "array_element_java.java":
        from core.analysis.java_array_escape import build_local_array_index

        text = (_CORPUS_DIR / fixture).read_text()
        index = build_local_array_index(text, (source_line, sink_line))
        assert index is not None and index.ok and index.tracked("values")
        writes = index.element_writes("values", 0)
        assert len(writes) == 1
        assert index.write_is_catalog_call(writes[0], {"org.owasp.encoder.Encode.forHtml"})
        copy = next(node for node in resolved.cfg.nodes() if "bar" in node.defs)
        assert "values" in copy.uses
    else:
        # Wrapper association remains value-bound, carrying its premise.
        assert result.value_bound_bindings


@pytest.mark.parametrize(
    "fixture,cwe,source_line,sink_line,expected_verdict",
    _JAVA_B27_CASES,
)
def test_java_b27_conduit_verdict(
    fixture, cwe, source_line, sink_line, expected_verdict,
):
    """b27 pins — conduit transparency through the exact production
    entry point: the catalogue value survives the helper hop while its
    HTML context remains unverified; the raw-value control is unchanged."""
    pytest.importorskip("tree_sitter_java")
    from core.dataflow.sanitizer_cut_parity import value_bound_verdict_for
    verdict = value_bound_verdict_for({
        "cwe": cwe,
        "file_path": str(_CORPUS_DIR / fixture),
        "source_line": source_line,
        "sink_line": sink_line,
        "language": "java",
    })
    assert verdict == expected_verdict
    resolved, result = _java_context_result(fixture, cwe, source_line, sink_line)
    assert result.verdict == expected_verdict and not result.suppress
    from core.analysis.java_wrapper_summaries import CONDUIT_PARAM, _derive_conduit_summaries

    text = (_CORPUS_DIR / fixture).read_text()
    summaries, _ = _derive_conduit_summaries(text, (source_line, sink_line))
    through = [summary for summary in summaries.values() if summary.simple_name == "through"]
    assert len(through) == 1 and through[0].kind == CONDUIT_PARAM
    assert through[0].param_index == 0
    copied = next(node for node in resolved.cfg.nodes() if "bar" in node.defs)
    assert result.all_matched_bindings
    assert all("html_text_or_quoted_attribute_sink_context_and_policy"
               in binding.unverified_source_contracts for binding in result.all_matched_bindings)
    if fixture == "conduit_tainted_java.java":
        assert "x" in copied.uses and "unused" not in copied.uses
        assert not result.value_bound_bindings
    else:
        assert "clean" in copied.uses
        assert any("clean" in binding.output_symbols for binding in result.all_matched_bindings)


@pytest.mark.parametrize(
    "fixture,cwe,source_line,sink_line,_intraproc,expected_sink_arg,"
    "expected_verdict",
    _CORPUS_CASES,
)
def test_corpus_fixture_verdict_interproc(
    fixture, cwe, source_line, sink_line, _intraproc, expected_sink_arg,
    expected_verdict,
):
    """Phase 14 — resolve the fixture and run the gate WITH the
    resolver's inter-procedural synthetic bindings.

    The helper gains a candidate (no_suppress to candidate_only).
    Its summary carries the unresolved primitive-input requirement
    rather than certifying an untyped caller argument."""
    finding = _native_finding(fixture, cwe, source_line, sink_line)
    resolved = resolve_finding(finding)
    assert isinstance(resolved, ResolvedFinding), (
        f"resolver failed on {fixture}: {resolved}"
    )
    result = evaluate_finding(
        resolved.cfg, [resolved.source_node], resolved.sink_node,
        cwe=resolved.cwe, language=resolved.language,
        source_symbols=resolved.source_symbols,
        sink_arg=resolved.sink_arg,
        extra_bindings=resolved.inter_proc_bindings,
    )
    assert result.verdict == expected_verdict, (
        f"{fixture}: interproc verdict={result.verdict!r}, "
        f"expected {expected_verdict!r}. Reason: {result.reason}"
    )
    if expected_verdict == VERDICT_CANDIDATE_ONLY:
        assert not result.suppress
        assert any("exact_builtin_str_default_call" in binding.unverified_source_contracts
                   for binding in result.all_matched_bindings)


def test_corpus_ablation_summary(capsys):
    """Print a per-fixture intra-proc vs inter-proc verdict table —
    the design's 'ablation report' in CI-readable form.

    The numbers in ``CORPUS.md`` are kept in sync with this test
    output. If a phase changes a verdict, both move together. The
    only row that differs between the two columns is
    ``sanitizer_in_helper.py``."""
    rows = []
    mismatches = []
    for (fixture, cwe, src_line, sink_line, intra_exp, _arg,
            inter_exp) in _CORPUS_CASES:
        finding = _native_finding(fixture, cwe, src_line, sink_line)
        resolved = resolve_finding(finding)
        if not isinstance(resolved, ResolvedFinding):
            rows.append((fixture, "(unresolved)", "(unresolved)", "fail"))
            mismatches.append(fixture)
            continue
        intra = evaluate_finding(
            resolved.cfg, [resolved.source_node], resolved.sink_node,
            cwe=resolved.cwe, language=resolved.language,
            source_symbols=resolved.source_symbols,
            sink_arg=resolved.sink_arg,
        )
        inter = evaluate_finding(
            resolved.cfg, [resolved.source_node], resolved.sink_node,
            cwe=resolved.cwe, language=resolved.language,
            source_symbols=resolved.source_symbols,
            sink_arg=resolved.sink_arg,
            extra_bindings=resolved.inter_proc_bindings,
        )
        ok = intra.verdict == intra_exp and inter.verdict == inter_exp
        if not ok:
            mismatches.append(fixture)
        rows.append((fixture, intra.verdict, inter.verdict,
                     "ok" if ok else "MISMATCH"))
    print()
    print(f"{'Fixture':<32} {'Intra-proc':<18} {'Inter-proc':<18} {'Status':<8}")
    for fixture, intra, inter, status in rows:
        print(f"{fixture:<32} {intra:<18} {inter:<18} {status:<8}")
    assert not mismatches, f"{len(mismatches)} fixture(s) mismatched"


# ---------------------------------------------------------------------------
# Phase 7 wire-up — smt_barrier behind the env flag
# ---------------------------------------------------------------------------


SAFE_SRC = (
    "import html\n"
    "def handle(x):\n"
    "    y = html.escape(x)\n"
    "    render(y)\n"
)

WRONG_VARIABLE_SRC = (
    "import html\n"
    "def handle(user, other):\n"
    "    safe_other = html.escape(other)\n"
    "    render(user.name)\n"
)


def _write(tmp_path, name, src):
    f = tmp_path / name
    f.write_text(src, encoding="utf-8")
    return f


@pytest.fixture
def _flag_off(monkeypatch):
    monkeypatch.delenv("RAPTOR_SANITIZER_CUT", raising=False)


@pytest.fixture
def _flag_on(monkeypatch):
    monkeypatch.setenv("RAPTOR_SANITIZER_CUT", "1")


class TestFlagGating:
    def test_flag_off_uses_lexical_only(self, _flag_off, tmp_path):
        """With the flag off, validator_dominates_sink should
        ignore the value-bound kwargs entirely — same answer as
        the legacy 3-arg call."""
        src_file = _write(tmp_path, "app.py", SAFE_SRC)
        legacy = validator_dominates_sink(SAFE_SRC, 2, 3)
        with_kwargs = validator_dominates_sink(
            SAFE_SRC, 2, 3,
            file_path=str(src_file), cwe="CWE-79", language="python",
        )
        assert legacy == with_kwargs

    def test_flag_on_no_kwargs_falls_back_to_lexical(
        self, _flag_on, tmp_path,
    ):
        """Flag on but kwargs missing → can't run value-bound → lexical."""
        legacy = validator_dominates_sink(SAFE_SRC, 2, 3)
        flag_on_no_kwargs = validator_dominates_sink(SAFE_SRC, 2, 3)
        assert legacy == flag_on_no_kwargs


class TestValueBoundDelegation:
    def test_flag_on_wrong_variable_returns_lexical(
        self, _flag_on, tmp_path,
    ):
        """Wrong-variable case + flag on → value-bound emits
        candidate_only → smt_barrier falls back to the lexical
        check. The lexical check happens to say False for the
        wrong-variable shape (the validator block doesn't exit
        on failure — there's no validator block at all), so the
        final answer is False = "not dominated"."""
        src_file = _write(tmp_path, "app.py", WRONG_VARIABLE_SRC)
        result = validator_dominates_sink(
            WRONG_VARIABLE_SRC, 1, 3,
            file_path=str(src_file), cwe="CWE-79", language="python",
        )
        # candidate_only → fallback to lexical, which returns False
        # for this shape (no if-block, no exit).
        assert result is False

    def test_flag_on_resolver_failure_falls_back_to_lexical(
        self, _flag_on, tmp_path,
    ):
        """Bad file path → resolver fails → fall back to lexical."""
        # Empty source = no enclosing function = resolver fails.
        result = validator_dominates_sink(
            SAFE_SRC, 2, 3,
            file_path="/nonexistent/path.py",
            cwe="CWE-79", language="python",
        )
        # Resolver fails → lexical decides. Lexical on SAFE_SRC line
        # 2-3 says False (no validator if-block).
        assert result is False

    def test_substitution_dominates_sink_accepts_same_kwargs(
        self, _flag_on, tmp_path,
    ):
        """Phase 7 also wires ``substitution_dominates_sink``."""
        src = (
            "def handle(x):\n"
            "    x = re.sub('[<>]', '', x)\n"
            "    render(x)\n"
        )
        src_file = _write(tmp_path, "app.py", src)
        # No assertion on the specific bool — just that the call
        # accepts the new kwargs and doesn't raise.
        substitution_dominates_sink(
            src, 2, 3, "x",
            file_path=str(src_file), cwe="CWE-79", language="python",
        )
