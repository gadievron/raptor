"""Required-executed family gate: behavior and manifest closure.

``check_required_executed.py`` exists because a provisioning change
once converted an entire prerequisite-gated test family into skips —
the only dynamic proof of the witness-execution lane silently stopped
running and CI stayed green. These tests pin the gate's semantics on
synthetic junits and tie the committed manifest to reality: its files
must exist, its patterns must match the skip reasons the gated tests
actually emit, and the tier workflow must invoke the gate on both
execution paths.
"""

from __future__ import annotations

import ast
import re
import sys
from contextlib import nullcontext as _path_nullcontext
from pathlib import Path
from unittest.mock import patch as _path_patch

import pytest

REPO = Path(__file__).resolve().parents[2]

with (_path_patch.object(sys, "path", sys.path.copy())
      if "pytest" in sys.modules else _path_nullcontext()):
    sys.path.insert(0, str(REPO / ".github" / "scripts"))
    from check_required_executed import (
        DEFAULT_MANIFEST,
        check_families,
        collect_cases,
        load_manifest,
    )


_FAMILY_FILE = "packages/llm_analysis/tests/test_exploit_verify_execute.py"
_CLASSNAME = "packages.llm_analysis.tests.test_exploit_verify_execute"


def _manifest() -> dict[str, dict]:
    return {
        "witness-execution": {
            "files": [_FAMILY_FILE],
            "forbidden_skip_patterns": ["gcc not available"],
        },
    }


def _junit(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "junit.xml"
    path.write_text(
        '<?xml version="1.0" encoding="utf-8"?><testsuites>'
        f'<testsuite name="pytest" tests="1">{body}</testsuite>'
        "</testsuites>"
    )
    return path


def _case(name: str, skip_message: str | None = None,
          classname: str = _CLASSNAME) -> str:
    inner = ("" if skip_message is None
             else f'<skipped type="pytest.skip" message="{skip_message}"/>')
    return (f'<testcase classname="{classname}" name="{name}" time="0.1">'
            f"{inner}</testcase>")


class TestGateSemantics:
    def test_executed_family_is_clean(self, tmp_path):
        cases = collect_cases(_junit(tmp_path, _case("test_a")))
        violations, notices = check_families(_manifest(), cases, REPO)
        assert violations == []
        assert notices == []

    def test_absent_family_passes_with_notice(self, tmp_path):
        cases = collect_cases(_junit(
            tmp_path, _case("test_a", classname="core.tests.test_other"),
        ))
        violations, notices = check_families(_manifest(), cases, REPO)
        assert violations == []
        assert len(notices) == 1
        assert "not collected" in notices[0]

    def test_fully_skipped_family_fails(self, tmp_path):
        cases = collect_cases(_junit(
            tmp_path,
            _case("test_a", skip_message="some benign platform reason")
            + _case("test_b", skip_message="some benign platform reason"),
        ))
        violations, _ = check_families(_manifest(), cases, REPO)
        assert len(violations) == 1
        assert "all 2 collected test(s) were SKIPPED" in violations[0]

    def test_forbidden_skip_reason_fails_even_with_executions(
        self, tmp_path,
    ):
        cases = collect_cases(_junit(
            tmp_path,
            _case("test_a")
            + _case("test_b", skip_message=(
                "gcc not available — compile_and_execute needs it")),
        ))
        violations, _ = check_families(_manifest(), cases, REPO)
        assert len(violations) == 1
        assert "forbidden provisioning reason" in violations[0]

    def test_benign_skip_beside_execution_is_clean(self, tmp_path):
        cases = collect_cases(_junit(
            tmp_path,
            _case("test_a")
            + _case("test_b", skip_message="POSIX supervisor"),
        ))
        violations, _ = check_families(_manifest(), cases, REPO)
        assert violations == []

    def test_class_nested_testcases_match_the_module(self, tmp_path):
        cases = collect_cases(_junit(
            tmp_path,
            _case("test_a", classname=_CLASSNAME + ".TestSomething"),
        ))
        violations, notices = check_families(_manifest(), cases, REPO)
        assert violations == []
        assert notices == []

    def test_missing_family_file_fails(self, tmp_path):
        manifest = {
            "witness-execution": {
                "files": ["packages/llm_analysis/tests/renamed_away.py"],
                "forbidden_skip_patterns": [],
            },
        }
        cases = collect_cases(_junit(tmp_path, _case("test_a")))
        violations, _ = check_families(manifest, cases, REPO)
        assert len(violations) == 1
        assert "does not exist in the repo" in violations[0]

    def test_unparseable_junit_raises(self, tmp_path):
        bad = tmp_path / "junit.xml"
        bad.write_text("<testsuites><unclosed>")
        with pytest.raises(ValueError, match="cannot read junit XML"):
            collect_cases(bad)

    def test_misshapen_manifest_raises(self, tmp_path):
        bad = tmp_path / "manifest.json"
        bad.write_text('{"family": {"files": []}}')
        with pytest.raises(ValueError, match="non-empty 'files'"):
            load_manifest(bad)


# Skip-reason extraction: the closure test below must compare the
# manifest's forbidden patterns against the reasons the gated sources
# ACTUALLY emit, not hand-copied string literals — a reworded skip
# reason must break the test instead of silently blinding the
# forbidden-pattern leg (which is what catches the partial-skip
# variant, where some tests still execute).

def _constant_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _provisioning_marker_reasons(path: Path) -> list[str]:
    """Reasons from provisioning markers and selected-setup probe skips.

    Call-free platform checks remain benign. Probe calls may appear in a
    skipif condition or directly guard a fixture's literal pytest.skip.
    Fixture probes are imported ASan checks; filesystem skips stay benign.
    Nested definitions are not treated as an executed skip branch.
    """
    reasons = []
    tree = ast.parse(path.read_text())
    asan_probes = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.level == 0
        and node.module == "core.build.toolchain"
        for alias in node.names if alias.name == "has_libasan"
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and any(
                isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
                and inner.func.id in asan_probes for inner in ast.walk(node.test)):
            for statement in node.body:
                call = statement.value if isinstance(statement, ast.Expr) else None
                if (isinstance(call, ast.Call) and call.args
                        and isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name)
                        and call.func.value.id == "pytest"
                        and call.func.attr == "skip"):
                    reason = _constant_str(call.args[0])
                    if reason is not None:
                        reasons.append(reason)
        if not (isinstance(node, ast.Call) and node.args):
            continue
        reason = next((_constant_str(keyword.value)
                       for keyword in node.keywords
                       if keyword.arg == "reason"), None)
        if reason is None:
            continue
        if any(isinstance(inner, ast.Call)
               for inner in ast.walk(node.args[0])):
            reasons.append(reason)
    return list(dict.fromkeys(reasons))


def _return_reason_samples(func: ast.FunctionDef) -> list[str]:
    """Emitted-shape samples of a function's string returns: constants
    verbatim; f-string literal parts kept with an ``X`` filler per
    formatted value."""
    samples = []
    for node in ast.walk(func):
        if isinstance(node, ast.Return) and node.value is not None:
            literal = _constant_str(node.value)
            if literal is not None:
                samples.append(literal)
            elif isinstance(node.value, ast.JoinedStr):
                samples.append("".join(
                    part if part is not None else "X"
                    for part in map(_constant_str, node.value.values)))
    return samples


def _skip_message_samples(tree: ast.Module,
                          reason_samples: list[str]) -> list[str]:
    """Samples of every message a ``*.skip(...)`` call in the tree can
    emit. Constant arguments are taken verbatim; a Name argument is
    resolved through the enclosing function's single assignment; in an
    f-string message the ``{reason}`` field is substituted with each
    probe-reason sample (that field is what the forbidden patterns
    must keep seeing) and other fields become ``X`` fillers. Suffix
    augmentation (``message += ...``) is ignored — the patterns are
    searched, not anchored, so appended hints cannot unmatch them."""

    def joined_samples(node: ast.JoinedStr) -> list[str]:
        def build(reason_fill: str) -> str:
            parts = []
            for part in node.values:
                literal = _constant_str(part)
                if literal is not None:
                    parts.append(literal)
                elif (isinstance(part, ast.FormattedValue)
                      and isinstance(part.value, ast.Name)
                      and part.value.id == "reason"):
                    parts.append(reason_fill)
                else:
                    parts.append("X")
            return "".join(parts)

        return [build(fill) for fill in (reason_samples or ["X"])]

    samples = []
    for func in (n for n in ast.walk(tree)
                 if isinstance(n, ast.FunctionDef)):
        assigns = {}
        for node in ast.walk(func):
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)):
                assigns[node.targets[0].id] = node.value
        for node in ast.walk(func):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "skip" and node.args):
                argument = node.args[0]
                if isinstance(argument, ast.Name):
                    argument = assigns.get(argument.id, argument)
                literal = _constant_str(argument)
                if literal is not None:
                    samples.append(literal)
                elif isinstance(argument, ast.JoinedStr):
                    samples.extend(joined_samples(argument))
    return samples


class TestCommittedManifestClosure:
    def test_manifest_loads_and_files_exist(self):
        manifest = load_manifest(DEFAULT_MANIFEST)
        for family, row in manifest.items():
            for test_file in row["files"]:
                assert (REPO / test_file).is_file(), (
                    f"{family}: {test_file} missing — update "
                    "required_executed_manifest.json with the rename"
                )

    def test_witness_patterns_match_the_real_skip_reasons(self):
        """The forbidden patterns must keep matching the reasons the
        gated code actually emits, or the gate silently stops seeing
        the provisioning failures it was built for. The emitted set is
        extracted from the gated sources themselves (skipif ``reason=``
        literals and probe-guarded setup skips in every manifest test file; ``pytest.skip`` message
        shapes and probe-reason returns in core/testing/asan.py), with
        extraction floors so an AST drift that empties a leg fails
        loudly instead of vacuously passing."""
        manifest = load_manifest(DEFAULT_MANIFEST)
        row = manifest["witness-execution"]
        patterns = row["forbidden_skip_patterns"]

        marker_reasons = []
        for test_file in row["files"]:
            file_reasons = _provisioning_marker_reasons(REPO / test_file)
            assert len(file_reasons) >= 2, (
                f"{test_file}: expected the gcc and libasan provisioning "
                f"reasons, extracted {file_reasons!r}"
            )
            marker_reasons += file_reasons

        asan_tree = ast.parse(
            (REPO / "core" / "testing" / "asan.py").read_text())
        probe = next(node for node in ast.walk(asan_tree)
                     if isinstance(node, ast.FunctionDef)
                     and node.name == "_runtime_unavailable_reason")
        probe_reasons = _return_reason_samples(probe)
        assert len(probe_reasons) >= 5, (
            f"probe-reason extraction collapsed: {probe_reasons!r}"
        )
        skip_messages = _skip_message_samples(asan_tree, probe_reasons)
        assert len(skip_messages) >= 1 + len(probe_reasons), (
            f"skip-message extraction collapsed: {skip_messages!r}"
        )

        for reason in marker_reasons + skip_messages:
            assert any(re.search(p, reason) for p in patterns), (
                f"no forbidden pattern matches emitted reason: {reason!r}"
            )

    def test_tier_workflow_invokes_the_gate_on_both_paths(self):
        text = (REPO / ".github" / "workflows" / "_tier.yml").read_text()
        assert text.count("check_required_executed.py") == 2, (
            "both the image and runner paths must run the "
            "required-executed gate"
        )


@pytest.mark.parametrize("source, expected", [
    ("pytest.mark.skipif(probe(), reason='gcc unavailable')", ["gcc unavailable"]),
    ("from core.build.toolchain import has_libasan as probe\n"
     "if not probe():\n    pytest.skip('libasan unavailable')", ["libasan unavailable"]),
    ("from core.build.toolchain import has_libasan as other_probe\n"
     "if probe():\n    if other_probe():\n        pytest.skip('one reason')", ["one reason"]),
    ("from core.build.toolchain import has_libasan as probe\n"
     "if probe():\n    def later():\n        pytest.skip('not executed')", []),
    ("if sys.platform == 'other':\n    pytest.skip('platform')", []),
    ("if not os.access('/var/tmp', os.W_OK):\n    pytest.skip('/var/tmp not writable')", []),
    ("from .core.build.toolchain import has_libasan as probe\n"
     "if not probe():\n    pytest.skip('relative import')", []),
])
def test_provisioning_reason_extraction_covers_setup_without_duplicates(tmp_path, source, expected):
    path = tmp_path / "probe_reasons.py"
    path.write_text(source)
    assert _provisioning_marker_reasons(path) == expected
