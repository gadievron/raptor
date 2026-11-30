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
        the provisioning failures it was built for."""
        manifest = load_manifest(DEFAULT_MANIFEST)
        patterns = manifest["witness-execution"]["forbidden_skip_patterns"]
        import re
        emitted = [
            # test modules' _requires_gcc marker
            "gcc not available — compile_and_execute needs it",
            # core.build.toolchain.has_libasan gate
            "gcc -fsanitize=address not usable on this host",
            # core.testing.asan.require_asan_runtime
            "ASAN runtime prerequisite: no C++ compiler",
            "ASAN runtime prerequisite: clean ASAN probe did not "
            "compile (exit 1) (compiler: /usr/bin/g++)",
            "ASAN runtime prerequisite: clean ASAN probe failed in "
            "sanitizer startup on every attempt (compiler: /usr/bin/g++)",
        ]
        for reason in emitted:
            assert any(re.search(p, reason) for p in patterns), (
                f"no forbidden pattern matches emitted reason: {reason!r}"
            )

    def test_tier_workflow_invokes_the_gate_on_both_paths(self):
        text = (REPO / ".github" / "workflows" / "_tier.yml").read_text()
        assert text.count("check_required_executed.py") == 2, (
            "both the image and runner paths must run the "
            "required-executed gate"
        )
