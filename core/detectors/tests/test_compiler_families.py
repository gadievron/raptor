"""Tests for compiler_families.py — CWE-to-diagnostic mapping integrity."""
from __future__ import annotations

import pytest

from core.detectors.compiler_families import (
    COMPILER_CWE_MAP,
    FamilySpec,
    _DIAGNOSTIC_REPORTING_CWES,
    _id_matches,
    compiler_applicable,
    diagnostic_cwe,
    get_compiler_check_role,
)


class TestMapIntegrity:

    def test_all_entries_are_family_specs(self) -> None:
        for cwe, spec in COMPILER_CWE_MAP.items():
            assert isinstance(spec, FamilySpec), f"{cwe} value is not FamilySpec"

    def test_all_entries_have_cwe_prefix(self) -> None:
        for cwe in COMPILER_CWE_MAP:
            assert cwe.startswith("CWE-"), f"bad key: {cwe}"

    def test_gcc_ids_are_tuples_of_strings(self) -> None:
        for cwe, spec in COMPILER_CWE_MAP.items():
            assert isinstance(spec.gcc_ids, tuple), f"{cwe} gcc_ids not tuple"
            for gid in spec.gcc_ids:
                assert isinstance(gid, str), f"{cwe} gcc_ids has non-str: {gid}"

    def test_clang_ids_are_tuples_of_strings(self) -> None:
        for cwe, spec in COMPILER_CWE_MAP.items():
            assert isinstance(spec.clang_ids, tuple), f"{cwe} clang_ids not tuple"
            for cid in spec.clang_ids:
                assert isinstance(cid, str), f"{cwe} clang_ids has non-str: {cid}"

    def test_no_empty_family(self) -> None:
        for cwe, spec in COMPILER_CWE_MAP.items():
            assert spec.gcc_ids or spec.clang_ids, (
                f"{cwe} has neither GCC nor Clang IDs"
            )

    def test_clang_engine_valid(self) -> None:
        for cwe, spec in COMPILER_CWE_MAP.items():
            assert spec.clang_engine in ("analyze", "warning"), (
                f"{cwe} clang_engine={spec.clang_engine!r}"
            )


class TestNewCweEntries:

    @pytest.mark.parametrize("cwe", [
        "CWE-590", "CWE-762", "CWE-562", "CWE-675",
        "CWE-772", "CWE-468", "CWE-672", "CWE-775", "CWE-479",
        "CWE-131", "CWE-369",
    ])
    def test_new_cwe_present(self, cwe: str) -> None:
        assert cwe in COMPILER_CWE_MAP
        assert compiler_applicable(cwe)

    @pytest.mark.parametrize("cwe", [
        "CWE-590", "CWE-762", "CWE-562", "CWE-675",
        "CWE-772", "CWE-468", "CWE-672", "CWE-775", "CWE-479",
        "CWE-131", "CWE-369",
    ])
    def test_new_entries_unreliable(self, cwe: str) -> None:
        assert not COMPILER_CWE_MAP[cwe].reliable

    @pytest.mark.parametrize("cwe", [
        "CWE-590", "CWE-762", "CWE-562", "CWE-675",
        "CWE-772", "CWE-468", "CWE-672", "CWE-775", "CWE-479",
        "CWE-131", "CWE-369",
    ])
    def test_new_entries_positive_evidence(self, cwe: str) -> None:
        assert COMPILER_CWE_MAP[cwe].positive_evidence

    @pytest.mark.parametrize("cwe,expected", [
        ("CWE-590", "verification"),
        ("CWE-762", "verification"),
        ("CWE-562", "verification"),
        ("CWE-369", "verification"),
    ])
    def test_new_entries_role(self, cwe: str, expected: str) -> None:
        assert get_compiler_check_role(cwe) == expected


class TestTriangulableFamilies:

    @pytest.mark.parametrize("cwe", [
        "CWE-590", "CWE-762", "CWE-562",
        "CWE-675", "CWE-772", "CWE-468",
    ])
    def test_has_both_gcc_and_clang(self, cwe: str) -> None:
        spec = COMPILER_CWE_MAP[cwe]
        assert spec.gcc_ids, f"{cwe} missing GCC IDs"
        assert spec.clang_ids, f"{cwe} missing Clang IDs"

    @pytest.mark.parametrize("cwe", [
        "CWE-672", "CWE-775", "CWE-479", "CWE-131",
    ])
    def test_gcc_only_has_no_clang(self, cwe: str) -> None:
        spec = COMPILER_CWE_MAP[cwe]
        assert spec.gcc_ids, f"{cwe} missing GCC IDs"
        assert not spec.clang_ids, f"{cwe} should be GCC-only"

    def test_cwe_369_clang_only(self) -> None:
        spec = COMPILER_CWE_MAP["CWE-369"]
        assert not spec.gcc_ids
        assert spec.clang_ids


class TestCwe476Enhancement:

    def test_deref_before_check_in_gcc_ids(self) -> None:
        spec = COMPILER_CWE_MAP["CWE-476"]
        assert "-Wanalyzer-deref-before-check" in spec.gcc_ids

    def test_still_reliable(self) -> None:
        assert COMPILER_CWE_MAP["CWE-476"].reliable


class TestDiagnosticReportingCwes:

    @pytest.mark.parametrize("diag_id,expected_cwe", [
        ("-Wanalyzer-free-of-non-heap", "CWE-590"),
        ("-Wanalyzer-mismatching-deallocation", "CWE-762"),
        ("-Wanalyzer-use-of-pointer-in-stale-stack-frame", "CWE-562"),
        ("-Wanalyzer-putenv-of-auto-var", "CWE-562"),
        ("-Wanalyzer-double-fclose", "CWE-675"),
        ("-Wanalyzer-file-leak", "CWE-772"),
        ("-Wanalyzer-undefined-behavior-ptrdiff", "CWE-468"),
        ("-Wanalyzer-fd-use-after-close", "CWE-672"),
        ("-Wanalyzer-fd-leak", "CWE-775"),
        ("-Wanalyzer-unsafe-call-within-signal-handler", "CWE-479"),
        ("-Wanalyzer-allocation-size", "CWE-131"),
        ("-Wanalyzer-shift-count-negative", "CWE-682"),
        ("-Wanalyzer-shift-count-overflow", "CWE-190"),
    ])
    def test_reporting_cwe(self, diag_id: str, expected_cwe: str) -> None:
        assert _DIAGNOSTIC_REPORTING_CWES[diag_id] == expected_cwe

    @pytest.mark.parametrize("diag_id,expected_cwe", [
        ("-Wanalyzer-free-of-non-heap", "CWE-590"),
        ("-Wanalyzer-mismatching-deallocation", "CWE-762"),
        ("-Wanalyzer-fd-use-after-close", "CWE-672"),
        ("-Wanalyzer-shift-count-overflow", "CWE-190"),
    ])
    def test_diagnostic_cwe_function(self, diag_id: str, expected_cwe: str) -> None:
        result = diagnostic_cwe(diag_id)
        assert result == expected_cwe


class TestNativeCweOverrides:

    def test_file_leak_uses_772_not_775(self) -> None:
        assert diagnostic_cwe("-Wanalyzer-file-leak", reported="775") == "CWE-772"

    def test_double_fclose_uses_675_not_1341(self) -> None:
        assert diagnostic_cwe("-Wanalyzer-double-fclose", reported="1341") == "CWE-675"

    def test_fd_double_close_uses_675_not_1341(self) -> None:
        assert diagnostic_cwe("-Wanalyzer-fd-double-close", reported="1341") == "CWE-675"

    def test_specific_native_cwe_still_wins(self) -> None:
        assert diagnostic_cwe("-Wanalyzer-out-of-bounds", reported="126") == "CWE-126"

    def test_unmapped_id_falls_back_to_native(self) -> None:
        assert diagnostic_cwe("-Wanalyzer-unknown-thing", reported="999") == "CWE-999"

    def test_no_native_no_map_returns_none(self) -> None:
        assert diagnostic_cwe("-Wanalyzer-unknown-thing") is None


class TestIdMatches:

    def test_exact_match(self) -> None:
        assert _id_matches("-Wanalyzer-free-of-non-heap",
                           ("-Wanalyzer-free-of-non-heap",))

    def test_prefix_match_clang(self) -> None:
        assert _id_matches("core.BitwiseShift.Overflow",
                           ("core.BitwiseShift",))

    def test_no_match(self) -> None:
        assert not _id_matches("-Wformat", ("-Wanalyzer-free-of-non-heap",))

    def test_trailing_equals(self) -> None:
        assert _id_matches("-Wstringop-overflow=",
                           ("-Wstringop-overflow",))
