"""Only a binary with the ASan runtime counts as ASan-instrumented."""

from types import SimpleNamespace

import pytest

from packages.binary_analysis import crash_analyser

# From ``nm`` on the same small program.
_AFL = """0000000000004430 T __afl_already_initialized_forkserver
                 w __asan_region_is_poisoned
00000000000044a0 T __sanitizer_cov_trace_cmp1
0000000000004d30 T __sanitizer_cov_trace_pc_guard_init
"""
_UBSAN = "0000000000030a10 T __sanitizer_symbolize_pc\n0000000000028990 T __ubsan_handle_add_overflow\n"
_ASAN_STATIC = _AFL + "0000000000115e40 T __asan_init\n"
_ASAN_SHARED = "                 U __asan_init\n                 U __asan_report_load1\n"


@pytest.mark.parametrize("symbols, expected", [
    (_AFL, False), (_UBSAN, False), ("", False), (_ASAN_STATIC, True), (_ASAN_SHARED, True),
], ids=["afl", "ubsan", "stripped", "asan-static", "asan-shared"])
def test_detection(monkeypatch, tmp_path, symbols, expected):
    monkeypatch.setattr(crash_analyser.platform, "system", lambda: "Linux")
    monkeypatch.setattr(crash_analyser, "_nm", lambda *_args, **_kw: SimpleNamespace(stdout=symbols))
    analyser = crash_analyser.CrashAnalyser.__new__(crash_analyser.CrashAnalyser)
    analyser.binary = tmp_path / "t"
    assert analyser._detect_asan_binary() is expected
