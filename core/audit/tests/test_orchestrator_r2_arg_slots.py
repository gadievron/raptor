"""r2 call reconstruction keeps ABI argument order under narrow lifts.

r2 lifts a 32-bit assignment to the alias register name (``edi = x``
on amd64, ``w0 = x`` on aarch64). The normaliser previously appended
the alias names AFTER the full 64-bit slot list, so a mixed-width lift
reconstructed the call with its arguments swapped (``edi = fmt;
rsi = v`` became ``printf(v, fmt)``), feeding wrong call shapes to
review. An alias must fill the SAME argument slot as its canonical
register. Pure 32-bit lifts additionally detected no ABI at all.
"""

from __future__ import annotations

from core.audit.orchestrator import (
    _detect_r2_abi,
    _normalise_r2_decompilation,
)


class TestAmd64ArgSlots:
    def test_mixed_width_arguments_keep_abi_order(self):
        src = "edi = str.fmt\nrsi = var_b\nsym.imp.printf ()"
        assert "printf(str.fmt, var_b);" in _normalise_r2_decompilation(src)

    def test_pure_32bit_lift_detects_and_orders(self):
        src = (
            "edi = str.fmt\n"
            "esi = var_a\n"
            "r8d = var_c\n"
            "sym.imp.printf ()"
        )
        assert _detect_r2_abi(src) == "amd64"
        out = _normalise_r2_decompilation(src)
        assert "printf(str.fmt, var_a, var_c);" in out

    def test_full_width_order_unchanged(self):
        src = "rdi = str.fmt\nrsi = var_b\nsym.imp.printf ()"
        assert "printf(str.fmt, var_b);" in _normalise_r2_decompilation(src)

    def test_alias_then_canonical_last_write_wins(self):
        # edi and rdi are the same slot: the later assignment is the
        # value the call actually receives.
        src = "edi = stale\nrdi = fresh\nsym.imp.puts ()"
        assert "puts(fresh);" in _normalise_r2_decompilation(src)


class TestAarch64ArgSlots:
    def test_mixed_width_arguments_keep_abi_order(self):
        src = "w0 = str.fmt\nx1 = var_b\nsym.imp.printf ()"
        assert "printf(str.fmt, var_b);" in _normalise_r2_decompilation(src)


class TestNarrowAbiDetection:
    def test_r8d_in_pe_source_detects_win64(self):
        src = "r8d = var_c\nsym.imp.KERNEL32.dll_foo ()"
        assert _detect_r2_abi(src) == "win64"
        assert "foo(var_c);" in _normalise_r2_decompilation(src)

    def test_x86_lift_still_detects_x86(self):
        # eax/ecx/edx present: the x86 cdecl lift signature must keep
        # winning over the narrow amd64 fallback.
        src = "eax = var_a\nedi = scratch\nsym.imp.puts ()"
        assert _detect_r2_abi(src) == "x86"
