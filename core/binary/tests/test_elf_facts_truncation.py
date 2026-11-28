"""Cut-table visibility for the ElfFacts walks.

``ElfFacts.caps_hit`` promises every parse gap is record-visible
("truncation is record-visible, never silent"). These fixtures declare
more ``.dynsym`` / ``.dynamic`` records than the file holds — the walk
must keep what it read AND mark the cut, so a crafted table ending at
EOF is distinguishable from an honest short table.
"""

from __future__ import annotations

import io
import struct

from core.binary.elf import _extract_facts_stream

_SHSTRTAB = b"\x00.dynsym\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
_NAME_DYNSYM, _NAME_DYNSTR, _NAME_DYNAMIC, _NAME_SHSTRTAB = 1, 9, 17, 26
_DYNSTR = b"\x00foo\x00bar\x00"  # "foo" @ 1, "bar" @ 5

_SYM64 = 24          # ELF64 symbol record size
_DYN64 = 16          # ELF64 dynamic entry size
_DT_NEEDED = 1


def _shdr(name: int, sh_type: int, off: int, size: int,
          link: int, entsize: int) -> bytes:
    return struct.pack("<IIQQQQIIQQ", name, sh_type, 0, 0, off, size,
                       link, 0, 0, entsize)


def _ehdr(shoff: int) -> bytes:
    return (
        b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
        + struct.pack(
            "<HHIQQQIHHHHHH",
            2, 0x3E, 1, 0x1000,      # e_type, e_machine, e_version, e_entry
            0,                        # e_phoff
            shoff, 0, 64,            # e_shoff, e_flags, e_ehsize
            0, 0,                    # e_phentsize, e_phnum
            64, 4, 3,                # e_shentsize, e_shnum, e_shstrndx
        )
    )


def _blob_with_tail_table(
    *, kind: str, claimed_records: int, held_bytes: bytes,
) -> bytes:
    """ELF64 whose ``.dynsym`` or ``.dynamic`` table sits at EOF holding
    ``held_bytes`` while its header claims ``claimed_records``."""
    shstrtab_off = 64
    dynstr_off = shstrtab_off + len(_SHSTRTAB)
    shoff = dynstr_off + len(_DYNSTR)
    table_off = shoff + 4 * 64
    if kind == "dynsym":
        table_hdr = _shdr(_NAME_DYNSYM, 11, table_off,
                          claimed_records * _SYM64, 2, _SYM64)
    else:
        table_hdr = _shdr(_NAME_DYNAMIC, 6, table_off,
                          claimed_records * _DYN64, 2, _DYN64)
    return (
        _ehdr(shoff)
        + _SHSTRTAB
        + _DYNSTR
        + _shdr(0, 0, 0, 0, 0, 0)
        + table_hdr
        + _shdr(_NAME_DYNSTR, 3, dynstr_off, len(_DYNSTR), 0, 0)
        + _shdr(_NAME_SHSTRTAB, 3, shstrtab_off, len(_SHSTRTAB), 0, 0)
        + held_bytes
    )


# One defined GLOBAL FUNC symbol named "foo", then half a record.
_SYM_FOO = struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x1000, 0)
# One DT_NEEDED entry naming "foo", then half a record.
_DYN_FOO = struct.pack("<qQ", _DT_NEEDED, 1)


class TestDynsymTruncation:
    def test_cut_table_is_marked(self) -> None:
        blob = _blob_with_tail_table(
            kind="dynsym", claimed_records=3,
            held_bytes=_SYM_FOO + b"\x00" * 12)
        facts = _extract_facts_stream(io.BytesIO(blob))
        assert facts.exports == ["foo"]          # kept what was read
        assert "dynsym_truncated" in facts.caps_hit

    def test_honest_short_table_is_unmarked(self) -> None:
        blob = _blob_with_tail_table(
            kind="dynsym", claimed_records=1, held_bytes=_SYM_FOO)
        facts = _extract_facts_stream(io.BytesIO(blob))
        assert facts.exports == ["foo"]
        assert "dynsym_truncated" not in facts.caps_hit

    def test_records_are_distinguishable(self) -> None:
        # The pre-fix behavior: byte-identical records for a crafted
        # 3-entry claim vs an honest 1-entry table.
        cut = _extract_facts_stream(io.BytesIO(_blob_with_tail_table(
            kind="dynsym", claimed_records=3,
            held_bytes=_SYM_FOO + b"\x00" * 12)))
        honest = _extract_facts_stream(io.BytesIO(_blob_with_tail_table(
            kind="dynsym", claimed_records=1, held_bytes=_SYM_FOO)))
        assert (cut.exports, cut.caps_hit) != (honest.exports,
                                               honest.caps_hit)


class TestDynamicTruncation:
    def test_cut_table_is_marked(self) -> None:
        blob = _blob_with_tail_table(
            kind="dynamic", claimed_records=3,
            held_bytes=_DYN_FOO + b"\x00" * 8)
        facts = _extract_facts_stream(io.BytesIO(blob))
        assert facts.needed == ["foo"]           # kept what was read
        assert "dynamic_truncated" in facts.caps_hit

    def test_honest_short_table_is_unmarked(self) -> None:
        blob = _blob_with_tail_table(
            kind="dynamic", claimed_records=1, held_bytes=_DYN_FOO)
        facts = _extract_facts_stream(io.BytesIO(blob))
        assert facts.needed == ["foo"]
        assert "dynamic_truncated" not in facts.caps_hit
