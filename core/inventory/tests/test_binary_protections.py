"""Tests for binary-protection collection in the inventory builder.

When RAPTOR has binaries to inspect, ``_collect_binary_protections``
gathers ELF facts (RELRO, PIE, NX, canary, FORTIFY) and stores them
on the inventory as ``binary_protections``.  Values that could not be
determined say "unknown", never "off" or "none".
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from core.inventory.builder import _collect_binary_protections

_MOCK_TARGET = "core.binary.elf_worker.inspect_elf"


def _make_facts(**overrides):
    defaults = dict(
        arch="amd64", bits=64, endian="little", os_abi="UNIX",
        relro="Full", pie=True, nx=True, canary=True, fortify=True,
        has_gnu_stack=True, checksec="",
    )
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class TestCollectBinaryProtections:
    def test_returns_none_when_empty(self):
        assert _collect_binary_protections(()) is None

    @patch(_MOCK_TARGET, return_value=None)
    def test_returns_none_when_inspect_fails(self, _mock):
        assert _collect_binary_protections(("/bin/false",)) is None

    @patch(_MOCK_TARGET)
    def test_single_binary_full_protections(self, mock_inspect):
        mock_inspect.return_value = _make_facts()
        result = _collect_binary_protections(("/tmp/app",))
        assert result is not None
        assert len(result["binaries"]) == 1
        entry = result["binaries"][0]
        assert entry["binary"] == "app"
        assert entry["relro"] == "Full"
        assert entry["pie"] is True
        assert entry["nx"] is True
        assert entry["canary"] is True
        assert entry["fortify"] is True

    @patch(_MOCK_TARGET)
    def test_unknown_nx(self, mock_inspect):
        mock_inspect.return_value = _make_facts(nx=None)
        result = _collect_binary_protections(("/tmp/app",))
        assert result["binaries"][0]["nx"] == "unknown"

    @patch(_MOCK_TARGET)
    def test_unknown_relro(self, mock_inspect):
        mock_inspect.return_value = _make_facts(relro=None)
        result = _collect_binary_protections(("/tmp/app",))
        assert result["binaries"][0]["relro"] == "unknown"

    @patch(_MOCK_TARGET)
    def test_multiple_binaries(self, mock_inspect):
        mock_inspect.return_value = _make_facts()
        result = _collect_binary_protections(("/a/app", "/b/lib.so"))
        assert len(result["binaries"]) == 2
        assert result["binaries"][0]["binary"] == "app"
        assert result["binaries"][1]["binary"] == "lib.so"

    @patch(_MOCK_TARGET)
    def test_hostile_binary_name_bounded(self, mock_inspect):
        mock_inspect.return_value = _make_facts()
        result = _collect_binary_protections(("/tmp/" + "A" * 500,))
        assert len(result["binaries"][0]["binary"]) <= 200

    @patch(_MOCK_TARGET, side_effect=OSError("boom"))
    def test_inspect_exception_skipped(self, _mock):
        assert _collect_binary_protections(("/tmp/bad",)) is None

    @patch(_MOCK_TARGET)
    def test_partial_failure(self, mock_inspect):
        mock_inspect.side_effect = [None, _make_facts()]
        result = _collect_binary_protections(("/a/bad", "/b/good"))
        assert result is not None
        assert len(result["binaries"]) == 1
        assert result["binaries"][0]["binary"] == "good"
