"""Pack filename selection uses the stored name of an admitted string."""

from enum import Enum

import pytest

from core.audit.vocab_packs import _load_pack_uncached


class PackName(str, Enum):
    KERNEL = "linux_kernel"


class DisplayName(str):
    def __str__(self) -> str:
        return "unit_missing_pack"


@pytest.mark.parametrize(("name", "available"), [
    (PackName.KERNEL, True),
    (DisplayName("linux_kernel"), True),
    ("linux_kernel", True),
    ("unit_missing_pack", False),
])
def test_original_uncached_loader_uses_stored_pack_name(name: str, available: bool) -> None:
    actual = _load_pack_uncached(name)
    if available:
        assert actual is not None
        assert "kcalloc" in actual.allocators
        assert "kvfree" in actual.deallocators
    else:
        assert actual is None
