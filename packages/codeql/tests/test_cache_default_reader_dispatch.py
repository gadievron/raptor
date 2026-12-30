"""The cache consumer distinguishes its original reader from replacements.

These boundary controls return no key and mint no token. Real cache metadata
roundtrips remain covered separately by the original integration controls.
"""

import pytest

from packages.codeql import cache_integrity

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.fixture
def loader_boundary(monkeypatch, tmp_path):
    path = tmp_path / "unused-key"
    calls = []

    def unavailable(actual_path, **options):
        calls.append((actual_path, options))
        return None

    monkeypatch.setattr(cache_integrity, "_key_path", lambda: path)
    monkeypatch.setattr(cache_integrity.mac_key, "load_or_create_key", unavailable)
    return path, calls


def test_original_reader_selects_shared_default(loader_boundary):
    path, calls = loader_boundary
    assert cache_integrity._load_or_create_key() is None
    assert len(calls) == 1
    assert calls[0][0] is path
    assert calls[0][1] == {
        "key_len": cache_integrity._KEY_LEN,
        "warn": cache_integrity._warn_once_suspect_key,
        "read_existing": None,
    }


@pytest.mark.parametrize("copy_original_name", [False, True])
def test_replaced_reader_remains_explicit(
    loader_boundary, monkeypatch, copy_original_name,
):
    _, calls = loader_boundary
    entered = []
    original = cache_integrity._read_existing_key

    def replacement(path):
        entered.append(path)
        return None

    if copy_original_name:
        replacement.__name__ = original.__name__
        replacement.__qualname__ = original.__qualname__
    monkeypatch.setattr(cache_integrity, "_read_existing_key", replacement)
    assert cache_integrity._load_or_create_key() is None
    assert calls[0][1]["read_existing"] is replacement
    assert entered == []  # The consumer never invokes or certifies a reader.


def test_each_call_resolves_the_current_reader(loader_boundary, monkeypatch):
    _, calls = loader_boundary
    original = cache_integrity._read_existing_key

    def first(path):
        return None

    def second(path):
        return None

    for reader in (first, second, original):
        monkeypatch.setattr(cache_integrity, "_read_existing_key", reader)
        assert cache_integrity._load_or_create_key() is None
    assert [options["read_existing"] for _, options in calls] == [first, second, None]


@pytest.mark.parametrize("error_type", [KeyboardInterrupt, SystemExit])
def test_protected_loader_error_is_not_demoted(monkeypatch, error_type):
    original = error_type("original loader terminal")

    def stopped(*args, **kwargs):
        raise original

    monkeypatch.setattr(cache_integrity.mac_key, "load_or_create_key", stopped)
    with pytest.raises(error_type) as caught:
        cache_integrity._load_or_create_key()
    assert caught.value is original
