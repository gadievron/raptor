"""Tests for ``packages.sca.python_modules.resolve_modules``.

Mocks the HttpClient at the boundary so no real PyPI / pythonhosted
traffic fires. The wheel-metadata extraction is tested against a
real ZIP synthesised in-memory (``zipfile`` writing to ``BytesIO``),
served back via fake HTTP Range responses to exercise the
``_RangedHTTPFile`` adapter.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any

from core.http import HttpError, Response
from packages.sca.python_modules import resolve_modules

import core.json.cache as _clock_consumer
from core.testing.module_bindings import mock_module_attribute

# ---------------------------------------------------------------------------
# Test fixtures: synthesise a real .whl in-memory
# ---------------------------------------------------------------------------


def _make_wheel(
    *, dist: str, version: str, top_level_lines: list[str],
    extra_files: dict[str, bytes] | None = None,
) -> bytes:
    """Build a minimal wheel as ZIP bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # Required dist-info entries.
        zf.writestr(f"{dist}-{version}.dist-info/METADATA",
                    f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\n")
        zf.writestr(f"{dist}-{version}.dist-info/top_level.txt",
                    "\n".join(top_level_lines) + "\n")
        zf.writestr(f"{dist}-{version}.dist-info/WHEEL",
                    "Wheel-Version: 1.0\n")
        for name, body in (extra_files or {}).items():
            zf.writestr(name, body)
    return buf.getvalue()


class _FakeHttp:
    """Minimal HttpClient stub: serves PyPI JSON for ``get_json`` and
    HTTP Range slices of a single wheel via ``request("GET", ...)``."""

    def __init__(
        self, *, pypi_json: dict[str, Any], wheel_url: str,
        wheel_bytes: bytes, honour_range: bool = True,
    ) -> None:
        self._pypi = pypi_json
        self._wheel_url = wheel_url
        self._wheel_bytes = wheel_bytes
        self._honour_range = honour_range
        self.requests: list[tuple[str, str | None]] = []

    def get_json(self, url: str, *args, **kwargs) -> dict[str, Any]:
        self.requests.append((url, None))
        if "/pypi/" in url:
            return self._pypi
        raise HttpError(f"unexpected get_json: {url}")

    def request(
        self, method: str, url: str, *,
        headers: dict[str, str] | None = None, **kwargs,
    ) -> Response:
        rng = (headers or {}).get("Range")
        self.requests.append((url, rng))
        if url != self._wheel_url:
            raise HttpError(f"unexpected URL: {url}")
        if rng is None:
            return Response(
                status=200, headers={}, body=self._wheel_bytes, url=url)
        if not self._honour_range:
            # Server ignored Range — return full body with 200.
            return Response(
                status=200, headers={}, body=self._wheel_bytes, url=url)
        # Parse "bytes=A-B" (B is inclusive).
        prefix = "bytes="
        assert rng.startswith(prefix), f"unexpected Range: {rng}"
        a_s, b_s = rng[len(prefix):].split("-", 1)
        a = int(a_s)
        b = int(b_s) if b_s else len(self._wheel_bytes) - 1
        body = self._wheel_bytes[a:b + 1]
        return Response(status=206, headers={}, body=body, url=url)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_resolves_modules_from_top_level_txt():
    wheel = _make_wheel(
        dist="myapp", version="1.0.0",
        top_level_lines=["myapp", "myapp_internal"],
    )
    pypi = {
        "urls": [
            {"packagetype": "bdist_wheel",
             "url": "https://files.example/myapp-1.0.0-py3-none-any.whl",
             "size": len(wheel)},
        ],
    }
    http = _FakeHttp(
        pypi_json=pypi,
        wheel_url=pypi["urls"][0]["url"],
        wheel_bytes=wheel,
    )
    out = resolve_modules("myapp", "1.0.0", http=http)
    assert out == ("myapp", "myapp_internal")


def test_skips_sdist_only_releases():
    """A release with no bdist_wheel returns None — no module resolution
    possible from sdists without actually building the package."""
    pypi = {"urls": [
        {"packagetype": "sdist",
         "url": "https://files.example/myapp-1.0.0.tar.gz", "size": 12345},
    ]}
    http = _FakeHttp(pypi_json=pypi, wheel_url="", wheel_bytes=b"")
    assert resolve_modules("myapp", "1.0.0", http=http) is None


def test_picks_smallest_wheel_when_multiple_available():
    """For a multi-platform release we want the smallest wheel —
    typically the pure-py3-none-any one — to minimise bytes fetched."""
    wheel = _make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"])
    big_url = "https://files.example/myapp-1.0.0-cp39-linux_x86_64.whl"
    small_url = "https://files.example/myapp-1.0.0-py3-none-any.whl"
    pypi = {"urls": [
        {"packagetype": "bdist_wheel", "url": big_url, "size": 50_000_000},
        {"packagetype": "bdist_wheel", "url": small_url,
         "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=small_url, wheel_bytes=wheel)
    assert resolve_modules("myapp", "1.0.0", http=http) == ("myapp",)


def test_skips_wheels_over_size_cap():
    """A wheel larger than ``max_wheel_bytes`` is skipped — pathological
    cases (TF, PyTorch) shouldn't burn budget on metadata fetch."""
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/big.whl",
         "size": 500 * 1024 * 1024},   # 500 MB
    ]}
    http = _FakeHttp(pypi_json=pypi, wheel_url="", wheel_bytes=b"")
    out = resolve_modules(
        "big", "1.0.0", http=http,
        max_wheel_bytes=200 * 1024 * 1024,
    )
    assert out is None


def test_returns_none_when_server_does_not_honour_range():
    """If the wheel CDN ignores Range headers, the partial-fetch parse
    is invalid (offsets don't line up). Detect via 200 response and
    abort with None — never silently corrupt the result."""
    wheel = _make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"])
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp.whl", "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"],
        wheel_bytes=wheel, honour_range=False,
    )
    assert resolve_modules("myapp", "1.0.0", http=http) is None


def test_caches_successful_result_forever(tmp_path: Path):
    """Same ``(dist, version)`` queried twice should hit network once.
    PyPI versions are immutable — caching forever is correct."""
    from core.json import JsonCache
    wheel = _make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"])
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp.whl", "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"], wheel_bytes=wheel)
    cache = JsonCache(root=tmp_path / "cache")
    assert resolve_modules("myapp", "1.0.0", http=http, cache=cache) == ("myapp",)
    n_after_first = len(http.requests)
    # Second call: should not hit the network at all.
    assert resolve_modules("myapp", "1.0.0", http=http, cache=cache) == ("myapp",)
    assert len(http.requests) == n_after_first, (
        f"expected cache hit, but {len(http.requests) - n_after_first} "
        f"new HTTP request(s) fired"
    )


def test_caches_negative_result_forever(tmp_path: Path):
    """An sdist-only release won't grow a wheel later. Cache the None
    result so subsequent runs don't re-fetch the PyPI metadata."""
    from core.json import JsonCache
    pypi = {"urls": [
        {"packagetype": "sdist",
         "url": "https://files.example/x.tar.gz", "size": 1000},
    ]}
    http = _FakeHttp(pypi_json=pypi, wheel_url="", wheel_bytes=b"")
    cache = JsonCache(root=tmp_path / "cache")
    assert resolve_modules("x", "1.0", http=http, cache=cache) is None
    n_after_first = len(http.requests)
    assert resolve_modules("x", "1.0", http=http, cache=cache) is None
    assert len(http.requests) == n_after_first


def test_pypi_metadata_error_returns_none():
    class _Failing:
        def get_json(self, url, *a, **kw):
            raise HttpError("upstream 503")
        def request(self, *a, **kw):
            raise AssertionError("should not be reached")
    assert resolve_modules("myapp", "1.0", http=_Failing()) is None


def test_top_level_txt_missing_returns_none():
    """Some wheels (rare, but valid PEP 491) have a METADATA file but
    no top_level.txt. Our parser treats that as "can't resolve" rather
    than guessing — caller falls back to PEP 503 heuristic."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("myapp-1.0.0.dist-info/METADATA",
                    "Metadata-Version: 2.1\nName: myapp\nVersion: 1.0.0\n")
        zf.writestr("myapp-1.0.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
    wheel = buf.getvalue()
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp.whl", "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"], wheel_bytes=wheel)
    assert resolve_modules("myapp", "1.0.0", http=http) is None


def test_partial_fetch_minimises_bytes_pulled():
    """The whole point of Range fetch: we should NOT have downloaded
    the entire wheel. Each ``request`` call's Range header carves out
    a slice; sum-of-slices on success should be a fraction of the
    wheel size."""
    # Build a wheel padded with a chunky INCOMPRESSIBLE file so the
    # archive is genuinely large on the wire — zeros would deflate to
    # ~1 KB, making "we pulled less than the wheel" vacuously tight.
    # The byte budget now includes the EOCD pre-flight's tail read
    # (up to ~65 KB), which must still be a fraction of the wheel.
    import random
    chunky = {"data/big.bin": random.Random(0).randbytes(400_000)}
    wheel = _make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"],
        extra_files=chunky,
    )
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp.whl", "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"], wheel_bytes=wheel)

    # Track total bytes returned across Range calls.
    real_request = http.request
    total_bytes = [0]

    def tracking(method: str, url: str, **kwargs):
        resp = real_request(method, url, **kwargs)
        total_bytes[0] += len(resp.body)
        return resp

    http.request = tracking      # type: ignore[assignment]
    resolve_modules("myapp", "1.0.0", http=http)
    # Sanity: we pulled less than the whole wheel.
    assert total_bytes[0] < len(wheel), (
        f"pulled {total_bytes[0]} of {len(wheel)} — Range fetch did "
        f"not actually save bytes"
    )


def _patch_declared_size(wheel: bytes, filename: str, new_size: int) -> bytes:
    """Rewrite the central-directory ``uncompressed size`` field for
    ``filename`` so the header lies about the member's size. Central
    file header layout: uncompressed size at offset 24, filename
    length at offset 28, filename at offset 46."""
    import struct
    data = bytearray(wheel)
    sig = b"PK\x01\x02"
    pos = 0
    while True:
        pos = data.find(sig, pos)
        if pos == -1:
            break
        name_len = struct.unpack_from("<H", data, pos + 28)[0]
        name = bytes(data[pos + 46:pos + 46 + name_len]).decode(
            "utf-8", errors="replace")
        if name == filename:
            struct.pack_into("<I", data, pos + 24, new_size)
        pos += 4
    return bytes(data)


def test_oversized_top_level_txt_treated_as_no_data():
    """A ``top_level.txt`` whose declared size exceeds the 1 MB cap is
    treated the same as a wheel with no top_level data — the resolver
    must never materialise it."""
    big_lines = ["m" * 60] * 40_000     # ~2.4 MB of module names
    wheel = _make_wheel(
        dist="bloated", version="1.0.0", top_level_lines=big_lines)
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/bloated.whl", "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"], wheel_bytes=wheel)
    assert resolve_modules("bloated", "1.0.0", http=http) is None


def test_lying_uncompressed_size_header_rejected_without_allocation():
    """A hostile central-directory entry can declare a multi-hundred-MB
    uncompressed size on a tiny compressed member. The size check must
    fire on the *declared* value before any read — the resolver
    returns the no-data result instead of allocating."""
    wheel = _make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"])
    lied = _patch_declared_size(
        wheel, "myapp-1.0.0.dist-info/top_level.txt", 500 * 1024 * 1024)
    assert lied != wheel, "header patch did not land"
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp.whl", "size": len(lied)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"], wheel_bytes=lied)
    assert resolve_modules("myapp", "1.0.0", http=http) is None


def test_http_error_cached_with_short_ttl_not_forever(tmp_path: Path):
    """HTTP errors must be cached with a short TTL (_TTL_TRANSIENT=3600s)
    so that subsequent runs can retry.

    Pre-fix: HttpErrors were cached with TTL_FOREVER, permanently
    poisoning the cache — a transient 503 from PyPI would mean the
    package NEVER resolved again until the cache was manually cleared.

    After fix: transient failures use _TTL_TRANSIENT; after expiry the
    cache returns None (cache miss) and the resolver retries the network
    call."""
    import time

    from core.http import HttpError
    from core.json import JsonCache

    cache = JsonCache(root=tmp_path / "cache")
    call_count = [0]

    class _AlwaysFails:
        """Always raises HttpError — we only need to verify the cache
        expires and retries the network."""
        def get_json(self, url, *a, **kw):
            call_count[0] += 1
            raise HttpError("upstream 503")
        def request(self, *a, **kw):
            raise AssertionError("should not be reached on error path")

    http = _AlwaysFails()
    # First call: HttpError -> returns None, cached with short TTL.
    result = resolve_modules("myapp", "9.9.9", http=http, cache=cache)
    assert result is None
    assert call_count[0] == 1

    # Immediately after: cache still holds the transient entry.
    result2 = resolve_modules("myapp", "9.9.9", http=http, cache=cache)
    assert result2 is None
    # The short-TTL cache hit means no new network call.
    assert call_count[0] == 1

    # Fast-forward time past _TTL_TRANSIENT (3600s) so the entry expires.
    from packages.sca.python_modules import _TTL_TRANSIENT
    with mock_module_attribute(_clock_consumer, 'time', 'time', return_value=time.time() + _TTL_TRANSIENT + 1):
        # Cache entry expired -> resolver retries network.
        resolve_modules("myapp", "9.9.9", http=http, cache=cache)
    # The retry hit the network (call_count incremented).
    assert call_count[0] == 2


# ---------------------------------------------------------------------------
# EOCD pre-flight (bomb-shaped wheels)
# ---------------------------------------------------------------------------

def _forge_bomb_eocd(wheel: bytes) -> bytes:
    """Forge the wheel's EOCD to declare a bomb-shaped central
    directory: a huge entry count and a near-2GiB cd-size. ZipFile
    construction over this would try to materialise the declared CD
    before any other cap applies."""
    import struct
    data = bytearray(wheel)
    pos = data.rindex(b"PK\x05\x06")
    # entries-on-disk (H), total-entries (H), cd-size (I).
    # 60 000 is deliberately NOT 0xFFFF (the ZIP64 sentinel).
    struct.pack_into("<HHI", data, pos + 8, 60_000, 60_000, 0x7FFF_FFFF)
    return bytes(data)


def test_bomb_shaped_wheel_refused_before_zipfile_parse(monkeypatch):
    """Hostile-index scenario: the PyPI JSON points at a wheel whose
    EOCD declares a ~2 GiB central directory. The pre-flight must
    refuse BEFORE zipfile.ZipFile reads the declared CD into memory —
    pinned by making ZipFile construction itself a test failure."""
    import types

    import pytest

    import packages.sca.python_modules as pm

    wheel = _forge_bomb_eocd(_make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"]))
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp-1.0.0-py3-none-any.whl",
         "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"], wheel_bytes=wheel)

    def _no_parse(*a, **kw):
        pytest.fail("ZipFile constructed over a bomb-shaped wheel — "
                     "the EOCD pre-flight did not fire")

    monkeypatch.setattr(pm, "zipfile", types.SimpleNamespace(
        ZipFile=_no_parse, BadZipFile=zipfile.BadZipFile))
    assert resolve_modules("myapp", "1.0.0", http=http) is None


def test_wheel_over_entry_count_cap_refused(monkeypatch):
    import struct

    import packages.sca.python_modules as pm

    wheel = bytearray(_make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"]))
    pos = wheel.rindex(b"PK\x05\x06")
    # Declare an entry count just over the wheel cap; keep cd-size
    # proportionate so only the count gate fires.
    monkeypatch.setattr(pm, "_MAX_WHEEL_ENTRIES", 16)
    struct.pack_into("<HH", wheel, pos + 8, 17, 17)
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp-1.0.0-py3-none-any.whl",
         "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"],
        wheel_bytes=bytes(wheel))
    assert resolve_modules("myapp", "1.0.0", http=http) is None


def test_honest_wheel_still_resolves_after_preflight():
    """The pre-flight must not break the legitimate path: an honest
    wheel's EOCD parses, passes the gates, and resolution proceeds
    through the SAME ranged adapter (position restored)."""
    wheel = _make_wheel(
        dist="myapp", version="1.0.0", top_level_lines=["myapp"])
    pypi = {"urls": [
        {"packagetype": "bdist_wheel",
         "url": "https://files.example/myapp-1.0.0-py3-none-any.whl",
         "size": len(wheel)},
    ]}
    http = _FakeHttp(
        pypi_json=pypi, wheel_url=pypi["urls"][0]["url"], wheel_bytes=wheel)
    assert resolve_modules("myapp", "1.0.0", http=http) == ("myapp",)
