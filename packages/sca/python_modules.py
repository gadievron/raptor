"""On-demand wheel-metadata fetch for Python distribution → module mapping.

Used as the third tier of dist→module resolution (after the curated
``_DIST_TO_MODULES`` map and the PEP 503 / PEP 8 lowercase fallback)
when reachability triage hits a CVE-bearing dep we still can't resolve.

Strategy: don't download the whole ``.whl`` (multi-100MB for things
like PyTorch). Use HTTP Range to fetch:

  1. The last ~64 KB of the wheel — contains the End-Of-Central-
     Directory record + part of the central directory.
  2. Whatever we still need from the central directory if the EOCD
     points further back.
  3. Just the bytes of ``<dist>-<ver>.dist-info/top_level.txt``,
     decompressed via ``zipfile``.

A wheel where the metadata is in the first kilobyte is a 3-request
fetch totalling <100 KB; the alternative — full download — would be
the entire wheel. Servers that don't honour Range requests (returning
``200 OK`` with the whole body) are detected and the result is
discarded; we fall back to ``None`` (no module mapping; reachability
becomes ``not_evaluated`` for that dep).

Caching: the result is cached forever under
``python_modules/<name>/<version>`` because PyPI versions are
immutable. Re-resolving on every run would be both wasteful and a
needless registry hit.
"""

from __future__ import annotations

import io
import logging
import zipfile

from core.http import HttpClient, HttpError
from core.json import TTL_FOREVER, JsonCache
from core.zip import bomb_shaped_reason, peek_eocd
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

logger = logging.getLogger(__name__)

_TTL_TRANSIENT = 3600


class _TransientResolutionError(Exception):
    pass


# Hard cap on wheel size we'll touch. Anything bigger is a heavyweight
# package (PyTorch, TensorFlow) where the .dist-info we actually need
# is still tiny — but the cap defends against absurdly-sized index
# entries that might be hostile or buggy.
_DEFAULT_MAX_WHEEL_BYTES = 200 * 1024 * 1024
# Hard cap on the decompressed ``top_level.txt`` we'll materialise.
# Real files are a handful of module names (bytes to a few KB); 1 MB
# is generous. The wheel-size cap above only bounds the *claimed
# compressed* size — a hostile central-directory entry can declare a
# tiny compressed size with a huge (or lying) uncompressed
# ``file_size``, so the read itself must be bounded too.
_MAX_TOP_LEVEL_BYTES = 1 * 1024 * 1024
# Initial Range fetch covers the End-Of-Central-Directory record (22
# bytes minimum, up to ~65 KB with a tail comment) plus a generous
# slice of the central directory itself. 64 KB is the conventional
# "first guess" — covers small-to-medium wheels in one round-trip.
_TAIL_PROBE_BYTES = 64 * 1024

# EOCD-declared entry-count cap for the pre-flight below. Not
# smaller: real wheels legitimately carry thousands of files, and
# asset-heavy ones (bundled web frontends, data packages) push past
# the substrate's 10k default — a false refusal silently degrades
# module resolution for that dependency. Not larger: entry count
# bounds the ZipInfo list ``ZipFile.__init__`` materialises; 50k
# entries is already ~5x the largest wheels that fit under the
# 200 MB size cap, so a bigger declaration is a hostile index entry,
# not a plausible wheel. The CD-size caps (the actual RSS bound)
# stay at the substrate defaults.
_MAX_WHEEL_ENTRIES = 50_000

# ZIP magic numbers
_EOCD_SIGNATURE = b"PK\x05\x06"
_EOCD_MAX_LEN = 65557           # 22 fixed + 65535 max comment


def resolve_modules(
    dist_name: str, version: str,
    *,
    http: HttpClient, cache: JsonCache | None = None,
    max_wheel_bytes: int = _DEFAULT_MAX_WHEEL_BYTES,
) -> tuple[str, ...] | None:
    """Resolve ``(dist_name, version)`` to a tuple of module names.

    Returns ``None`` when:
      - the version has no wheel on PyPI (sdist-only release),
      - every wheel exceeds ``max_wheel_bytes``,
      - the server doesn't honour Range requests,
      - the wheel parses cleanly but has no ``top_level.txt`` entry,
      - any HTTP error along the way.

    Caches a successful result forever. Caches an immutable ``None``
    (no wheel / no top_level.txt) forever too — a release without a
    wheel today won't grow one tomorrow, since PyPI versions are
    immutable. Transient failures (HTTP errors, range not supported)
    use a short TTL so retries can succeed on subsequent runs.
    """
    if cache is not None:
        cache_key = f"python_modules/{dist_name}/{version}"
        cached = cache.get(cache_key, ttl_seconds=TTL_FOREVER)
        if cached is not None:
            return tuple(cached) if cached else None

    try:
        modules = _resolve_modules_uncached(
            dist_name, version, http=http,
            max_wheel_bytes=max_wheel_bytes,
        )
    except _TransientResolutionError:
        if cache is not None:
            cache.put(cache_key, [], ttl_seconds=_TTL_TRANSIENT)
        return None
    if cache is not None:
        cache.put(cache_key, list(modules) if modules else [],
                  ttl_seconds=TTL_FOREVER)
    return modules


def _resolve_modules_uncached(
    dist_name: str, version: str, *,
    http: HttpClient, max_wheel_bytes: int,
) -> tuple[str, ...] | None:
    pypi_url = f"https://pypi.org/pypi/{dist_name}/{version}/json"
    try:
        meta = http.get_json(pypi_url, retries=0)
    except HttpError as e:
        logger.debug("python_modules: pypi metadata fetch failed: %s", e)
        raise _TransientResolutionError(str(e)) from e

    wheel = _pick_smallest_wheel(meta.get("urls", []), max_wheel_bytes)
    if wheel is None:
        return None
    wheel_url, wheel_size = wheel

    try:
        ranged = _RangedHTTPFile(http, wheel_url, wheel_size)
        # EOCD pre-flight BEFORE ``ZipFile`` materialises the central
        # directory: the wheel URL and size come from PyPI index JSON
        # (hostile-index threat model), and construction would read
        # whatever CD size the archive declares into RSS — up to the
        # full 200 MB wheel cap — before any other cap applies. The
        # stream form of ``peek_eocd`` reads just the archive tail
        # through the same ranged adapter and restores its position;
        # an unparseable EOCD (None) falls through to ``ZipFile``,
        # which raises ``BadZipFile`` for genuinely malformed input.
        summary = peek_eocd(ranged)
        reason = (
            bomb_shaped_reason(summary, max_entries=_MAX_WHEEL_ENTRIES)
            if summary is not None else None
        )
        if reason is not None:
            logger.debug(
                "python_modules: refusing wheel for %s %s: %s",
                dist_name, version, reason,
            )
            return None
        with zipfile.ZipFile(ranged) as zf:
            top_level_paths = [
                n for n in zf.namelist()
                if n.endswith(".dist-info/top_level.txt")
            ]
            if not top_level_paths:
                return None
            # Bound the decompressed read. ``zf.read`` would allocate
            # whatever uncompressed size the (attacker-declared) header
            # claims; check the declared size AND read at most cap+1
            # bytes so a lying header can't expand past the cap either
            # way. Over-cap is treated the same as "no top_level data".
            info = zf.getinfo(top_level_paths[0])
            if info.file_size > _MAX_TOP_LEVEL_BYTES:
                logger.debug(
                    "python_modules: top_level.txt for %s %s declares "
                    "%d bytes (> %d cap); treating as no data",
                    dist_name, version, info.file_size,
                    _MAX_TOP_LEVEL_BYTES,
                )
                return None
            with zf.open(info) as member:
                raw = member.read(_MAX_TOP_LEVEL_BYTES + 1)
            if len(raw) > _MAX_TOP_LEVEL_BYTES:
                logger.debug(
                    "python_modules: top_level.txt for %s %s exceeds "
                    "%d-byte cap despite smaller declared size; "
                    "treating as no data",
                    dist_name, version, _MAX_TOP_LEVEL_BYTES,
                )
                return None
    except (HttpError, _RangeNotSupported) as e:
        logger.debug("python_modules: wheel parse failed for %s %s: %s",
                     dist_name, version, e)
        raise _TransientResolutionError(str(e)) from e
    except zipfile.BadZipFile as e:
        logger.debug("python_modules: wheel parse failed for %s %s: %s",
                     dist_name, version, e)
        return None

    return _parse_top_level(raw)


def _pick_smallest_wheel(
    urls: Iterable[dict], max_bytes: int,
) -> tuple[str, int] | None:
    """Pick the smallest wheel under the size cap from a PyPI ``urls``
    list. Returns ``(url, size)`` or ``None`` if no wheel qualifies.
    """
    candidates: list[tuple[int, str]] = []
    for entry in urls:
        if entry.get("packagetype") != "bdist_wheel":
            continue
        size = entry.get("size")
        url = entry.get("url")
        if not url or not isinstance(size, int):
            continue
        if size <= 0 or size > max_bytes:
            continue
        candidates.append((size, url))
    if not candidates:
        return None
    candidates.sort()           # smallest first
    size, url = candidates[0]
    return (url, size)


def _parse_top_level(raw: bytes) -> tuple[str, ...] | None:
    """Each non-empty, non-comment line in ``top_level.txt`` is a
    module name. Returns ``None`` for an empty file (caller falls
    back to PEP 503 guess)."""
    lines = raw.decode("utf-8", errors="replace").splitlines()
    modules = tuple(
        line.strip() for line in lines
        if line.strip() and not line.strip().startswith("#")
    )
    return modules or None


# ---------------------------------------------------------------------------
# Ranged HTTP file
# ---------------------------------------------------------------------------

class _RangeNotSupported(Exception):
    """Raised when a server returns 200 to a Range request — we can't
    proceed with a partial-fetch parse."""


class _RangedHTTPFile:
    """File-like wrapper that satisfies ``zipfile.ZipFile`` reads via
    HTTP Range requests against a single URL.

    ``zipfile`` calls ``seek(...)`` to position itself, then ``read(N)``
    to consume bytes. We intercept and translate to ``Range: bytes=X-Y``.

    Lifecycle: not thread-safe; one instance per ``ZipFile``.
    """

    def __init__(self, http: HttpClient, url: str, size: int) -> None:
        self._http = http
        self._url = url
        self._size = size
        self._pos = 0

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            self._pos = offset
        elif whence == io.SEEK_CUR:
            self._pos += offset
        elif whence == io.SEEK_END:
            self._pos = self._size + offset
        else:
            msg = f"invalid whence: {whence}"
            raise ValueError(msg)
        # Clamp into [0, size]; zipfile probes EOF with negative seeks.
        self._pos = max(self._pos, 0)
        self._pos = min(self._pos, self._size)
        return self._pos

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            n = self._size - self._pos
        if n <= 0 or self._pos >= self._size:
            return b""
        end = min(self._pos + n, self._size) - 1
        headers = {"Range": f"bytes={self._pos}-{end}"}
        resp = self._http.request(
            "GET", self._url,
            headers=headers,
            retries=0,
        )
        # 206 Partial Content is what we expect. 200 means the server
        # ignored the Range header — we're now holding the whole
        # wheel in memory and the caller's offset assumptions are
        # wrong; abort.
        if resp.status == 200:
            msg = (
                f"server returned 200 to Range request for {self._url} "
                f"— partial-fetch parse not possible"
            )
            raise _RangeNotSupported(msg)
        body = resp.body
        self._pos += len(body)
        return body


__all__ = ["resolve_modules"]
