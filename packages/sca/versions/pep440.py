"""PEP 440 version comparator (Python).

Delegates to the `packaging` library when available — it's the reference
implementation used by pip itself and is the only sensible source of
truth for PEP 440 ordering.

Falls back to a minimal comparator for the common subset (X.Y.Z[aN|bN|rcN])
when `packaging` isn't installed, so /sca isn't blocked at import time
in stripped-down environments. The fallback is documented as best-effort
and emits a warning.
"""

from __future__ import annotations

import logging
import re

logger = logging.getLogger(__name__)

try:
    from packaging.version import Version
    _HAS_PACKAGING = True
except ImportError:
    _HAS_PACKAGING = False
    logger.warning(
        "sca.versions.pep440: 'packaging' library not available; "
        "falling back to minimal PEP 440 comparator. Install 'packaging' "
        "for canonical behaviour."
    )

from . import VersionError                                # noqa: E402


def compare(a: str, b: str) -> int:
    """Return -1, 0, 1 per PEP 440 ordering.

    Raises ``VersionError`` (a ``ValueError`` subclass) when either input
    is unparseable — mirrors the contract documented on
    ``versions.compare`` so callers can catch the package-wide error
    rather than the underlying library's exception.
    """
    if _HAS_PACKAGING:
        try:
            va = Version(a)
            vb = Version(b)
        except ValueError as e:
            # ValueError, not just its InvalidVersion subclass:
            # CPython's int digit limit raises bare ValueError inside
            # packaging on a crafted huge-digit version component.
            msg = f"invalid PEP 440 version: {e}"
            raise VersionError(msg) from e
        if va == vb:
            return 0
        return -1 if va < vb else 1
    try:
        return _fallback_compare(a, b)
    except ValueError as e:
        raise VersionError(str(e)) from e


# ---------------------------------------------------------------------------
# Fallback comparator — covers X.Y.Z[aN|bN|rcN][.postN][.devN] adequately.
# Operators with weird versions (epochs, local versions) should
# install `packaging` for correct results.
# ---------------------------------------------------------------------------

_FALLBACK_RE = re.compile(
    r"""
    ^
    (?P<release>\d+(?:\.\d+)*)
    (?:(?P<pre_l>a|b|c|rc|alpha|beta|pre)(?P<pre_n>\d+))?
    (?:\.post(?P<post>\d+))?
    (?:\.dev(?P<dev>\d+))?
    $
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Pre-release label normalisation.
_PRE_NORMALISE = {
    "a": "a", "alpha": "a",
    "b": "b", "beta": "b",
    "c": "rc", "rc": "rc", "pre": "rc",
}


def _fallback_compare(a: str, b: str) -> int:
    pa = _fallback_parse(a)
    pb = _fallback_parse(b)
    # release tuple
    ra, rb = pa[0], pb[0]
    # Pad shorter with zeros for component-wise compare.
    longest = max(len(ra), len(rb))
    ra = ra + (0,) * (longest - len(ra))
    rb = rb + (0,) * (longest - len(rb))
    if ra != rb:
        return -1 if ra < rb else 1

    def suffix_key(parsed):
        _, pre, post, dev = parsed
        # Only a bare .devN precedes every pre-release.
        if pre is not None:
            label, number = pre
            phase = {"a": 1, "b": 2, "rc": 3}[label]
        else:
            phase = 0 if post is None and dev is not None else 4
            number = 0
        # No post suffix precedes .post0. Each .devN precedes its target.
        return phase, number, -1 if post is None else post, dev is None, dev or 0

    ka, kb = suffix_key(pa), suffix_key(pb)
    return (ka > kb) - (ka < kb)


def _fallback_parse(v: str) -> tuple[tuple[int, ...],
                                      tuple[str, int] | None,
                                      int | None,
                                      int | None]:
    """Best-effort parse for the X.Y.Z[aN|bN|rcN][.postN][.devN] subset."""
    m = _FALLBACK_RE.match(v.strip())
    if not m:
        msg = f"unparseable PEP 440 (fallback): {v!r}"
        raise ValueError(msg)
    release = tuple(int(x) for x in m.group("release").split("."))
    pre = None
    if m.group("pre_l") is not None:
        label = _PRE_NORMALISE[m.group("pre_l").lower()]
        pre = (label, int(m.group("pre_n")))
    post = int(m.group("post")) if m.group("post") else None
    dev = int(m.group("dev")) if m.group("dev") else None
    return release, pre, post, dev
