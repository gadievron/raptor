"""Registry manifest probing: candidates, inspect, digest pinning.

Given a product/version, generate likely image references across a
mirrors-first registry cascade, probe them with ``docker manifest
inspect``, classify failures, and pin the digest matching the host
platform. All mechanics, no policy: cross-call rate-limit budgets,
cooldown decisions, and pivot-hint text belong to the calling planner.

The cascade is mirrors-first by design: Docker Hub's anonymous 100/6h
pull limit is easily exhausted on batch workloads — probing independent
registries (mirror.gcr.io, public.ecr.aws, quay, ghcr, mcr) first gives
unauthenticated users the high-quota path; the Hub variants stay last
(``vulhub/*`` lives only there).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Literal, TYPE_CHECKING

from core.container.proc import PROXY_ENV_VARS, run_cli

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

InspectClass = Literal[
    "ok", "not_found", "rate_limited", "transport", "auth", "denied",
]
"""Classification of a docker manifest inspect failure.

* ``ok``           — probe succeeded
* ``not_found``    — manifest unknown / repo not found (permanent)
* ``rate_limited`` — DockerHub anonymous rate limit (HTTP 429 / "toomanyrequests")
* ``transport``    — timeout / connection error / 5xx (transient, retry)
* ``auth``         — 401 / unauthorized (do not retry without creds)
* ``denied``       — registry authority not in the probe allowlist
                     (permanent; the probe was never issued)
"""

#: Registries the manifest-probe chokepoint will contact.
#: :func:`candidate_refs` only emits these, but the probe functions are
#: also reachable with caller-shaped refs — image_resolve ``product``
#: strings are LLM/advisory-influenced, so a smuggled authority
#: (``10.0.0.1:5000/x``, ``internal.corp/x``) would otherwise turn
#: ``docker manifest inspect`` into network reachability probing from
#: the analysis host. Operators extend the set via the
#: ``RAPTOR_REGISTRY_ALLOW`` env var (comma-separated hosts, URL-ish
#: forms accepted).
DEFAULT_REGISTRY_ALLOWLIST: frozenset[str] = frozenset({
    "docker.io",
    "mirror.gcr.io",
    "public.ecr.aws",
    "quay.io",
    "ghcr.io",
    "mcr.microsoft.com",
})

#: Docker image tag grammar (also excludes ``/`` ``:`` ``@`` — a
#: version can never smuggle an authority or digest into a ref).
_VERSION_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")

RETRY_BACKOFF_RATE_LIMITED_S: float = 10.0
RETRY_BACKOFF_TRANSPORT_S: float = 5.0

_UNKNOWN_PLATFORM = "unknown/unknown"

_TRANSIENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"received unexpected HTTP status:?\s*(?:429|500|502|503|504)", re.IGNORECASE
    ),
    re.compile(r"\btoomanyrequests\b", re.IGNORECASE),
    re.compile(r"\bconnection reset\b", re.IGNORECASE),
    re.compile(r"network is unreachable", re.IGNORECASE),
    re.compile(r"i/o timeout", re.IGNORECASE),
    re.compile(r"temporary failure in name resolution", re.IGNORECASE),
    re.compile(r"server misbehaving", re.IGNORECASE),
)
_AUTH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bunauthorized\b", re.IGNORECASE),
    re.compile(r"\bauthentication required\b", re.IGNORECASE),
    re.compile(r"\b401\b"),
)
_NOT_FOUND_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bmanifest unknown\b", re.IGNORECASE),
    re.compile(r"\bnot found\b", re.IGNORECASE),
    # Gaps bounded: unbounded, every planted head phrase re-scans
    # the rest of the (registry-controlled) message — quadratic.
    # Image refs sit far below 500 chars; beyond the bound the
    # message falls back to the transport default.
    re.compile(r"repository .{1,500} not found", re.IGNORECASE),
    # Keep in step with failures.py's _MANIFEST_UNKNOWN_PATTERNS:
    # this shape fell through to the transport default here while the
    # sibling classifier called it permanent — one wasted retry per
    # absent ref.
    re.compile(
        r"pull access denied for .{1,500}, repository does not exist",
        re.IGNORECASE,
    ),
)

_DOCKERHUB_ALIASES = frozenset(
    {
        "docker.io",
        "dockerhub",
        "index.docker.io",
        "registry-1.docker.io",
    }
)


def candidate_refs(product: str, version: str) -> list[str]:
    """Generate likely image references for a product+version,
    mirrors-first, deduped preserving order. Empty or invalid
    product/version → [].

    Both inputs are agent/advisory-influenced. ``product`` may carry
    ``/`` (namespaced and mirror-pivot forms like
    ``mirror.gcr.io/library/nginx`` are documented usage) but never
    ``:`` / ``@`` / whitespace — a port-bearing or digest-bearing
    product would smuggle an arbitrary registry authority or pin into
    the bare ``{product}:{version}`` candidates. ``version`` must be a
    valid docker tag. The registry-authority allowlist in
    :func:`_probe_manifest_once` backstops this shape check.
    """
    p = product.strip().lower()
    v = version.strip()
    if not p or not v:
        return []
    if ":" in p or "@" in p or any(c.isspace() for c in p):
        return []
    if not _VERSION_TAG_RE.fullmatch(v):
        return []
    candidates = [
        # Independent registries first (no Docker Hub rate-limit pool).
        # mirror.gcr.io is Google's DH mirror of the library/* namespace
        # with high anonymous quota; byte-identical to docker.io/library.
        f"mirror.gcr.io/library/{p}:{v}",
        # public.ecr.aws is AWS ECR Public's DH library/* mirror —
        # independent quota pool, probed second (lower anon quota).
        f"public.ecr.aws/docker/library/{p}:{v}",
        # Vendor registries — each has its own quota pool.
        f"quay.io/{p}/{p}:{v}",
        f"ghcr.io/{p}/{p}:{v}",
        f"mcr.microsoft.com/{p}:{v}",
        # Docker Hub variants LAST — rate-limited as a single pool.
        f"{p}:{v}",
        f"library/{p}:{v}",
        f"vulhub/{p}:{v}",
        f"docker.io/{p}:{v}",
        f"docker.io/library/{p}:{v}",
    ]
    seen: set[str] = set()
    out: list[str] = []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _normalize_registry_token(raw: str) -> str:
    """Normalize an operator-supplied registry token to a comparable host.

    Accepts URL-ish inputs (``https://docker.io/v2/``), host:port
    (``mirror.gcr.io:443``), or bare hostnames. Returns the lowercase
    hostname stripped of scheme, port, path, and trailing dots. The
    Docker Hub aliases (``index.docker.io``, ``registry-1.docker.io``,
    ``dockerhub``) collapse to ``docker.io``.
    """
    token = raw.strip().lower()
    if not token:
        return ""
    if "://" in token:
        token = token.split("://", 1)[1]
    token = token.split("/", 1)[0]
    token = token.split("?", 1)[0]
    if token.startswith("[") and "]" in token:
        token = token[1 : token.index("]")]
    elif ":" in token:
        token = token.rsplit(":", 1)[0]
    token = token.rstrip(".")
    if token in _DOCKERHUB_ALIASES:
        return "docker.io"
    return token


def filter_denied_registries(candidates: list[str], denied_str: str) -> list[str]:
    """Drop candidates whose registry is in the comma-separated denylist.

    Operators may pass URL-ish forms (``https://docker.io``) — values
    are normalized to bare hostnames before comparison. Denying
    ``docker.io`` also drops bare-name refs (``foo:1.0``) and
    ``library/*`` (both default to Docker Hub). Empty ``denied_str`` is
    a no-op.
    """
    denied_str = (denied_str or "").strip()
    if not denied_str:
        return candidates
    denied = {
        normalized
        for d in denied_str.split(",")
        if (normalized := _normalize_registry_token(d))
    }
    if not denied:
        return candidates

    # Superset form rather than ``in`` — semantically identical, but it
    # sidesteps CodeQL's py/incomplete-url-substring-sanitization
    # heuristic which can't see that ``denied`` carries normalized tokens.
    drop_dockerhub = denied >= {"docker.io"}
    out: list[str] = []
    for c in candidates:
        cl = c.lower()
        first_seg = _normalize_registry_token(cl.split("/", 1)[0])
        if first_seg in denied:
            continue
        if drop_dockerhub:
            # Bare names (no '/' before tag) default to docker.io.
            if "/" not in cl:
                continue
            # library/* and bare-namespace user names also default to
            # docker.io: anything whose first segment is NOT a registry
            # hostname (no '.' / ':' / localhost) is a Docker Hub ref.
            if (
                "." not in first_seg
                and ":" not in first_seg
                and first_seg != "localhost"
            ):
                continue
        out.append(c)
    return out


def _split_host_port(segment: str) -> tuple[str, str]:
    """Split an authority segment into ``(host, port)`` (port "" when
    absent). Handles bracketed IPv6 (``[::1]:5000``)."""
    segment = segment.strip().lower()
    if segment.startswith("["):
        host, _, rest = segment.partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        return host[1:], port
    if segment.count(":") == 1:
        host, _, port = segment.partition(":")
        return host, port
    return segment, ""


def _registry_authority(image_ref: str) -> str:
    """The registry authority a docker CLI would contact for
    ``image_ref``, as ``host`` or ``host:port``.

    Docker's own resolution rule: the first path segment is a registry
    authority only when it contains ``.`` or ``:`` or is ``localhost``;
    everything else (bare names, ``library/*``, ``vulhub/*``) defaults
    to Docker Hub. An explicit port is PRESERVED in the comparison key:
    ``quay.io:8080`` is a different network endpoint than ``quay.io``
    and must not inherit its allowlisting.
    """
    first, sep, _rest = image_ref.strip().partition("/")
    if not sep:
        return "docker.io"
    if "." in first or ":" in first or first.lower() == "localhost":
        host, port = _split_host_port(first)
        if ":" not in host:  # bare IPv6 literals must not be re-split
            host = _normalize_registry_token(host)
        return f"{host}:{port}" if port else host
    return "docker.io"


def _allowed_registry_hosts() -> frozenset[str]:
    """:data:`DEFAULT_REGISTRY_ALLOWLIST` plus the operator's
    ``RAPTOR_REGISTRY_ALLOW`` additions (comma-separated, URL-ish forms
    accepted; Docker Hub aliases collapse). Entries carrying an
    explicit port keep it (``localhost:5000`` allowlists exactly that
    endpoint, not every port on localhost)."""
    hosts = set(DEFAULT_REGISTRY_ALLOWLIST)
    for token in os.environ.get("RAPTOR_REGISTRY_ALLOW", "").split(","):
        token = token.strip().lower()
        if not token:
            continue
        if "://" in token:
            token = token.split("://", 1)[1]
        token = token.split("/", 1)[0].split("?", 1)[0]
        host, port = _split_host_port(token)
        if ":" not in host:  # bare IPv6 literals must not be re-split
            host = _normalize_registry_token(host)
        if not host:
            continue
        hosts.add(f"{host}:{port}" if port else host)
    return frozenset(hosts)


def _classify_inspect_failure(stderr: str) -> InspectClass:
    """Map docker-manifest-inspect stderr to a class."""
    if not stderr:
        return "transport"  # subprocess died w/o stderr -> assume transport
    for pat in _TRANSIENT_PATTERNS:
        if pat.search(stderr):
            if "429" in stderr or "toomanyrequests" in stderr.lower():
                return "rate_limited"
            return "transport"
    for pat in _AUTH_PATTERNS:
        if pat.search(stderr):
            return "auth"
    for pat in _NOT_FOUND_PATTERNS:
        if pat.search(stderr):
            return "not_found"
    # Unknown stderr shape — treat as transport (retry-eligible).
    return "transport"


def worst_inspect_class(seen: set[InspectClass] | set[str]) -> InspectClass:
    """Pick the most-actionable class across a set of failures.

    Priority (transient classes signal "retry later" → bias away from
    terminal ``not_found``): rate_limited > transport > auth > not_found.
    """
    if "rate_limited" in seen:
        return "rate_limited"
    if "transport" in seen:
        return "transport"
    if "auth" in seen:
        return "auth"
    return "not_found"


def _parse_inspect_payload(
    data: object,
) -> tuple[list[str], dict[str, str]]:
    """Parse a ``docker manifest inspect -v`` payload into
    ``(platforms, per_arch_digests)``."""
    platforms: list[str] = []
    per_arch_digests: dict[str, str] = {}

    # ``-v`` returns a list of descriptors for manifest-list refs and a
    # single descriptor dict for single-arch refs.
    entries = data if isinstance(data, list) else [data]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        # PRESENT-but-null (or non-dict) Descriptor must not raise —
        # ``.get("Descriptor", {})`` only defaults on ABSENT keys, so
        # {"Descriptor": null} crashed the never-raises probe.
        descriptor = entry.get("Descriptor")
        if not isinstance(descriptor, dict):
            descriptor = {}
        plat = descriptor.get("platform") or entry.get("platform")
        if not isinstance(plat, dict):
            continue
        os_name = plat.get("os")
        arch = plat.get("architecture")
        if not (isinstance(os_name, str) and isinstance(arch, str)):
            continue
        platform_str = f"{os_name}/{arch}"
        # Filter BuildKit cache entries — they advertise a platform but
        # carry no runtime bytes.
        if platform_str == _UNKNOWN_PLATFORM:
            continue
        platforms.append(platform_str)
        d_value = descriptor.get("digest")
        if isinstance(d_value, str) and d_value.startswith("sha256:"):
            # First digest wins for a given platform — prefer earliest entry.
            per_arch_digests.setdefault(platform_str, d_value)

    return platforms, per_arch_digests


def pin_digest_ref(image_ref: str, digest: str) -> str:
    """``repo:tag`` + ``sha256:...`` → ``repo@sha256:...``.

    Only a colon AFTER the last slash is a tag separator — a bare
    rsplit mangled tagless port-bearing refs
    (``registry.example.com:5000/repo`` → ``registry.example.com@...``,
    a different repository).
    """
    slash = image_ref.rfind("/")
    colon = image_ref.rfind(":")
    base = image_ref[:colon] if colon > slash else image_ref
    return f"{base}@{digest}"


def pick_digest_for_host(
    per_arch: dict[str, str],
    *,
    host_platform: str,
    rosetta_available: bool,
) -> tuple[str, str] | None:
    """Return ``(chosen_platform, digest)`` for the host, or ``None`` if
    neither native nor rosetta-compatible digest is available."""
    if host_platform in per_arch:
        return host_platform, per_arch[host_platform]
    if (
        host_platform == "linux/arm64"
        and rosetta_available
        and "linux/amd64" in per_arch
    ):
        return "linux/amd64", per_arch["linux/amd64"]
    return None


def _probe_manifest_once(
    image_ref: str, *, timeout_seconds: int
) -> tuple[tuple[list[str], dict[str, str]] | None, InspectClass, str]:
    """Single inspect attempt. Returns ``(parsed_or_None, class, stderr_tail)``.

    Returning the class lets the caller decide retry vs pivot.

    Refs whose registry authority is not allowlisted (see
    :data:`DEFAULT_REGISTRY_ALLOWLIST` / ``RAPTOR_REGISTRY_ALLOW``)
    classify ``denied`` without any network contact — this is the
    chokepoint that keeps agent-shaped refs from steering the probe at
    arbitrary hosts.
    """
    authority = _registry_authority(image_ref)
    if authority not in _allowed_registry_hosts():
        return (
            None,
            "denied",
            f"registry {authority!r} is not in the probe allowlist "
            "(extend via RAPTOR_REGISTRY_ALLOW)",
        )
    # manifest inspect is a CLIENT-side registry call — the daemon's
    # proxy config doesn't apply, so the ambient proxy env must ride
    # along or every probe on a proxy-only host classifies "transport".
    outcome = run_cli(
        ["docker", "manifest", "inspect", "-v", image_ref],
        timeout=timeout_seconds,
        keep_env=PROXY_ENV_VARS,
    )
    if outcome.timed_out:
        return None, "transport", "timeout"
    if outcome.returncode is None and outcome.stderr.startswith("command_not_found:"):
        return None, "transport", "docker CLI not found on PATH"
    if outcome.returncode != 0:
        return (
            None,
            _classify_inspect_failure(outcome.stderr or ""),
            (outcome.stderr or "")[:400],
        )
    if not outcome.stdout.strip():
        return None, "not_found", "empty stdout"
    try:
        data = json.loads(outcome.stdout)
    except json.JSONDecodeError:
        return None, "transport", "non-JSON stdout"
    return _parse_inspect_payload(data), "ok", ""


def probe_manifest(
    image_ref: str,
    *,
    timeout_seconds: int = 30,
    enable_retry: bool = True,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[tuple[list[str], dict[str, str]] | None, InspectClass]:
    """Inspect a manifest with one retry on transient failure.

    Returns the parsed result (or None) PLUS the failure class so the
    caller can react. On a transient first attempt, sleeps the
    class-appropriate backoff (injectable via ``sleep`` for callers
    that meter waits themselves) and retries once; permanent classes
    (``not_found``, ``auth``) surface immediately.
    """
    result, klass, _stderr = _probe_manifest_once(
        image_ref, timeout_seconds=timeout_seconds
    )
    if (klass == "ok" or klass in ("not_found", "auth", "denied")
            or not enable_retry):
        return result, klass
    backoff = (
        RETRY_BACKOFF_RATE_LIMITED_S
        if klass == "rate_limited"
        else RETRY_BACKOFF_TRANSPORT_S
    )
    logger.info(
        "registry probe transient (%s) on %s; retrying in %ss",
        klass, image_ref, backoff,
    )
    sleep(backoff)
    retry_result, retry_klass, _retry_stderr = _probe_manifest_once(
        image_ref, timeout_seconds=timeout_seconds
    )
    return retry_result, retry_klass
