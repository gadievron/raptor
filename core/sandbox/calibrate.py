"""Generic sandbox-binary calibration.

Build a reproducible "fingerprint" of what an external binary touches
when it runs — filesystem paths it reads/writes/stats AND outbound
hostnames it tries to reach. The fingerprint is keyed on
``(sha256(realpath(binary)), env_signature)`` and cached on disk so
repeat callers don't re-spawn the binary every invocation.

Why generalise:
    Hardcoded sandbox allowlists drift silently across binary versions
    and operator setups. Examples:
      * Anthropic adds a new endpoint → cc_dispatch's hardcoded
        ``api.anthropic.com`` allowlist breaks.
      * Operator points pip at a corporate index → ``pypi.org`` is
        never touched, ``pypi.corp.example`` is.
      * codeql on a GHE host pulls packs from ``ghe.corp.example``
        instead of ``github.com``.
    Auto-calibration resolves the actual reach empirically and
    surfaces a profile the operator (or downstream allowlist code)
    can consume.

Threat model:
    Calibration is a portability / drift-detection tool, NOT a
    security feature. The probe runs the binary once with a
    permissive policy — by the time we observe its behaviour, the
    binary has already executed. Defense against malicious binary
    updates lives upstream (signed installers, package-hash
    verification). The cache itself is mode-0600; on load the cached
    ``binary_sha256`` is re-checked against the on-disk binary (a
    staleness / corruption guard, not an integrity seal — the
    observational fields carry no digest of their own). Tampering by
    an attacker who can write ``~/.cache/raptor/`` is bounded by the
    attacker's existing same-UID access.

API:
    calibrate_binary(bin_path, probe_args, *, env_keys=()) → SandboxProfile
        Spawn the probe synchronously, return the fresh profile,
        and cache it. Used by power callers that always want a
        live measurement.
    load_or_calibrate(bin_path, probe_args, *, env_keys=(), force=False)
        Cache-first variant. The default cc_dispatch consumer
        path. ``force=True`` skips the cache and recalibrates.
    clear_cache(bin_path=None, *, errors=None)
        Drop one or all cache entries. ``raptor sandbox calibrate
        --clear`` calls this.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import pwd
import stat
import tempfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from core.atomic_fs import write_text_atomically
from core.json import dumps_artifact, dumps_canonical
from core.sandbox.evidence import _unique_evidence_object
from core.security.file_policy import validate_file_permissions
from core.security.log_sanitisation import sanitise_exception_message, sanitise_for_terminal
from core.timestamps import utc_now_iso

logger = logging.getLogger(__name__)


# Cache layout. Per-profile JSON files keyed by fingerprint hex —
# hexdigest avoids per-platform path-separator weirdness in the
# fingerprint and stays under 64 chars (well within ext4/APFS leaf
# limits). Mode 0700 on the dir, 0600 on the files: same-UID
# attacker can read+write either way, but discouraging cross-user
# bleed reduces the surface for misconfigured shared homedirs
# (e.g. tmpfs /home setups in CI).
# Earlier records did not require trusted, loss-free observations.
_CACHE_VERSION = 3
# Match the observation reader's total input ceiling. Cache entries are
# normally much smaller, but damaged artifacts must not be unbounded.
_MAX_CACHE_BYTES = 64 * 1024 * 1024
# Passwd-derived home, never $HOME: cached profiles feed sandbox
# policy decisions, and $HOME survives get_safe_env() (allowlisted),
# so a HOME-steered cache dir would let a composed invocation feed
# attacker-authored profiles to every later run. The passwd entry is
# kernel-account truth that argv/env composition cannot move (same
# derivation as disable_consent._consents_dir).
_CACHE_DIR = (Path(pwd.getpwuid(os.geteuid()).pw_dir)
              / ".cache" / "raptor" / "sandbox-profiles")


# Calibration probe defaults. Operators tune these via the CLI; the
# library API is intentionally explicit to keep callers honest about
# what they're measuring.
_DEFAULT_PROBE_TIMEOUT_S = 30


@dataclass(frozen=True)
class ConnectTarget:
    """Lower-level connect destination from the tracer's sockaddr
    decode. Mirrors core.sandbox.observe_profile.ConnectTarget so
    callers comparing the two see the same shape; redefined here
    rather than imported to keep this module's import graph
    minimal."""
    ip: str
    port: int
    family: str  # AF_INET | AF_INET6


@dataclass
class SandboxProfile:
    """Fingerprint of a binary's sandbox reach.

    Filesystem fields (paths_*) come from observe-mode tracer
    records: every open()/openat()/stat() the binary issues during
    the probe.

    Network fields:
      proxy_hosts
        HOSTNAMES the binary attempted to reach via the egress
        proxy. This is the load-bearing field for downstream
        consumers like cc_dispatch — proxy_hosts maps directly to
        the ``proxy_hosts=`` kwarg of ``sandbox()``.
      connect_targets
        Raw IP:port from tracer connect() records. Diagnostic only;
        callers should NOT use this as an allowlist (IP-based
        allowlisting fails on CDNs, anycast, multi-region cloud
        endpoints). Kept so an operator inspecting a profile can
        see what fell outside the proxy.

    Identity fields:
      binary_sha256
        sha256 of the resolved binary's content. Re-checked on
        cache load; mismatch triggers recalibration. Defeats stale
        caches after binary updates.
      env_signature
        sha256 of the relevant env-var subset at calibration time.
        Two profiles for the same binary differ when the relevant
        env (e.g. PIP_INDEX_URL) differs.
      captured_at
        ISO-8601 UTC. Diagnostic only — the cache is keyed by
        fingerprint, not age.
      probe_args
        Argv passed to the binary during calibration. Operators
        replaying calibration use the same args.
      cache_version
        Schema version. Bumped when the on-disk shape changes;
        load_or_calibrate ignores entries with old versions.
    """
    binary_path: str
    binary_sha256: str
    env_signature: str
    captured_at: str
    probe_args: list[str] = field(default_factory=list)
    paths_read: list[str] = field(default_factory=list)
    paths_written: list[str] = field(default_factory=list)
    paths_stat: list[str] = field(default_factory=list)
    proxy_hosts: list[str] = field(default_factory=list)
    connect_targets: list[ConnectTarget] = field(default_factory=list)
    cache_version: int = _CACHE_VERSION

    def to_json(self) -> str:
        """Stable JSON serialisation. ConnectTarget round-trips via
        asdict; lists are kept in insertion order (which is set-
        normalised at construction time so two probes of the same
        binary produce identical JSON modulo timestamp)."""
        d = asdict(self)
        # Filesystem paths and argv may contain surrogate-escaped bytes.
        # JSON escapes retain them without producing invalid UTF-8 text.
        return dumps_artifact(d, ensure_ascii=True)

    @classmethod
    def from_json(cls, raw: str) -> SandboxProfile:
        try:
            d = json.loads(raw, object_pairs_hook=_unique_evidence_object)
        except RecursionError as exc:
            raise ValueError("SandboxProfile JSON is too deeply nested") from exc
        if not isinstance(d, dict):
            msg = (
                f"SandboxProfile JSON must be an object, "
                f"got {type(d).__name__}"
            )
            raise TypeError(msg)
        for name in ("binary_path", "binary_sha256", "env_signature",
                     "captured_at"):
            if name in d and not isinstance(d[name], str):
                raise TypeError(f"SandboxProfile {name} must be a string")
        for name in ("probe_args", "paths_read", "paths_written",
                     "paths_stat", "proxy_hosts"):
            if name in d and (
                not isinstance(d[name], list)
                or any(not isinstance(item, str) for item in d[name])
            ):
                raise TypeError(f"SandboxProfile {name} must be a list of strings")
        if "cache_version" in d and type(d["cache_version"]) is not int:
            raise TypeError("SandboxProfile cache_version must be an integer")
        targets = d.get("connect_targets", [])
        if not isinstance(targets, list):
            raise TypeError("SandboxProfile connect_targets must be a list")
        connects = []
        for target in targets:
            if not isinstance(target, dict):
                raise TypeError("SandboxProfile connection must be an object")
            if (not isinstance(target.get("ip"), str)
                    or not isinstance(target.get("family"), str)
                    or type(target.get("port")) is not int):
                raise TypeError("SandboxProfile connection has invalid field types")
            connects.append(ConnectTarget(**target))
        d["connect_targets"] = connects
        # A missing version cannot promote a legacy record into this epoch.
        d.setdefault("cache_version", 1)
        return cls(**d)


# ---------------------------------------------------------------------------
# Fingerprint
# ---------------------------------------------------------------------------





def _sha256_file(path: Path) -> str:
    """Fingerprint one regular binary without unbounded special-file reads."""
    fd = None
    try:
        fd = os.open(
            path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
        )
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise OSError(errno.EINVAL, "calibration binary is not a regular file", str(path))
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                raise OSError(errno.EIO, "calibration binary shortened while hashing", str(path))
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            raise OSError(errno.EIO, "calibration binary grew while hashing", str(path))
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise OSError(errno.EIO, "calibration binary changed while hashing", str(path))
        return digest.hexdigest()
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _env_signature(env_keys: Iterable[str]) -> str:
    """Stable signature of the relevant env-var subset.

    Sorted by key so order doesn't influence the fingerprint. Empty
    or unset env vars participate as ``KEY=`` so toggling a flag
    on→off→on round-trips to the same signature only when the value
    matches. Returns the empty-string sentinel sig when env_keys is
    empty.
    """
    keys = sorted(set(env_keys or ()))
    if not keys:
        return hashlib.sha256(b"").hexdigest()
    parts = []
    for k in keys:
        v = os.environ.get(k, "")
        # Length-prefix to disambiguate "FOO=" + "BAR=baz" from
        # "FOOBAR=baz" — a synthetic edge case in practice but
        # cheap to defend.
        parts.append(f"{len(k)}:{k}={len(v)}:{v}")
    # POSIX environ decodes non-UTF-8 bytes with surrogateescape. Recover
    # those bytes while retaining the historical encoding for valid text.
    return hashlib.sha256(
        "\n".join(parts).encode("utf-8", errors="surrogateescape")
    ).hexdigest()


def _fingerprint(bin_sha: str, env_sig: str,
                 probe_args: Iterable[str] = ("--version",)) -> str:
    """Cache identity includes binary content, environment, and argv."""
    h = hashlib.sha256()
    h.update(bin_sha.encode("ascii"))
    h.update(b"\0")
    h.update(env_sig.encode("ascii"))
    h.update(b"\0")
    h.update(dumps_canonical(list(probe_args)).encode("ascii"))
    return h.hexdigest()


def _cache_path_for(fingerprint: str) -> Path:
    return _CACHE_DIR / f"{fingerprint}.json"


def _now_iso() -> str:
    # Repo-prevailing "+00:00" (was "Z"): captured_at is parsed via
    # fromisoformat (both shapes accepted) or compared by equality
    # only, never ordered as a raw string.
    return utc_now_iso(precision="s")


def _probe_env(env_keys: Iterable[str]) -> dict | None:
    """Child env for the calibration probe, honouring ``env_keys``.

    The cache key discriminates on the ``env_keys`` values, so the
    probe must actually SEE them — pre-fix the probe never received
    an env and the sandbox spawned it under ``get_safe_env()``, which
    strips exactly the discriminator variables (e.g.
    ``CLAUDE_CODE_USE_BEDROCK`` / ``ANTHROPIC_BASE_URL``): every env
    shape produced the identical measurement, and a Bedrock-configured
    operator got a direct-endpoint profile cached under the Bedrock
    fingerprint.

    Returns ``get_safe_env()`` overlaid with exactly the declared
    discriminator keys from the operator environment (set → copied
    in; unset → removed, so a stale allowlisted value can't leak
    through). ``None`` when no keys are declared — the sandbox then
    applies its own safe-env default, unchanged.
    """
    keys = sorted(set(env_keys or ()))
    if not keys:
        return None
    from core.config import RaptorConfig
    env = RaptorConfig.get_safe_env()
    for k in keys:
        v = os.environ.get(k)
        if v is None:
            env.pop(k, None)
        else:
            env[k] = v
    return env


# ---------------------------------------------------------------------------
# Probe spawn
# ---------------------------------------------------------------------------


_KEY_ADVICE = (
    "Scans are not blocked: saved profiles and built-in host lists stay in "
    "use. To allow another host, add it to sca-proxy-hosts.json or "
    "codeql-proxy-hosts.json in ~/.config/raptor. To calibrate, use an "
    "account without a models config."
)


def _spawn_probe(
    bin_path: Path,
    probe_args: list[str],
    *,
    timeout: float,
    extra_env: dict | None = None,
) -> tuple[SandboxProfile, int]:
    """Run the probe under sandbox(observe=True, audit-log proxy).

    Returns (partial_profile_with_observed_data, return_code). The
    partial profile only carries the OBSERVATIONAL fields
    (paths_read/written/stat + connect_targets + proxy_hosts) plus
    captured_at; identity fields (binary_path / sha256 /
    env_signature / probe_args) are filled by the caller, which has
    that data already.
    """
    # Lazy imports — keep this module importable on hosts without
    # the full sandbox stack (e.g. CI just running cache-layer
    # unit tests via mocked spawn).
    from core.sandbox import run as sandbox_run
    from core.sandbox.errors import LiveKeyModeRefused
    from core.sandbox.observe_profile import (
        parse_observe_log,
    )

    with tempfile.TemporaryDirectory(prefix="raptor-calibrate-") as scratch:
        scratch_path = Path(scratch)
        # Permissive proxy: ``observe=True`` forces audit_mode, and
        # the proxy auto-engages audit_log_only when audit_mode +
        # use_egress_proxy are both True. In that mode every CONNECT
        # is logged regardless of allowlist (would-deny events are
        # still allowed through), which is the whole point of
        # calibration — measure reach, don't constrain it.
        # ``proxy_hosts`` can't be empty (sandbox() rejects that for
        # safety reasons), so pass a sentinel placeholder that no
        # binary should ever actually reach. The placeholder isn't
        # an allowlist for the probe — audit_log_only sees through
        # it — but it satisfies the API contract.
        # require_proxy_netns is deliberately NOT set here: the
        # probe binary is operator-designated and trusted (codeql,
        # claude, ...), and nothing from a scanned repo reaches this
        # execution. Calibration is MEASUREMENT, not containment —
        # audit_log_only already lets every CONNECT through by
        # design, so the netns tier adds no enforcement here and
        # requiring it would only make calibration fail on
        # netns-less hosts (00015 requires the netns tier only for
        # repo-influenced egress).
        try:
            result = sandbox_run(
                [str(bin_path)] + list(probe_args),
                target=str(scratch_path),
                output=str(scratch_path),
                observe=True,
                use_egress_proxy=True,
                proxy_hosts=["raptor-calibrate.invalid"],
                caller_label="calibrate",
                capture_output=True, text=True,
                env=extra_env,
                timeout=timeout,
            )
        except LiveKeyModeRefused as exc:
            raise LiveKeyModeRefused(
                "calibration is not available while a models config is present: "
                "it lets the probed program read any file, API keys included",
                _KEY_ADVICE) from exc
        nonce = result.sandbox_info.get("observe_nonce")  # type: ignore[attr-defined]
        # current_run=True: this parse reads a run THIS process just
        # executed. On a degraded host that produced no nonce it
        # refuses the target-writable legacy log location and demotes
        # nonce trust — without it a probed binary on such a host
        # could plant a forged log and poison the cached Landlock
        # allowlists this profile feeds.
        observed = parse_observe_log(
            scratch_path, expected_nonce=nonce,
            sandbox_info=result.sandbox_info,  # type: ignore[attr-defined]
            current_run=True,
        )
        if not observed.nonce_trusted:
            raise RuntimeError(
                "calibration observation is untrusted; profile was not cached")
        if observed.capture_incomplete or observed.budget_truncated:
            raise RuntimeError(
                "calibration observation is incomplete; profile was not cached")

        # Hostnames from the proxy event log (which records the
        # CONNECT target by name regardless of allow/deny). De-dup
        # + sort so repeated probes of the same binary produce
        # identical profiles (modulo timestamp).
        events = result.sandbox_info.get("proxy_events") or ()  # type: ignore[attr-defined]
        if any(
            isinstance(ev, dict) and ev.get("result") == "buffer_overflow"
            and (ev.get("dropped", 0) > 0 or ev.get("dropped_denials", 0) > 0)
            for ev in events
        ):
            raise RuntimeError(
                "calibration proxy observation is incomplete; profile was not cached")
        hosts = sorted({
            ev["host"] for ev in events
            if isinstance(ev, dict) and ev.get("host")
        })

        # Map observe ConnectTarget → our local dataclass. De-dup +
        # sort like every other observational list so to_json's
        # "identical JSON modulo timestamp" promise holds for repeat
        # probes (frozen dataclass is hashable; sort by field tuple
        # since order=True isn't set).
        connects = sorted(
            {
                ConnectTarget(ip=t.ip, port=t.port, family=t.family)
                for t in observed.connect_targets
            },
            key=lambda t: (t.family, t.ip, t.port),
        )

        # Build the partial profile. Identity fields filled by
        # caller; we don't have them here.
        profile = SandboxProfile(
            binary_path="",
            binary_sha256="",
            env_signature="",
            captured_at=_now_iso(),
            probe_args=list(probe_args),
            paths_read=sorted(set(observed.paths_read)),
            paths_written=sorted(set(observed.paths_written)),
            paths_stat=sorted(set(observed.paths_stat)),
            proxy_hosts=hosts,
            connect_targets=connects,
        )
        return profile, result.returncode


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def calibrate_binary(
    bin_path,
    probe_args: Iterable[str] = ("--version",),
    *,
    env_keys: Iterable[str] = (),
    timeout: float = _DEFAULT_PROBE_TIMEOUT_S,
) -> SandboxProfile:
    """Run a fresh calibration probe and cache the result.

    Args:
        bin_path: path to the binary to probe. Resolved via
            ``Path.resolve()`` so ``~/.local/bin/claude`` and the
            real installation path produce the same fingerprint
            even when the symlink moves (Claude Code's self-update
            does this).
        probe_args: argv for the probe. Default ``--version``
            because every CLI worth calibrating supports it and
            the version handler typically exercises the same
            startup-time filesystem reach as a real run.
        env_keys: environment-variable names whose values should be
            part of the cache key. Empty = ignore env. Each tool
            has its own list (``CLAUDE_CODE_USE_BEDROCK`` /
            ``ANTHROPIC_BASE_URL`` for claude, ``PIP_INDEX_URL`` /
            ``PIP_EXTRA_INDEX_URL`` for pip, etc.).
        timeout: wall-clock cap on the probe. 30s is generous for
            ``--version`` invocations.

    Returns:
        SandboxProfile populated with the observed reach. Cached
        on disk; ``load_or_calibrate()`` will return the same
        object on the next call until the binary or env changes.

    Raises:
        FileNotFoundError if bin_path doesn't exist.
        OSError if the binary is unreadable, nonregular, or changes while hashing.
        RuntimeError if observe-mode failed to engage (no nonce
        produced — usually missing libseccomp / ptrace).
    """
    # These inputs are reused for identity, probe environment, and
    # execution. Materialise one-shot iterables before any consumer.
    probe_args = tuple(probe_args)
    env_keys = tuple(env_keys)
    bin_real = Path(bin_path).resolve()
    if not bin_real.exists():
        msg = f"calibrate_binary: {bin_path!r} does not exist"
        raise FileNotFoundError(msg)

    bin_sha = _sha256_file(bin_real)
    env_sig = _env_signature(env_keys)
    fp = _fingerprint(bin_sha, env_sig, probe_args)

    profile, rc = _spawn_probe(
        bin_real, list(probe_args), timeout=timeout,
        extra_env=_probe_env(env_keys),
    )
    # Fill identity fields the spawn helper couldn't know.
    profile.binary_path = str(bin_real)
    profile.binary_sha256 = bin_sha
    profile.env_signature = env_sig

    # Sanity: if observe didn't engage, all the lists are empty
    # AND there's no nonce. Surface that loudly — operators
    # asking for calibration should know if it didn't happen.
    if not (profile.paths_read or profile.paths_written
            or profile.paths_stat or profile.connect_targets
            or profile.proxy_hosts):
        # Probe ran but recorded NOTHING. Either the binary
        # genuinely touches nothing during ``--version``, or
        # observe-mode degraded silently. Don't cache an empty
        # profile — that would mask real reach behind a stale
        # placeholder. Raise so the caller can react.
        msg = (
            f"calibrate_binary: probe of {bin_real} produced no "
            f"records. Either the binary's probe args don't "
            f"exercise its startup paths, or observe-mode failed "
            f"to engage on this host (libseccomp/ptrace check). "
            f"Probe rc={rc}."
        )
        raise RuntimeError(msg)

    _save_to_cache(fp, profile)
    return profile


def _load_matching_cache(bin_sha: str, env_sig: str,
                         probe_args: Iterable[str]) -> SandboxProfile | None:
    """Read current or legacy keys only when all measured inputs match."""
    args = list(probe_args)
    current = _fingerprint(bin_sha, env_sig, args)
    # Old keys omitted argv. Their records still carry argv and env
    # metadata, so exact matches remain usable without another probe.
    legacy = hashlib.sha256((bin_sha + "\0" + env_sig).encode("ascii")).hexdigest()
    for fingerprint in (current, legacy):
        cached = _load_from_cache(fingerprint)
        if (cached is not None
                and cached.binary_sha256 == bin_sha
                and cached.env_signature == env_sig
                and cached.probe_args == args
                and cached.cache_version == _CACHE_VERSION):
            return cached
    return None


def load_or_calibrate(
    bin_path,
    probe_args: Iterable[str] = ("--version",),
    *,
    env_keys: Iterable[str] = (),
    force: bool = False,
    timeout: float = _DEFAULT_PROBE_TIMEOUT_S,
) -> SandboxProfile:
    """Return cached profile if fresh; calibrate otherwise.

    Cache freshness:
      * cache file exists for the (binary_sha256, env_signature,
        probe_args) fingerprint, AND
      * the stored binary_sha256 still matches the current binary
        (defends against the cache surviving a binary update with
        the SAME path), AND
      * stored environment and probe arguments match this request, AND
      * cache_version matches the current schema.

    `force=True` skips the freshness check and re-runs the probe.
    Useful after operator-side config changes that aren't covered
    by env_keys (e.g. ``~/.config/...``).
    """
    # These inputs are reused for identity, probe environment, and
    # execution. Materialise one-shot iterables before any consumer.
    probe_args = tuple(probe_args)
    env_keys = tuple(env_keys)
    bin_real = Path(bin_path).resolve()
    if not bin_real.exists():
        msg = f"load_or_calibrate: {bin_path!r} does not exist"
        raise FileNotFoundError(msg)

    if not force:
        bin_sha = _sha256_file(bin_real)
        env_sig = _env_signature(env_keys)
        cached = _load_matching_cache(bin_sha, env_sig, probe_args)
        if cached is not None:
            return cached

    return calibrate_binary(
        bin_real, probe_args=probe_args,
        env_keys=env_keys, timeout=timeout,
    )


def _save_to_cache(fingerprint: str, profile: SandboxProfile) -> None:
    """Persist a profile. mode 0600, dir mode 0700."""
    try:
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        # 0o700 = owner-only — most restrictive POSIX mode.
        os.chmod(_CACHE_DIR, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions
    except OSError as exc:
        logger.warning("calibrate: cache dir setup failed: %s",
                       sanitise_exception_message(exc))
        return
    path = _cache_path_for(fingerprint)
    # Atomic write: sandbox calibration cache. mode=0o600 to preserve
    # the owner-only posture the previous mkstemp+chmod pattern installed
    # (the shared primitive's default 0o644 would widen; the cache is
    # owner-scoped, not shared). Primitive adds fsync-file + fsync-
    # parent-dir durability the old direct-write lacked.
    # 0o600 = owner-only file mode.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions
    try:
        write_text_atomically(
            path, profile.to_json(),
            mode=0o600, tmp_prefix=".calibrate-tmp-",
        )
    except OSError as exc:
        logger.warning("calibrate: cache write failed for %s: %s",
                       sanitise_for_terminal(str(path)),
                       sanitise_exception_message(exc))



def _read_cache_profile(path: Path) -> SandboxProfile:
    """Read one bounded regular cache file without blocking on a FIFO."""
    fd = os.open(
        path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        | getattr(os, "O_CLOEXEC", 0),
    )
    read_failed = False
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("calibration cache entry is not a regular file")
        # The cache steers sandbox posture, so an entry another account
        # owns or can write is not trusted evidence. Refusal is a
        # ValueError, which the caller already treats as a cache miss —
        # the profile is recalibrated and rewritten with 0600/0700.
        validate_file_permissions(
            metadata, owner_uid=os.geteuid(), forbidden_mode_bits=0o022,
        )
        if metadata.st_size > _MAX_CACHE_BYTES:
            raise ValueError("calibration cache entry exceeds the byte limit")
        data = bytearray()
        while len(data) <= _MAX_CACHE_BYTES:
            chunk = os.read(fd, min(1 << 20, _MAX_CACHE_BYTES + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > _MAX_CACHE_BYTES:
            raise ValueError("calibration cache entry exceeds the byte limit")
    except BaseException:
        read_failed = True
        raise
    finally:
        try:
            os.close(fd)
        except OSError:
            # Keep cancellation/body errors primary, but a close-only
            # failure must still prevent successful metadata I/O.
            if not read_failed:
                raise
    return SandboxProfile.from_json(data.decode("utf-8"))


def _load_from_cache(fingerprint: str) -> SandboxProfile | None:
    path = _cache_path_for(fingerprint)
    try:
        return _read_cache_profile(path)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, KeyError) as exc:
        # Corrupt cache file (manual edit, partial write that
        # somehow escaped the atomic rename). Treat as miss; the
        # caller will recalibrate and overwrite.
        logger.warning(
            "calibrate: cache load failed for %s: %s "
            "(treating as miss)", sanitise_for_terminal(str(path)),
            sanitise_exception_message(exc),
        )
        return None


@contextlib.contextmanager
def _cache_entry_paths(*, report_errors: bool):
    """Own diagnostic enumeration so filesystem errors cannot look empty."""
    directory = _CACHE_DIR
    if not report_errors:
        yield directory.glob("*.json")
        return
    try:
        entries = os.scandir(directory)
    except FileNotFoundError:
        yield ()
        return
    with entries as iterator:
        yield (directory / entry.name for entry in iterator
               if entry.name.endswith(".json"))


def clear_cache(
    bin_path=None, *, errors: list[tuple[Path, OSError]] | None = None,
) -> int:
    """Delete one or all cache entries; return count removed.

    `bin_path=None` drops every entry. Otherwise the binary's sha
    determines the fingerprint to remove (env_keys are ignored —
    we drop EVERY env-variant of the named binary, since the
    operator's intent on `--clear <bin>` is "forget what we knew
    about this tool", not "forget one specific env shape").

    Entry I/O failures leave that entry alone and cleanup continues. When
    supplied, errors receives (path, original OSError) pairs so explicit
    cleanup commands can distinguish partial failure from an empty cache.
    Missing-entry races and unidentifiable corrupt profiles remain quiet.
    With a collector, enumeration uses explicit scandir so native directory
    errors propagate rather than appearing empty; its iterator always closes.
    """
    if errors is None and not _CACHE_DIR.exists():
        return 0

    with _cache_entry_paths(report_errors=errors is not None) as paths:
        if bin_path is None:
            n = 0
            for p in paths:
                try:
                    p.unlink()
                    n += 1
                except FileNotFoundError:
                    pass  # Another cleanup already removed this entry.
                except OSError as exc:
                    if errors is not None:
                        errors.append((p, exc))
            return n

        bin_real = Path(bin_path).resolve()
        if not bin_real.exists():
            return 0
        target_sha = _sha256_file(bin_real)
        n = 0
        for p in paths:
            try:
                cached = _read_cache_profile(p)
                if cached.binary_sha256 == target_sha:
                    p.unlink()
                    n += 1
            except FileNotFoundError:
                continue  # Another cleanup already removed this entry.
            except OSError as exc:
                if errors is not None:
                    errors.append((p, exc))
                continue
            except (ValueError, TypeError, KeyError):
                # A corrupt profile cannot identify the requested binary.
                # Leave it alone; --clear-all retains its existing reset role.
                continue
        return n


def cache_dir() -> Path:
    """Public accessor for the cache root. Tests override via
    monkeypatching this module's ``_CACHE_DIR``; production callers
    that need to surface the path (e.g. a "calibrated profiles
    live at..." help message) call this."""
    return _CACHE_DIR
