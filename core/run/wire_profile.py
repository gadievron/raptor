"""Wire profile — the run's network presentation, resolved once.

Two primitives, deliberately separated:

* **Attribution is configured.** What target-facing traffic *says about
  us* — the User-Agent, its header companions, and an optional
  engagement tag — is operator policy: three modes (``default`` /
  ``auto`` / manual string), resolved per-run-flag → project setting →
  tuning.json → built-in default, then sealed for the whole run.
* **Evidence is minted.** Probe material (markers, canaries, probe
  paths/params/credentials) is always minted per run and per use, never
  configurable, in every mode. Unguessability is an evidence-integrity
  property, not a preference: a fixed probe constant is WAF-signaturable
  and — once observed — spoofable by an adaptive target.

The profile is minted once at run start, persisted as
``wire-profile.json`` in the run dir (an audit/replay record, not an
IPC channel — sub-stages never re-mint), and passed to consumers by
explicit argument.

Scope boundary: everything at the header layer and above is made
consistent here. Everything below — ALPN/HTTP version, JA3/JA4 TLS
shape, TCP, ``navigator.webdriver`` — is honestly distinguishable and
deliberately untouched: headers are presentation; TLS mimicry is
impersonation.
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from core.logging import get_logger

logger = get_logger()

UA_MODES = ("default", "auto", "manual")

# The attribution string. Unchanged from the historic WebClient value —
# in default mode it now rides on ALL target-facing surfaces (requests,
# ffuf, nuclei, the browser engine), not just the main session.
DEFAULT_USER_AGENT = "RAPTOR Security Scanner (Authorized Testing)"

# Chrome's UA-reduction froze every field except the major version, so
# one template plus one integer reproduces the real browser's string.
# The platform token stays truthfully Linux: the browser-engine probes
# really run here, and claiming Windows would reintroduce a cross-tool
# contradiction between browser traffic and library traffic.
_CHROME_UA_TEMPLATE = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
)

# ``<chromium> --version`` banner. Anchored on the VERSION TAIL, not
# the product name: the measured banner is "Google Chrome for Testing
# 148.0.7778.96" on current Playwright builds (not "Chromium ...").
# Full-line match; output is untrusted text — no other byte of it is
# used, anything unmatched falls to the pinned data file.
_VERSION_BANNER_RE = re.compile(
    r"\A[A-Za-z ]{1,40}(\d{2,4})\.\d{1,5}\.\d{1,6}\.\d{1,5}\Z"
)

# Sanity clamp on the parsed/pinned major (Chrome majors are 3-digit
# for the foreseeable product lifetime; the clamp bounds a hostile or
# corrupt banner, it does not try to validate currency).
_MAJOR_MIN, _MAJOR_MAX = 100, 9999

# Pinned fallback when Playwright is absent: ONE integer, refreshed by
# the corpus-chore pattern. Staleness warning past this horizon.
_PIN_PATH = Path(__file__).resolve().parent / "data" / "chrome_major.json"
_PIN_STALE_DAYS = 180
_FALLBACK_MAJOR = 148  # last resort if the data file itself is unreadable

# Chromium's sec-ch-ua GREASE is DETERMINISTIC in the major version
# (components/embedder_support/user_agent_utils.cc,
# GenerateBrandVersionList): seeded by the major, it picks the two
# "greasey" punctuation characters, the greased version, and the brand
# ORDER. A static grease entry (the old '"Not;A=Brand";v="99"') is
# wrong for every major except the one it was copied from — an
# internally inconsistent Client Hint is itself a fingerprint. Both
# vectors below are pinned by regression tests against captured real
# browser bytes (major 148 local Chromium ground truth, major 140
# public Chrome capture).
_GREASE_CHARS = (" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_")
_GREASE_VERSIONS = ("8", "99", "24")
_GREASE_ORDERS = (
    (0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0),
)


def _sec_ch_ua(major: int, branded: str = "Google Chrome") -> str:
    """The sec-ch-ua value a real Chrome of this major would send.

    ``branded`` is the branded entry's name ("Google Chrome" for the
    Chrome-shaped auto UA; tests substitute the local build's brand to
    validate against captured ground truth). Placement: the GREASE
    order list is indexed by ``major % 6``; its slots position the
    grease entry, "Chromium", and the branded entry respectively.
    """
    grease_brand = (
        f"Not{_GREASE_CHARS[major % 11]}A{_GREASE_CHARS[(major + 1) % 11]}Brand"
    )
    entries: list[str] = ["", "", ""]
    order = _GREASE_ORDERS[major % 6]
    entries[order[0]] = (
        f'"{grease_brand}";v="{_GREASE_VERSIONS[major % 3]}"'
    )
    entries[order[1]] = f'"Chromium";v="{major}"'
    entries[order[2]] = f'"{branded}";v="{major}"'
    return ", ".join(entries)


# Engagement tag: spliced inside an existing UA comment in default
# mode, so the comment delimiters and the header-structure characters
# are excluded by the charset (no '(' ')' ';', no non-ASCII, no
# controls).
_TAG_RE = re.compile(r"\A[A-Za-z0-9 ._/-]{1,64}\Z")

# Manual UA: enters an HTTP header line, ffuf argv, a ffuf TOML config,
# and the nuclei headers file (where a newline is header injection into
# the file format). Printable ASCII only, bounded.
_MANUAL_UA_MAX = 256

_RUN_TOKEN_FIRST = "abcdefghijklmnopqrstuvwxyz"
_RUN_TOKEN_REST = "abcdefghijklmnopqrstuvwxyz0123456789"
_RUN_TOKEN_LEN = 10
_MINT_ENTROPY_LEN = 10

# mint() rendering contexts. Shapes carry NO semantic words ("canary",
# "probe", "baseline" are signatures too); the kind→value mapping lives
# in finding evidence and wire-profile.json, which are the decoder
# ring. ``username``/``password`` preserve the retired constants'
# complexity class ([a-z0-9_], generous length): format-valid,
# auth-failing, so target-side format validators behave as before.
MINT_KINDS = (
    "bare", "dns_label", "param_name", "path_segment", "js_ident",
    "username", "password",
)

WIRE_PROFILE_FILENAME = "wire-profile.json"


class WireProfileError(ValueError):
    """An operator-supplied UA/tag value failed validation."""


def validate_manual_ua(value: str) -> str:
    """Validate a manual User-Agent string; returns the stripped value.

    Enforced at BOTH write time (``/project set``) and resolution time
    (profile mint): the settings file is directly editable JSON, so the
    resolution-time gate is the authoritative one.
    """
    stripped = value.strip()
    if not stripped:
        msg = "user-agent: manual value must be non-empty"
        raise WireProfileError(msg)
    if len(stripped) > _MANUAL_UA_MAX:
        msg = f"user-agent: manual value exceeds {_MANUAL_UA_MAX} chars"
        raise WireProfileError(msg)
    if any(not (0x20 <= ord(c) <= 0x7E) for c in stripped):
        msg = (
            "user-agent: manual value must be printable ASCII "
            "(no control characters, no CR/LF, no non-ASCII)"
        )
        raise WireProfileError(msg)
    if "FUZZ" in stripped:
        msg = (
            "user-agent: manual value must not contain 'FUZZ' — ffuf "
            "substitutes that keyword anywhere it appears, including "
            "header values, so the UA would be rewritten per request"
        )
        raise WireProfileError(msg)
    return stripped


def validate_tag(value: str) -> str:
    """Validate an engagement tag; returns the stripped value.

    Same dual-gate posture as :func:`validate_manual_ua`.
    """
    stripped = value.strip()
    if not _TAG_RE.match(stripped):
        msg = (
            "ua-tag: must be 1-64 chars of [A-Za-z0-9 ._/-] — no "
            "parentheses or semicolons (the tag is spliced inside an "
            "existing User-Agent comment)"
        )
        raise WireProfileError(msg)
    if "FUZZ" in stripped:
        msg = (
            "ua-tag: must not contain 'FUZZ' — the tag rides in the "
            "User-Agent, where ffuf substitutes that keyword per request"
        )
        raise WireProfileError(msg)
    return stripped


def _mint_run_token() -> str:
    first = secrets.choice(_RUN_TOKEN_FIRST)
    rest = "".join(
        secrets.choice(_RUN_TOKEN_REST) for _ in range(_RUN_TOKEN_LEN - 1)
    )
    return first + rest


def _fresh_entropy() -> str:
    return "".join(
        secrets.choice(_RUN_TOKEN_REST) for _ in range(_MINT_ENTROPY_LEN)
    )


def _read_pinned_major() -> int:
    """The pinned Chrome major from the data file, clamped.

    Warns when the pin is stale (the corpus-chore refresh has not run
    for a while) — a years-old major is itself a fingerprint.
    """
    try:
        data = json.loads(_PIN_PATH.read_text(encoding="utf-8"))
        major = int(data["major"])
        refreshed = str(data.get("refreshed", ""))
    except (OSError, ValueError, KeyError, TypeError):
        logger.warning(
            "wire-profile: pinned chrome_major.json unreadable — "
            "using built-in fallback %d", _FALLBACK_MAJOR,
        )
        return _FALLBACK_MAJOR
    if not (_MAJOR_MIN <= major <= _MAJOR_MAX):
        logger.warning(
            "wire-profile: pinned chrome major %d outside sane range — "
            "using built-in fallback %d", major, _FALLBACK_MAJOR,
        )
        return _FALLBACK_MAJOR
    if refreshed:
        try:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(
                refreshed,
            ).replace(tzinfo=timezone.utc)
            if age.days > _PIN_STALE_DAYS:
                logger.warning(
                    "wire-profile: pinned chrome major %d is %d days old "
                    "— refresh core/run/data/chrome_major.json",
                    major, age.days,
                )
        except ValueError:
            pass
    return major


def _playwright_chromium_major() -> int | None:
    """The installed Playwright Chromium's major version, or None.

    The executable comes from Playwright's own browsers registry —
    never a target/repo path — and runs under the sanitised
    environment. Its output is untrusted text: a strict full-line
    regex extracts ONE clamped integer and nothing else is used.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception:  # noqa: BLE001 — optional dependency
        return None
    try:
        with sync_playwright() as pw:
            executable = pw.chromium.executable_path
        if not executable or not Path(executable).is_file():
            return None
        from core.config import RaptorConfig
        completed = subprocess.run(  # noqa: S603 — playwright-owned path
            [executable, "--version"],
            capture_output=True, text=True, timeout=30,
            env=RaptorConfig.get_safe_env(),
        )
        banner = completed.stdout.strip()
        matched = _VERSION_BANNER_RE.match(banner)
        if not matched:
            return None
        major = int(matched.group(1))
        if not (_MAJOR_MIN <= major <= _MAJOR_MAX):
            return None
        return major
    except Exception:  # noqa: BLE001 — derivation is best-effort by design
        return None


def _auto_user_agent() -> str:
    major = _playwright_chromium_major()
    if major is None:
        major = _read_pinned_major()
    return _CHROME_UA_TEMPLATE.format(major=major)


def _apply_tag(base: str, tag: str, mode: str) -> str:
    """Append (never replace) the engagement tag to the base UA.

    * default: spliced into the existing comment —
      ``RAPTOR Security Scanner (Authorized Testing; PT 12345)``
    * manual: appended as a comment — ``<base> (PT 12345)``
    * auto: appended verbatim as a trailing token (an explicit tag
      beats neutrality — the operator typed it)
    """
    if not tag:
        return base
    if mode == "default" and base.endswith(")"):
        return f"{base[:-1]}; {tag})"
    if mode in ("default", "manual"):
        return f"{base} ({tag})"
    return f"{base} {tag}"


@dataclass(frozen=True)
class WireProfile:
    """The run's sealed network presentation. See the module docstring."""

    ua_mode: str
    user_agent: str
    tag: str
    run_token: str

    def headers(self, context: str = "document") -> list[tuple[str, str]]:
        """Ordered header set for this profile.

        ``context`` is ``document`` (navigation-shaped) or ``api``
        (fetch-shaped) — it only matters in ``auto`` mode, where the
        set is Chrome-shaped. ``document`` stamps the top-level
        navigation Sec-Fetch quad on every request — a deliberate
        simplification (a real browsing session mixes navigation and
        subresource fetches; a scanner's page fetches genuinely ARE
        fresh address-bar-shaped navigations, which is also the shape
        with the fewest cross-header consistency obligations).
        ``Accept-Encoding`` is NEVER set: each stack keeps its own
        honest value, which is capability-correct by construction.
        """
        if context not in ("document", "api"):
            msg = f"unknown header context {context!r}"
            raise ValueError(msg)
        if self.ua_mode != "auto":
            return [("User-Agent", self.user_agent)]
        try:
            major = int(
                self.user_agent.split("Chrome/", 1)[-1].split(".", 1)[0]
            )
        except ValueError:
            # A replayed profile (load_wire_profile) can carry a
            # hand-edited UA; the Client Hints still need SOME
            # consistent major.
            major = _read_pinned_major()
        ch_ua = _sec_ch_ua(major)
        common = [
            ("User-Agent", self.user_agent),
            ("sec-ch-ua", ch_ua),
            ("sec-ch-ua-mobile", "?0"),
            ("sec-ch-ua-platform", '"Linux"'),
        ]
        if context == "api":
            return [*common, ("Accept", "*/*")]
        return [
            *common,
            ("Accept",
             "text/html,application/xhtml+xml,application/xml;q=0.9,"
             "image/avif,image/webp,image/apng,*/*;q=0.8,"
             "application/signed-exchange;v=b3;q=0.7"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Upgrade-Insecure-Requests", "1"),
            ("Sec-Fetch-Dest", "document"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-User", "?1"),
        ]

    def mint(self, kind: str) -> str:
        """A fresh probe value: run token (namespace) + per-use entropy.

        Hard oracle rule: the run token is a namespace, never evidence.
        After the first probe lands, an adaptive target knows the token
        and could spoof or suppress token-only values — the fresh
        per-use suffix restores unguessability for every individual
        piece of evidence, so every oracle-matched value MUST come from
        a fresh ``mint()`` call, never from the bare token.
        """
        fresh = _fresh_entropy()
        token = self.run_token
        if kind == "bare":
            return f"{token}{fresh}"
        if kind == "dns_label":
            return f"{token}-{fresh}"
        if kind == "param_name":
            return f"{token}{fresh}"
        if kind == "path_segment":
            return f"{token}-{fresh}"
        if kind == "js_ident":
            return f"__{token}_{fresh}"
        if kind == "username":
            return f"{token}_{fresh}"
        if kind == "password":
            # Fixed "A1!" tail preserves the retired probe constants'
            # complexity class (upper/lower/digit/symbol): target-side
            # password-format validators behave exactly as before, and
            # the value still always fails authentication.
            return f"{token}_{fresh}A1!"
        msg = f"unknown mint kind {kind!r} (valid: {', '.join(MINT_KINDS)})"
        raise ValueError(msg)

    def to_dict(self) -> dict[str, str]:
        return {
            "ua_mode": self.ua_mode,
            "user_agent": self.user_agent,
            "tag": self.tag,
            "run_token": self.run_token,
        }


def default_wire_profile() -> WireProfile:
    """A fresh default-mode profile (no settings consulted).

    For programmatic construction paths (library use, tests) that never
    went through :func:`resolve_wire_profile` — byte-compatible with
    the historic WebClient presentation.
    """
    return WireProfile(
        ua_mode="default",
        user_agent=DEFAULT_USER_AGENT,
        tag="",
        run_token=_mint_run_token(),
    )


def _project_setting(key: str, run_dir: Path | None) -> str | None:
    """The governing project's setting, best-effort (never raises)."""
    try:
        from core.project.trust import active_project_setting
        return active_project_setting(key, run_dir=run_dir)
    except Exception:  # noqa: BLE001 — settings read must never break a run
        return None


def _tuning_setting(key: str) -> str | None:
    """The tuning.json passthrough value, best-effort (never raises)."""
    try:
        from core.tuning import read_passthrough_str
        return read_passthrough_str(key)
    except Exception:  # noqa: BLE001 — settings read must never break a run
        return None


def resolve_wire_profile(
    ua_value: str | None = None,
    tag_value: str | None = None,
    *,
    run_dir: Path | None = None,
) -> WireProfile:
    """Resolve and seal the run's wire profile.

    ``ua_value`` / ``tag_value`` are the per-run flag values (always
    win). Below them: the active project's ``user-agent`` / ``ua-tag``
    settings, then the tuning.json ``user_agent`` / ``ua_tag`` keys,
    then the built-in default. A ``ua_value`` of ``default`` or
    ``auto`` selects that mode; any other string is a manual UA,
    charset-gated here (the authoritative gate — the settings file is
    hand-editable JSON). Validation failures raise
    :class:`WireProfileError`: a typo'd operator value must surface,
    never silently fall back.
    """
    resolved_ua = ua_value
    if resolved_ua is None:
        resolved_ua = _project_setting("user-agent", run_dir)
    if resolved_ua is None:
        resolved_ua = _tuning_setting("user_agent")
    if resolved_ua is None:
        resolved_ua = "default"
    resolved_ua = resolved_ua.strip()

    resolved_tag = tag_value
    if resolved_tag is None:
        resolved_tag = _project_setting("ua-tag", run_dir)
    if resolved_tag is None:
        resolved_tag = _tuning_setting("ua_tag")
    tag = validate_tag(resolved_tag) if resolved_tag else ""

    if resolved_ua == "default":
        mode, base = "default", DEFAULT_USER_AGENT
    elif resolved_ua == "auto":
        mode, base = "auto", _auto_user_agent()
    else:
        mode, base = "manual", validate_manual_ua(resolved_ua)

    return WireProfile(
        ua_mode=mode,
        user_agent=_apply_tag(base, tag, mode),
        tag=tag,
        run_token=_mint_run_token(),
    )


def write_wire_profile(profile: WireProfile, run_dir: Path) -> Path:
    """Persist the sealed profile as the run's audit/replay record."""
    path = Path(run_dir) / WIRE_PROFILE_FILENAME
    payload = dict(profile.to_dict(), minted_at=datetime.now(
        timezone.utc,
    ).isoformat())
    path.write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8",
    )
    return path


def load_wire_profile(run_dir: Path) -> WireProfile | None:
    """Load a persisted profile (None when absent/malformed).

    Sub-stages REPLAY the sealed profile through this — they never
    re-mint; a mid-run settings change must not steer an in-flight run.
    """
    path = Path(run_dir) / WIRE_PROFILE_FILENAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        mode = str(data["ua_mode"])
        if mode not in UA_MODES:
            return None
        return WireProfile(
            ua_mode=mode,
            user_agent=str(data["user_agent"]),
            tag=str(data.get("tag", "")),
            run_token=str(data["run_token"]),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None
