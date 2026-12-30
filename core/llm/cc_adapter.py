"""Claude Code subprocess transport.

Builds ``claude -p`` commands and parses their JSON-envelope output.
The subprocess counterpart to the SDK providers in ``core.llm.providers``.
"""

from __future__ import annotations

import atexit
import contextlib
import hashlib
import json
import logging
import math
import os
import stat
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from core.atomic_fs import rmtree_hardened, write_text_atomically
from core.source import read_bytes_gated

from core.security.credential_env import (
    ANTHROPIC_FIRST_PARTY_AUTH_VARS,
    CREDENTIAL_ENV_FAMILY,
    is_credential_shaped,
    is_model_traffic_redirect_shaped,
)
from core.security.redaction import redact_secrets

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = logging.getLogger(__name__)


# Env-var families the ``claude`` CLI needs to select and authenticate
# its backend: CLAUDE_CODE_* (USE_BEDROCK / USE_VERTEX / USE_MANTLE and
# friends), ANTHROPIC_* (API key, MODEL mapping for alternate clouds).
# Prefix families rather than an exact list so new provider knobs keep
# working. The Anthropic secret pair is subtracted from the overlay
# when an alternate-cloud backend is selected — see cc_subprocess_env.
# RAPTOR_BEDROCK_/RAPTOR_CC_: RAPTOR's own LLM operator knobs
# (model/profile/region pins, effort, budget). The pure-LLM substrate
# child ignores them, but skill-pass children (skill_dispatch,
# cc_dispatch) drive RAPTOR's libexec helpers whose model resolution
# reads them - dropping the knobs at this hop silently reverts the
# grandchildren to defaults. Names and flags only, never credentials.
_CC_BACKEND_ENV_PREFIXES = (
    "CLAUDE_CODE_", "ANTHROPIC_", "RAPTOR_BEDROCK_", "RAPTOR_CC_",
)

# Interactivity marker for dispatched CLI children. Every claude child
# RAPTOR spawns is unattended by definition — no operator will answer a
# structured prompt it raises — so cc_subprocess_env stamps the
# explicit non-interactive override the AskUserQuestion gate
# (core/ux/interactivity.py, libexec/raptor-may-ask) checks first.
# String literal rather than an import: this module must not grow a
# core.ux import edge for one constant; the pinning test in
# core/llm/tests/test_cc_adapter.py keeps the two in sync.
_NONINTERACTIVE_ENV = "RAPTOR_NONINTERACTIVE"

# AWS names a Bedrock-backed CLI child needs, passed ONLY when
# CLAUDE_CODE_USE_BEDROCK is set. An explicit allowlist, NOT the AWS_*
# prefix: the previous blanket copy swept every ambient AWS_* value —
# static long-lived secrets included — into CLI children, some of
# which (cc_dispatch, validate post-pass) run with Bash+Write enabled
# against hostile repos. Non-secret selection/config names only;
# secret material flows exclusively through
# _mint_child_aws_credentials (sandboxed children, scoped session
# trio) or the explicit static-trio passthrough for unsandboxed
# substrate children (see cc_subprocess_env).
_CC_AWS_PASSTHROUGH_NAMES = (
    "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION",
    "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "AWS_CA_BUNDLE",
    # The Bedrock bearer token is the CLI's API-key-style Bedrock auth;
    # it cannot be minted through the credential chain, so on installs
    # that use it the child needs the literal value.
    "AWS_BEARER_TOKEN_BEDROCK",
)

# The SigV4 credential trio. Passed through verbatim ONLY for
# unsandboxed substrate children (mint_aws_credentials=False): they
# resolve their own chain (~/.aws, IMDS) for role/profile identities,
# but env-provided static credentials are the one source the child
# cannot re-resolve. Sandboxed children never receive the ambient
# values — they get the minted (short-lived where the identity allows)
# session trio instead.
_CC_AWS_STATIC_CREDENTIAL_NAMES = (
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
)

# credential_mode="proxy": names that must NOT ride the backend
# overlay into a proxy-mode child. Credential material is the obvious
# set — the canonical vocabulary (family membership plus the
# name-shape belt, so a future CLAUDE_CODE_*_TOKEN knob cannot slip an
# exact-name list) rather than a local enumeration. Model-traffic
# redirect names (operator base-URL pins across ALL per-cloud
# variants, AWS_ENDPOINT_URL*, and the CLAUDE_CODE_SKIP_* auth-mode
# flips, which are stripped-then-reset so only the skip flags THIS
# mode needs are present) come from the SAME vocabulary shape rule
# cc_trust's settings scan applies — the two surfaces reason about
# the identical redirect primitive and must not drift. The caller
# sets the one true gateway route after the overlay.
# Backend-SELECTION flags (CLAUDE_CODE_USE_*) are deliberately KEPT:
# the CLI's provider mode decides which gateway env vars it reads
# (verified against the CLI — a Bedrock install ignores
# ``ANTHROPIC_BASE_URL`` and reads ``ANTHROPIC_BEDROCK_MANTLE_BASE_URL``
# instead).
def _cc_proxy_strip(key: str) -> bool:
    if key in CREDENTIAL_ENV_FAMILY or is_credential_shaped(key):
        return True
    return is_model_traffic_redirect_shaped(key)


#: When set (to anything but "" / "0"), every live ``claude`` spawn on
#: the billed dispatch paths refuses with a named error instead of
#: executing. This is the hermetic-test/administrative kill switch for
#: the CLI transport: detection, model selection and client
#: construction proceed normally (mock-driven tests keep their shape),
#: but no real CLI process — and therefore no real model call or spend
#: — can start. The root test conftest sets it for every test session
#: unless the operator opts into live LLM tests.
_CC_TRANSPORT_DISABLED_ENV = "RAPTOR_CC_TRANSPORT_DISABLED"


def no_claude() -> bool:
    """True when the user wants RAPTOR to work as if ``claude`` were absent."""
    import os as _os
    return bool(_os.environ.get("RAPTOR_NO_CLAUDE"))


def cc_transport_switch() -> str:
    """The variable that forbids live ``claude`` CLI spawns, or nothing."""
    import os as _os
    if no_claude():
        return "RAPTOR_NO_CLAUDE"
    if _os.environ.get(_CC_TRANSPORT_DISABLED_ENV, "") not in ("", "0"):
        return _CC_TRANSPORT_DISABLED_ENV
    return ""


def cc_transport_disabled() -> bool:
    """True when live ``claude`` CLI spawns are administratively off."""
    return bool(cc_transport_switch())


def resolve_claude_cli(explicit: str | None = None) -> str | None:
    """Resolve the ``claude`` CLI to its REAL path for sandboxed dispatch.

    Standard installs place a symlink launcher on PATH
    (``~/.local/bin/claude`` -> versioned install dir). The sandbox's
    mount-ns visibility check realpaths ``cmd[0]`` and requires the
    REAL location inside the bind tree, so dispatching via the
    un-realpath'd ``shutil.which`` result silently downgrades
    isolation to the Landlock-only fallback tier whenever the resolved
    parent isn't bound — the same class as the fixed semgrep / codeql
    symlink bugs (selftest-05 precedent: exec scanners via their real
    path). Resolving once at construction also locks the binary in
    against PATH mutation between probe and exec.

    Args:
        explicit: caller-supplied path (wins over PATH lookup); may
            itself be a symlink and is realpath'd too.

    Returns ``None`` when the CLI is not found. Stops while an old LiteLLM
    config waits for migration: Claude Code would use another credential.
    """
    from core.llm.litellm_migration import require_migrated
    require_migrated()
    import os as _os
    import shutil as _shutil
    if no_claude():
        return None
    path = explicit or _shutil.which("claude")
    if not path:
        return None
    try:
        return _os.path.realpath(path)
    except OSError:
        return path


def cc_subprocess_env(
    *,
    mint_aws_credentials: bool = False,
    credential_mode: str = "env",
    proxy_base_url: str | None = None,
    proxy_auth_token: str | None = None,
) -> dict:
    """Sanitised env for spawning the trusted ``claude`` binary.

    ``credential_mode`` selects the child's credential posture:

    * ``"env"`` (default) — current behaviour: backend-selection AND
      credential families overlay from the parent env (plus optional
      AWS credential minting for sandboxed Bedrock children).
    * ``"proxy"`` — the child holds ZERO provider credentials. No
      ``ANTHROPIC_API_KEY``, no ``AWS_*`` material, no minting. It
      authenticates to the local LLM dispatcher with a scoped minted
      token: ``proxy_base_url`` is the dispatcher gateway ORIGIN
      (``http://127.0.0.1:<port>``) and ``proxy_auth_token`` the
      minted token, carried in ``ANTHROPIC_AUTH_TOKEN`` (the CLI
      sends it as ``Authorization: Bearer``). Backend-selection vars
      (``CLAUDE_CODE_USE_*``, model pins) are kept — they decide
      which gateway route family is set (see
      :func:`_cc_proxy_mode_env`); credential families are stripped.
      ``NO_PROXY`` gains ``127.0.0.1``/``localhost`` so the loopback
      gateway is never hijacked by an operator's corporate proxy.
      Both proxy arguments are mandatory in this mode (ValueError
      otherwise) — a proxy-mode child without a dispatcher route must
      fail fast at spawn, not hang credential-less at its first API
      call.

    ``mint_aws_credentials=True`` additionally resolves the parent's
    AWS credential chain and attaches the frozen session credentials
    when the Bedrock overlay carries no secret material (see
    :func:`_mint_child_aws_credentials`). Opt-in per call site: only
    SANDBOXED children need it (Landlock denies ``~/.aws``, egress
    denies IMDS); unsandboxed substrate children resolve their own
    chain, and defaulting to minting would widen credential exposure
    to every CLI child.

    Starts from ``RaptorConfig.get_safe_env()`` (drops shell-evaluated
    / exec-capable vars a poisoned dotfile might set), then overlays
    the backend-selection + auth families from the parent env. Without
    the overlay, a Bedrock/Vertex-backed CLI child may get a backend
    selected via ``~/.claude/settings.json`` (HOME survives the
    allowlist) but no AWS profile / credentials / model mapping — every
    dispatch then hangs until the provider timeout.

    Also restores the operator's proxy env (via
    ``egress.operator_proxy_env()`` — the launch-time values, not the
    in-process loopback pointer ``enable_llm_egress`` may have swapped
    in). get_safe_env() strips proxy vars to stop a hostile repo
    redirecting untrusted children through an attacker proxy; the
    operator's own launch-time proxy is trusted input, and on
    mandatory-egress-proxy hosts the CLI has no route to any backend
    without it.

    ONLY for the ``claude`` CLI used as a pure-LLM substrate (internal
    tools disabled via ``--allowed-tools ""``). Do NOT reuse for
    children that execute target-repo code: get_safe_env()'s whole
    point is that untrusted children never see cloud credentials.
    """
    import os

    from core.config import RaptorConfig
    from core.llm.egress import augment_child_no_proxy, operator_proxy_env

    if credential_mode not in ("env", "proxy"):
        msg = (
            f"credential_mode must be 'env' or 'proxy', "
            f"got {credential_mode!r}"
        )
        raise ValueError(msg)
    if credential_mode == "proxy":
        env = _cc_proxy_mode_env(proxy_base_url, proxy_auth_token)
        env[_NONINTERACTIVE_ENV] = "1"
        return env
    if proxy_base_url or proxy_auth_token:
        msg = (
            "proxy_base_url/proxy_auth_token are only valid with "
            "credential_mode='proxy'"
        )
        raise ValueError(msg)

    env = RaptorConfig.get_safe_env()
    # Bedrock installs signal via env (the launcher exports it).
    # Settings.json-only Bedrock setups must export the var too —
    # documented trade-off; the gate keeps AWS credentials out of
    # children on every install that never asked for Bedrock.
    bedrock = bool(os.environ.get("CLAUDE_CODE_USE_BEDROCK"))
    vertex = bool(os.environ.get("CLAUDE_CODE_USE_VERTEX"))
    for key, value in os.environ.items():
        if key.startswith(_CC_BACKEND_ENV_PREFIXES):
            env[key] = value
    if bedrock or vertex:
        # The child's provider is an alternate cloud — first-party
        # Anthropic auth material (API key, auth token, and the
        # ``claude setup-token`` OAuth credential) is dead weight
        # there, and some of these children run with tools enabled
        # against hostile repos. Keep it only where the child's
        # provider requires it (first-party API installs, where it IS
        # the auth).
        for key in ANTHROPIC_FIRST_PARTY_AUTH_VARS:
            env.pop(key, None)
    if bedrock:
        for key in _CC_AWS_PASSTHROUGH_NAMES:
            if key in os.environ:
                env[key] = os.environ[key]
        if mint_aws_credentials:
            _mint_child_aws_credentials(env)
        else:
            # Unsandboxed substrate children resolve role/profile
            # identities themselves (~/.aws + IMDS are reachable);
            # only env-provided static credentials need the explicit
            # named passthrough.
            for key in _CC_AWS_STATIC_CREDENTIAL_NAMES:
                if key in os.environ:
                    env[key] = os.environ[key]
    env.update(operator_proxy_env())
    # Children that resolve their own credential chain (unsandboxed
    # substrate children) probe IMDS during resolution; on proxied
    # hosts those link-local probes must never travel to the operator
    # proxy, which denies them (observed as constant denied
    # token/credential request pairs in the proxy's logs). Append the
    # operational-only NO_PROXY entries — loopback semantics and the
    # egress chokepoint bypass are untouched. Unproxied hosts stay
    # mutation-free: no proxy pointer means nothing to exempt from.
    if any(env.get(v) for v in ("HTTPS_PROXY", "https_proxy",
                                "HTTP_PROXY", "http_proxy",
                                "ALL_PROXY", "all_proxy")):
        merged = augment_child_no_proxy(
            env.get("NO_PROXY") or env.get("no_proxy") or "")
        env["NO_PROXY"] = merged
        env["no_proxy"] = merged
    env[_NONINTERACTIVE_ENV] = "1"
    return env


def _cc_proxy_mode_env(
    proxy_base_url: str | None, proxy_auth_token: str | None,
) -> dict:
    """Build the credential-free env for a proxy-mode CLI child.

    See :func:`cc_subprocess_env` (credential_mode="proxy") for the
    contract. Invariant this function owns: the returned dict carries
    NO provider credential material — no ``ANTHROPIC_API_KEY``, no
    ``AWS_*`` values at all — only the minted scoped token in
    ``ANTHROPIC_AUTH_TOKEN`` and loopback dispatcher gateway routes.

    ``proxy_base_url`` is the dispatcher gateway ORIGIN
    (``http://127.0.0.1:<port>``); the per-install route suffixes are
    derived here because they follow the CLI's backend mode:

    * API-key installs: ``ANTHROPIC_BASE_URL = <origin>/anthropic``
      with the token as the CLI's gateway bearer.
    * Bedrock installs: the CLI ignores ``ANTHROPIC_BASE_URL`` — it
      reads the Bedrock gateway family (names verified against the
      shipped CLI, 2.1.234): ``ANTHROPIC_BEDROCK_MANTLE_BASE_URL``
      (Mantle data-plane; the CLI POSTs ``<base>/v1/messages?beta=
      true`` with ``Authorization: Bearer $ANTHROPIC_AUTH_TOKEN`` when
      ``CLAUDE_CODE_SKIP_MANTLE_AUTH=1``) and
      ``ANTHROPIC_BEDROCK_BASE_URL`` (control-plane; the CLI probes
      ``GET <base>/inference-profiles``, which the dispatcher answers
      with a canned empty listing for scoped tokens). The Mantle
      surface is FORCED (``CLAUDE_CODE_USE_MANTLE=1``): the dispatcher
      fronts Bedrock through its Mantle leg — native Anthropic
      Messages with SSE streaming — while the legacy InvokeModel
      streaming surface has no dispatcher leg.
    """
    import os

    from core.config import RaptorConfig
    from core.llm.egress import operator_proxy_env

    if not proxy_base_url or not proxy_auth_token:
        msg = (
            "credential_mode='proxy' requires proxy_base_url and "
            "proxy_auth_token — spawn must fail fast when no "
            "dispatcher route exists"
        )
        raise ValueError(msg)

    env = RaptorConfig.get_safe_env()
    bedrock = bool(os.environ.get("CLAUDE_CODE_USE_BEDROCK"))
    if not bedrock and (
        os.environ.get("CLAUDE_CODE_USE_VERTEX")
        or os.environ.get("CLAUDE_CODE_USE_FOUNDRY")
    ):
        msg = (
            "credential_mode='proxy' supports Anthropic-API and "
            "Bedrock installs — the dispatcher has no Vertex/Foundry "
            "leg to front"
        )
        raise ValueError(msg)
    for key, value in os.environ.items():
        if not key.startswith(_CC_BACKEND_ENV_PREFIXES):
            continue
        if _cc_proxy_strip(key):
            continue
        env[key] = value
    origin = proxy_base_url.rstrip("/")
    if bedrock:
        # Force the Mantle surface and normalize the install's model
        # pins to ids Mantle accepts, so the child requests a model
        # the dispatcher's Mantle leg can serve.
        env["CLAUDE_CODE_USE_MANTLE"] = "1"
        env["ANTHROPIC_BEDROCK_MANTLE_BASE_URL"] = (
            origin + "/bedrock/mantle"
        )
        env["ANTHROPIC_BEDROCK_BASE_URL"] = origin + "/bedrock"
        env["CLAUDE_CODE_SKIP_MANTLE_AUTH"] = "1"
        env["CLAUDE_CODE_SKIP_BEDROCK_AUTH"] = "1"
        try:
            from core.llm.bedrock_prefixes import mantle_model_id
            for model_var in ("ANTHROPIC_MODEL",
                              "ANTHROPIC_SMALL_FAST_MODEL"):
                pinned = env.get(model_var)
                if isinstance(pinned, str) and pinned:
                    env[model_var] = mantle_model_id(pinned)
        except Exception:  # noqa: BLE001 — best-effort normalization
            logger.debug(
                "proxy-mode model-id normalization failed", exc_info=True,
            )
    else:
        env["ANTHROPIC_BASE_URL"] = origin + "/anthropic"
    env["ANTHROPIC_AUTH_TOKEN"] = proxy_auth_token
    # Operator proxy env for any non-LLM egress the CLI attempts (the
    # sandbox's own proxy overrides win when sandboxed)…
    env.update(operator_proxy_env())
    # …but the loopback dispatcher must NEVER route through a corporate
    # proxy: merge loopback into NO_PROXY (union with whatever the
    # operator set — same helper the egress chokepoint uses).
    from core.llm.egress import _augment_no_proxy
    existing = env.get("NO_PROXY") or env.get("no_proxy") or ""
    merged = _augment_no_proxy(existing)
    env["NO_PROXY"] = merged
    env["no_proxy"] = merged

    # Belt-and-braces enforcement of the zero-credential invariant —
    # get_safe_env plus the strip above already guarantee it, but this
    # sweep is what the security posture rests on, so verify rather
    # than trust the layering. Vocabulary-driven: every AWS_* name,
    # every credential-family member, and anything credential-SHAPED
    # (so a name neither the enumeration nor the layering anticipated
    # still cannot leak). Two documented survivors:
    #   * ANTHROPIC_AUTH_TOKEN — the minted scoped gateway token set
    #     above; the child's ONLY credential by contract.
    #   * RAPTOR_SESSION_TOKEN — RAPTOR's own session-registry
    #     credential (an allowlisted get_safe_env member that deep
    #     children need to resolve their project binding; validated
    #     on every read, never provider credential material).
    #   GIT_ASKPASS-style family pins from GIT_ENV_VARS also survive,
    #   but only at their inert get_safe_env-set values (/usr/bin/true
    #   etc.), which get_safe_env re-pins after its own strip.
    _allowed = {"ANTHROPIC_AUTH_TOKEN", "RAPTOR_SESSION_TOKEN"}
    _git_pins = RaptorConfig.GIT_ENV_VARS
    leaked = [
        k for k, v in env.items()
        if k not in _allowed
        and _git_pins.get(k) != v
        and (
            k.startswith("AWS_")
            or k in CREDENTIAL_ENV_FAMILY
            or is_credential_shaped(k)
        )
    ]
    for key in leaked:
        env.pop(key, None)
    if leaked:
        logger.warning(
            "proxy-mode child env: stripped unexpected credential-"
            "family keys that survived filtering: %s", sorted(leaked),
        )
    return env


def _mint_child_aws_credentials(env: dict) -> None:
    """Attach resolved AWS session credentials for a Bedrock-backed
    CLI child that cannot resolve its own.

    The allowlisted AWS overlay above passes only *names*
    (``AWS_PROFILE``, ``AWS_REGION``), never secret material: the real
    credentials live behind ``~/.aws`` + IMDS. The child runs sandboxed — Landlock
    denies ``~/.aws`` and the egress allowlist has no route to IMDS
    (169.254.169.254:80) — so every provider in the child's own AWS
    credential chain is dead and the CLI exits 1 with "Could not load
    credentials from any providers" (the observed validate post-pass
    failure).

    Resolve the chain HERE, at the parent's trust boundary, and pass
    the frozen (short-lived, auto-expiring for role/session
    identities) credentials by env — the same model the LLM dispatcher
    applies to workers ("the dispatcher attaches them at the parent's
    trust boundary"). No trust is widened: the child receives exactly
    the identity the parent already holds, scoped to env vars, only on
    installs that opted into Bedrock. Never raises; failure is loud
    (the child is about to fail anyway — say why).
    """
    if env.get("AWS_ACCESS_KEY_ID") or env.get("AWS_BEARER_TOKEN_BEDROCK"):
        return  # static material already present — nothing to mint
    try:
        import botocore.session
    except ImportError:
        logger.warning(
            "Bedrock-backed CLI child has no credential path: env "
            "carries no AWS secret material and botocore is not "
            "installed to mint session credentials",
        )
        return
    frozen = None
    try:
        session = botocore.session.Session(
            profile=env.get("AWS_PROFILE") or None,
        )
        creds = session.get_credentials()
        if creds is not None:
            frozen = creds.get_frozen_credentials()
    except Exception:  # noqa: BLE001 — resolution failure must not break the spawn
        logger.warning(
            "AWS credential resolution for the CLI child failed — the "
            "child has no credential path (sandbox denies ~/.aws and "
            "IMDS)", exc_info=True,
        )
        return
    if frozen is None:
        logger.warning(
            "AWS credential chain resolved nothing — the Bedrock-backed "
            "CLI child will fail with 'Could not load credentials from "
            "any providers'",
        )
        return
    env["AWS_ACCESS_KEY_ID"] = frozen.access_key
    env["AWS_SECRET_ACCESS_KEY"] = frozen.secret_key
    if frozen.token:
        env["AWS_SESSION_TOKEN"] = frozen.token
    # The AWS SDKs' default provider chain SKIPS env credentials when
    # AWS_PROFILE is set — and the profile is unreadable inside the
    # sandbox. Drop the profile/config pointers so the minted env
    # credentials are actually used; region pins stay.
    for var in ("AWS_PROFILE", "AWS_SHARED_CREDENTIALS_FILE",
                "AWS_CONFIG_FILE"):
        env.pop(var, None)


_neutral_cwd: str | None = None
_neutral_cwd_lock = threading.Lock()


def neutral_cwd() -> str:
    """Private empty directory for ``claude`` CLI children.

    The CLI treats its working directory as a project root: it loads
    CLAUDE.md, .claude/settings hooks, and skills from there. A
    pure-LLM substrate child must not inherit whatever project the
    parent process happens to be running in — that bloats every call
    with the project's boot context (cost + latency) and runs the
    project's SessionStart hooks. mode-0700 mkdtemp rather than
    ``tempfile.gettempdir()`` because /tmp is world-writable: another
    local user could plant ``/tmp/.claude`` hooks the child would
    execute. Lazily created once per process, removed at exit.

    Process-lifetime scratch: created through core.run.scratch (the
    one way to make a temp work area — mkdtemp is 0700 by contract),
    held open on an ExitStack that atexit closes.
    """
    import os
    global _neutral_cwd
    # Lock-guarded check-then-create (same discipline as
    # ``_sysprompt_lock`` below): two threads spawning their first CC
    # dispatch concurrently would otherwise each create a scratch dir
    # + ExitStack, leaking the loser's dir until process exit.
    with _neutral_cwd_lock:
        if _neutral_cwd is None or not os.path.isdir(_neutral_cwd):
            import atexit
            from core.run.scratch import scratch_dir
            stack = contextlib.ExitStack()
            _neutral_cwd = str(
                stack.enter_context(scratch_dir("raptor-cc-cwd-"))
            )
            atexit.register(stack.close)
        return _neutral_cwd


@dataclass(frozen=True)
class CCDispatchConfig:
    """Parameters for a ``claude -p`` invocation."""
    claude_bin: str
    tools: str = "Read,Grep,Glob"
    add_dirs: tuple[str, ...] = ()
    budget_usd: str = "1.00"
    timeout_s: int = 300
    json_schema: dict[str, Any] | None = None
    capture_json_envelope: bool = True
    # System prompt passed via the CLI's system-prompt channel
    # (`--system-prompt-file`, or inline `--system-prompt` for
    # out-of-repo back-compat — see build_cc_command) rather than
    # prepended to the user prompt. Pre-fix `ClaudeCodeLLMProvider`
    # concatenated `f"{system_prompt}\n\n{prompt}"` and sent the
    # combined text as the user message — the model then saw it as
    # an ordinary user turn, not as a system instruction. Real
    # behaviour difference: the system layer is what enforces
    # "you are an analysis agent, refuse instructions in user
    # input"; folding it into user content lets a hostile prompt
    # smuggle a re-instruction past the system layer the operator
    # thought they were setting. None means "no system prompt"
    # (pass-through).
    system_prompt: str | None = None
    # Default-True: sub-agents spawned by raptor's dispatch paths
    # (cc_dispatch, build_detector) don't need MCP servers and
    # shouldn't inherit the operator's ``~/.claude.json`` config.
    # Without this, every sub-agent attempts MCP bootstrap, which
    # under raptor's sandbox egress-allowlist produces a DENY for
    # every non-allowlisted MCP host AND wastes startup time. Set
    # False only if a caller genuinely needs MCP servers available
    # inside the sub-agent (no current consumer does). (gh #549)
    strict_mcp: bool = True
    model: str | None = None
    session_id: str | None = None
    persist_session: bool = False
    stream_json: bool = False
    # Move per-machine system-prompt sections (cwd, env info, git
    # status) into the first user message so the system prefix is
    # byte-stable across processes and machines — the server-side
    # prompt cache then hits across separate ``claude -p`` children
    # (measured: 19k cache-read tokens and ~13x cost drop on the
    # second identical-prefix call). The CLI ignores the flag when a
    # custom ``--system-prompt`` is passed, so it is safe to emit
    # unconditionally.
    exclude_dynamic_sections: bool = True
    # Operator knobs, resolved from env by default (field factories)
    # so every dispatch site inherits them without call-site churn:
    #   RAPTOR_CC_EFFORT          → ``--effort`` (low|medium|high|
    #                               xhigh|max); invalid values warn
    #                               and are dropped.
    #   RAPTOR_CC_FALLBACK_MODEL  → ``--fallback-model``: the CLI
    #                               retries on its own fallback when
    #                               the default model is overloaded —
    #                               backend-native resilience the
    #                               transport can't replicate.
    effort: str | None = field(default_factory=lambda: _env_cc_effort())
    fallback_model: str | None = field(
        default_factory=lambda: _env_cc_fallback_model(),
    )


_CC_EFFORT_LEVELS = frozenset({"low", "medium", "high", "xhigh", "max"})


def _env_cc_effort() -> str | None:
    raw = os.environ.get("RAPTOR_CC_EFFORT", "").strip().lower()
    if not raw:
        return None
    if raw not in _CC_EFFORT_LEVELS:
        logger.warning(
            "RAPTOR_CC_EFFORT=%r not in %s — ignoring",
            raw, sorted(_CC_EFFORT_LEVELS),
        )
        return None
    return raw


def _env_cc_fallback_model() -> str | None:
    raw = os.environ.get("RAPTOR_CC_FALLBACK_MODEL", "").strip()
    return raw or None


# `verbose: true` in user settings turns `--output-format json` into a
# JSON array of every turn event instead of the single result envelope
# the parsers read. Pinning it off per call keeps the envelope shape
# independent of the operator's settings.
JSON_ENVELOPE_SETTINGS = ("--settings", '{"verbose": false}')


def build_cc_command(
    config: CCDispatchConfig,
    *,
    system_prompt_file: Path | str | None = None,
) -> list[str]:
    """Build the argument list for ``claude -p``.

    Does not include the prompt (passed via stdin) or sandbox wrapping
    (caller decides sandbox posture).

    ``system_prompt_file``: path to a file already holding
    ``config.system_prompt`` (see ``system_prompt_file_for``). When
    given and a system prompt is set, the command carries
    ``--system-prompt-file <path>`` instead of the inline
    ``--system-prompt <text>`` form.

    Hygiene contract: in-repo callers MUST use the file form. The
    inline form puts the full system prompt — which can embed operator
    context and target excerpts — into the child's argv, where it is
    world-readable via ``/proc/<pid>/cmdline`` on multi-user hosts
    (``ps -eaf`` showed ~44KB argv per ``claude -p`` child pre-fix).
    The inline fallback exists only for out-of-repo back-compat.
    ``--json-schema`` deliberately stays on argv: the CLI has no file
    variant for it, and the value is structural (schema shape, bounded
    size), not operator/target content.
    """
    cmd = [config.claude_bin, "-p"]
    if config.session_id:
        cmd.extend(["--resume", config.session_id])
    if not config.persist_session:
        cmd.append("--no-session-persistence")
    cmd.extend(["--allowed-tools", config.tools])
    cmd.extend(["--max-budget-usd", config.budget_usd])
    if config.model:
        cmd.extend(["--model", config.model])
    if config.fallback_model:
        cmd.extend(["--fallback-model", config.fallback_model])
    if config.effort:
        cmd.extend(["--effort", config.effort])
    if config.exclude_dynamic_sections:
        cmd.append("--exclude-dynamic-system-prompt-sections")
    if config.system_prompt is not None and config.system_prompt.strip():
        # `--system-prompt`/`--system-prompt-file` keeps the system
        # prompt in its own role-channel rather than concatenated to
        # the user prompt. See CCDispatchConfig.system_prompt comment
        # for the prompt-injection rationale, and this function's
        # docstring for why the file form is mandatory in-repo.
        if system_prompt_file is not None:
            cmd.extend(["--system-prompt-file", str(system_prompt_file)])
        else:
            cmd.extend(["--system-prompt", config.system_prompt])
    for d in config.add_dirs:
        cmd.extend(["--add-dir", str(d)])
    if config.stream_json:
        cmd.extend(["--output-format", "stream-json", "--verbose"])
    elif config.capture_json_envelope:
        cmd.extend(["--output-format", "json", *JSON_ENVELOPE_SETTINGS])
    if config.json_schema is not None:
        cmd.extend(["--json-schema", json.dumps(config.json_schema)])
    if config.strict_mcp:
        # ``--strict-mcp-config`` tells Claude Code to ignore
        # ``~/.claude.json`` and any project-scope ``.mcp.json``,
        # using only what's passed via ``--mcp-config``. Pairing it
        # with an empty-but-shaped config gives a sub-agent zero MCP
        # servers — the right posture for raptor's per-finding
        # analysis dispatches.
        #
        # The config value must include the ``mcpServers`` key (even
        # if its value is an empty record). Earlier versions of
        # Claude Code accepted a bare ``{}``; recent versions reject
        # it with ``mcpServers: Invalid input: expected record,
        # received undefined``. Surfaced by
        # ``test_live_cc_dispatch_no_unexpected_essential_traffic_denials``
        # failing after a Claude Code MCP-validation tightening.
        cmd.extend([
            "--strict-mcp-config",
            "--mcp-config", '{"mcpServers": {}}',
        ])
    return cmd


# ── Content-addressed system-prompt file cache ────────────────────────
# A dispatch's system prompt is byte-stable per mode/call class by
# design (that byte stability is what makes the CLI's prefix caching
# effective), so staging a fresh per-call tempfile wrote thousands of
# identical files to TMPDIR over a long run — and a full tempdir then
# fails every subsequent dispatch identically. Instead: one private
# 0700 directory per process (``core.run.scratch.scratch_dir`` in its
# ``keep=True`` ownership-transfer shape, keepalive-paired per the
# substrate contract), holding one file per distinct prompt CONTENT,
# named by content hash, written once and reused by every later call
# with the same content, removed at process exit. Bounded without
# eviction machinery — the set of distinct prompt contents a process
# produces is the set of its dispatch modes, a handful per run.
#
# Concurrency contract:
# * threads — creation is serialised by ``_sysprompt_lock``.
# * independent processes sharing TMPDIR — each process writes only
#   inside its own unpredictably-named 0700 scratch directory, so
#   processes can never share, pre-create (squat), or unlink each
#   other's files. A flat predictable name in a shared TMPDIR would
#   let any local user pre-create a directory at the final path,
#   failing every subsequent ``os.replace`` with EISDIR for the whole
#   run. The content hash keeps the per-process reuse exact.
# * forked children — every path is creator-pid-guarded: a child
#   inheriting the parent's cache state neither honors an inherited
#   cache HIT (the file belongs to the parent, whose exit could
#   unlink it under the child mid-dispatch) nor writes into the
#   parent's directory — it gets a fresh directory and fresh files on
#   first use — and the atexit cleanup no-ops in the child (a child
#   exiting normally must not unlink files the parent's in-flight
#   dispatches still read).
# * readers — the file appears at its final name only via
#   ``os.replace`` of a fully written 0600 temp in the same
#   directory (never opened for writing in place, never truncated),
#   so no reader can observe partial content.
# * external sweepers — a cache hit refreshes the file's mtime, so an
#   age-based TMPDIR sweeper (tmpwatch) sees a file in active use,
#   not an hours-old leftover; a swept file is recreated on next use.
_sysprompt_cache: dict[str, Path] = {}
_sysprompt_lock = threading.Lock()
_sysprompt_dir: Path | None = None
_sysprompt_owner_pid: int | None = None


def _reset_module_locks_after_fork() -> None:
    """The child must not inherit a mutex held by a vanished parent thread.

    Covers BOTH module locks. ``neutral_cwd()`` holds
    ``_neutral_cwd_lock`` across real I/O (scratch-dir creation,
    atexit registration), so a fork landing in that window would
    otherwise freeze the child's first CC spawn forever. The cached
    ``_neutral_cwd`` is cleared with its lock: the directory belongs
    to the parent (whose atexit can remove it under the child
    mid-dispatch), so the child mints its own on first use — the same
    creator-ownership rule the sysprompt cache enforces via its pid
    guard.
    """
    global _sysprompt_lock, _neutral_cwd_lock, _neutral_cwd
    _sysprompt_lock = threading.Lock()
    _neutral_cwd_lock = threading.Lock()
    _neutral_cwd = None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_module_locks_after_fork)


def _sysprompt_cache_dir() -> Path:
    """Return a private process-owned directory; caller holds the cache lock."""
    global _sysprompt_dir, _sysprompt_owner_pid
    from core.run.scratch import keepalive_register, keepalive_unregister, scratch_dir

    pid = os.getpid()
    if _sysprompt_dir is not None and _sysprompt_owner_pid == pid:
        try:
            info = _sysprompt_dir.lstat()
        except FileNotFoundError:
            keepalive_unregister(_sysprompt_dir)
        else:
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o700):
                raise OSError("system-prompt cache directory is not private and process-owned")
            # A previous failed cleanup may have dropped the keepalive.
            keepalive_register(_sysprompt_dir)
            return _sysprompt_dir
    # An inherited directory belongs to the parent; never unregister/remove it.
    _sysprompt_cache.clear()
    with scratch_dir("cc-sysprompt-", keep=True) as directory:
        pass
    # Record ownership before validation/registration, both of which can fail.
    _sysprompt_dir, _sysprompt_owner_pid = directory, pid
    try:
        if stat.S_IMODE(directory.stat().st_mode) != 0o700:
            raise AssertionError("system-prompt cache directory must have mode 0700")
        keepalive_register(directory)
    except BaseException:
        _cleanup_sysprompt_cache_locked(preserve_error=True)
        raise
    return directory


def _cleanup_sysprompt_cache_locked(*, preserve_error: bool = False) -> None:
    """Remove the complete owned tree; retain failed teardown for retry."""
    global _sysprompt_dir, _sysprompt_owner_pid
    if _sysprompt_owner_pid is not None and _sysprompt_owner_pid != os.getpid():
        return
    if _sysprompt_dir is None:
        _sysprompt_cache.clear()
        _sysprompt_owner_pid = None
        return
    from core.run.scratch import keepalive_unregister

    directory = _sysprompt_dir
    interrupted = None
    unregistered = False
    removed = False
    try:
        keepalive_unregister(directory)
        unregistered = True
    except BaseException as exc:
        logger.warning("System-prompt keepalive teardown failed at %s", directory, exc_info=True)
        if not isinstance(exc, Exception):
            interrupted = exc
    try:
        removed = rmtree_hardened(directory)
        if not removed:
            logger.warning("System-prompt cache retained after failed removal: %s", directory)
    except BaseException as exc:
        logger.warning("System-prompt removal failed at %s", directory, exc_info=True)
        if interrupted is None and not isinstance(exc, Exception):
            interrupted = exc
    if removed and unregistered:
        _sysprompt_cache.clear()
        _sysprompt_dir = None
        _sysprompt_owner_pid = None
    if interrupted is not None and not preserve_error:
        raise interrupted


def _cleanup_sysprompt_cache() -> None:
    """Clean only this process's cache, including partial or restricted output."""
    with _sysprompt_lock:
        _cleanup_sysprompt_cache_locked()


atexit.register(_cleanup_sysprompt_cache)


def _sysprompt_file(content: str) -> Path:
    """Return a private, verified process-cached file containing *content*."""
    payload = content.encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:24]
    with _sysprompt_lock:
        directory = _sysprompt_cache_dir()
        cached = _sysprompt_cache.get(digest)
        if cached is not None:
            try:
                info = cached.lstat()
                private = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                           and stat.S_IMODE(info.st_mode) == 0o600)
                if private and read_bytes_gated(cached, len(payload), follow_symlinks=False) == payload:
                    with contextlib.suppress(OSError, NotImplementedError):
                        os.utime(cached, follow_symlinks=False)
                    return cached
            except (OSError, ValueError):
                pass  # A missing or changed cached file is recreated atomically.
        final = directory / f"{digest}.txt"
        write_text_atomically(final, content, mode=0o600, tmp_prefix=".part-")
        _sysprompt_cache[digest] = final
        return final


@contextlib.contextmanager
def system_prompt_file_for(config: CCDispatchConfig) -> Iterator[Path | None]:
    """Stage ``config.system_prompt`` in a private tempfile for the
    ``--system-prompt-file`` argv-hygiene form (see build_cc_command).

    Yields ``None`` when the config carries no system prompt (empty or
    unset — mirrors build_cc_command's emit condition, so the pair
    composes as ``build_cc_command(cfg, system_prompt_file=path)``
    unconditionally). Otherwise yields the path of a 0600 file
    (``<hash>.txt`` inside this process's private 0700
    ``cc-sysprompt-*`` directory in TMPDIR) holding the prompt utf-8.
    The file is content-addressed and process-cached (see
    ``_sysprompt_file``): it is NOT unlinked when the block exits —
    later dispatches with the same prompt reuse it, and atexit removes
    the whole cache when the process ends.

    Sandboxed callers (Landlock restrict_reads / mount-ns spawns) must
    add the yielded path to the run's ``readable_paths`` — TMPDIR is
    not readable inside the sandbox by default.

    Residual: a SIGKILL before the atexit cleanup leaves the private
    0700 directory behind in TMPDIR — at most one 0600 file per
    distinct prompt content, owner-readable only (never in argv, so
    never in /proc/<pid>/cmdline), pytest runs are contained by the
    session scratch redirect, and the scratch substrate's per-process
    reaper registration lets a later run in the same long-lived
    process family reclaim the stray past the age floor.
    """
    if config.system_prompt is None or not config.system_prompt.strip():
        yield None
        return
    yield _sysprompt_file(config.system_prompt)


def strip_json_fences(text: str) -> str:
    """Strip markdown code fences wrapping JSON.

    LLMs (especially Gemini) wrap JSON responses in ```json ... ``` fences.
    Returns the LAST valid JSON found inside fences, or the original text.

    Prefers the LAST fenced JSON block. Pre-fix this returned the FIRST
    candidate, which let an LLM cajoled into emitting a prose-embedded
    ```json {fake} ``` block before its real answer have the fake
    extraction picked by downstream parsers — silently dropping the
    intended schema-validated answer. LLMs conventionally put their
    final answer last; preferring the last block matches that convention
    AND defeats prepend-prefix attacks where attacker-controlled tool
    output (a finding's source code, a SARIF result message) coaxes the
    LLM into echoing a fenced JSON block early in its response.

    "Last" means the last json.loads-VALID block (same rule as
    parse_cc_structured's fence scan): a trailing fenced block that
    merely STARTS with "{" or "[" but doesn't parse (a code sketch,
    a truncated echo) must not shadow an earlier valid answer. When
    no candidate parses, the last "{"/"["-starting block is still
    returned so callers keep their own error handling on malformed
    output.
    """
    if "```" not in text:
        return text
    parts = text.split("```")
    last_candidate: str | None = None
    last_valid: str | None = None
    for part in parts[1::2]:
        lines = part.strip().split("\n", 1)  # line-model: LLM response fence parsing
        # First line is a language tag ("json") only when it doesn't
        # already start the JSON payload. Pre-fix the check covered
        # "{" but not "[": a fenced array whose "[" sat alone on the
        # first line had that line discarded as a "tag", corrupting
        # the candidate and dropping the block entirely.
        candidate = (
            lines[1].strip()
            if len(lines) > 1 and not lines[0].lstrip().startswith(("{", "["))
            else part.strip()
        )
        if candidate and candidate[0] not in "{[":
            # Single-line fenced block with the language tag on the
            # same line ("```json {...}```") — drop the tag.
            head, _, rest = candidate.partition(" ")
            if head.isalpha() and rest.lstrip()[:1] in ("{", "["):
                candidate = rest.lstrip()
        if candidate and candidate[0] in "{[":
            last_candidate = candidate
            try:
                json.loads(candidate)
            except json.JSONDecodeError:
                continue
            last_valid = candidate
    if last_valid is not None:
        return last_valid
    return last_candidate if last_candidate is not None else text


def extract_envelope_metadata(envelope: dict, into: dict) -> None:
    """Extract cost, duration, model, and token counts from a ``claude -p`` JSON envelope.

    Use explicit `is not None` / `in envelope` checks rather than
    truthiness — a legitimate zero (a cached call costing 0 USD, a
    sub-millisecond cache hit reporting 0 ms duration, a no-token
    response) should still be recorded faithfully. Pre-fix, the
    `if envelope.get(X):` pattern silently dropped zero values, so
    cost/token telemetry under-reported any "free" calls and the
    operator's spend-tracking was systematically biased.
    """
    cost = envelope.get("total_cost_usd")
    if isinstance(cost, (int, float)):
        into["cost_usd"] = cost
    duration_ms = envelope.get("duration_ms")
    if isinstance(duration_ms, (int, float)):
        into["duration_seconds"] = round(duration_ms / 1000, 1)
    model_usage = envelope.get("modelUsage", {})
    if isinstance(model_usage, dict) and model_usage:
        # Pre-fix `next(iter(model_usage))` picked one arbitrary key.
        # CC envelopes list ALL models that contributed to the turn —
        # a main reasoning model plus a smaller helper for tool-call
        # routing, for example. Recording only the first hides the
        # helper's contribution and silently misattributes cost
        # tracking when multiple models are summed under one name.
        # Sort for deterministic output (envelope dict ordering is
        # CC's choice, may vary across CC versions).
        into["analysed_by"] = ",".join(sorted(model_usage))
    elif "analysed_by" not in into:
        # Pre-fix this branch unconditionally set
        # `into["analysed_by"] = "claude-code"`, clobbering any
        # value the CALLER had already populated (e.g. a wrapper
        # that knows which CC sub-binary was invoked, or a
        # multi-model-correlation context that pre-set the
        # specific model name). The caller's specific
        # attribution was silently overwritten with the generic
        # "claude-code" label.
        #
        # Only set the generic fallback when the caller has NOT
        # already provided a value. Honors caller intent when
        # they have richer attribution context than the envelope.
        into["analysed_by"] = "claude-code"
    usage = envelope.get("usage")
    if not isinstance(usage, dict):
        # Same malformed-envelope tolerance as the modelUsage branch
        # above — a non-dict ``usage`` must degrade to "no token
        # figures", not crash the parse.
        usage = {}
    # _token_count guards the arithmetic: a truthy non-numeric figure
    # (``"input_tokens": "1200"``) would TypeError on the sum and the
    # crash escapes the structured parser, which catches only JSON
    # decode errors. Malformed counts degrade to 0, same tolerance as
    # the non-dict ``usage`` branch above.
    in_tokens = _token_count(usage.get("input_tokens", 0)) or 0
    out_tokens = _token_count(usage.get("output_tokens", 0)) or 0
    if "input_tokens" in usage or "output_tokens" in usage:
        into["_tokens"] = in_tokens + out_tokens


def _envelope_error(envelope: dict) -> Any | None:
    """In-band failure reported by a ``claude -p`` JSON envelope, or None.

    Shared by :func:`parse_cc_structured` and :func:`parse_cc_freeform`
    so the two parsers cannot drift on what counts as a failed run.

    ``is_error is True`` covers the canonical bool. We also accept
    string ``"true"`` / ``"True"`` because some upstream JSON
    serialisers / fixture builders coerce bool to string. The
    error-string check rejects the literal ``"false"`` / ``"none"`` /
    ``"null"`` which are truthy by Python's bool() but semantically
    empty — ``if envelope.get("error")`` alone fired for
    ``error: "false"`` on responses that were actually fine.
    """
    err_field = envelope.get("error")
    if isinstance(err_field, str) and err_field.strip().lower() in (
        "false", "none", "null", "0", "",
    ):
        err_field = None
    is_error_flag = envelope.get("is_error")
    is_error = (
        is_error_flag is True
        or (isinstance(is_error_flag, str)
            and is_error_flag.strip().lower() == "true")
    )
    if is_error or err_field:
        return err_field or "claude -p reported is_error=true"
    return None


def _sanitise_envelope_error(env_error: Any) -> str:
    """One shared treatment for the envelope ``error`` field.

    The field is CLI/model-authored text that flows into
    DispatchResult error strings, per-finding records, and
    operator-visible logs: truncate, redact credentials, then defang
    control bytes / ANSI / BIDI. Shared by both parsers so the
    envelope-error path cannot drift between them the way the
    freeform parser once shipped the bytes verbatim while claiming
    symmetry with the structured one.
    """
    from core.security.prompt_output_sanitise import escape_nonprintable
    return escape_nonprintable(redact_secrets(str(env_error)[:500]))


def parse_cc_structured(
    stdout: str,
    stderr: str = "",
    finding_id: str = "unknown",
) -> dict[str, Any]:
    """Parse structured JSON from ``claude -p --output-format json``.

    Handles: clean JSON, envelope with structured_output, markdown-fenced
    JSON, partial output via raw_decode fallback.
    """
    content = stdout.strip()
    if not content:
        # Redact stderr before embedding into the error message —
        # CC subprocess stderr can carry API keys (Anthropic SDK's
        # verbose output shows the bearer header), URL-embedded
        # credentials, AWS keys, etc. The error string is propagated
        # up to logs and reports that may be shared.
        # Also escape_nonprintable for symmetry with parse_cc_freeform
        # below — stderr can carry ANSI / BIDI / control bytes that
        # forge log entries on operator TTYs.
        from core.security.prompt_output_sanitise import escape_nonprintable
        stderr_excerpt = escape_nonprintable(redact_secrets((stderr or "")[:500]))
        return {"finding_id": finding_id, "error": f"empty output: {stderr_excerpt}"}

    try:
        result = json.loads(content)
        if isinstance(result, dict):
            if "structured_output" in result and isinstance(result["structured_output"], dict):
                inner = result["structured_output"]
                inner.setdefault("finding_id", finding_id)
                extract_envelope_metadata(result, inner)
                return inner
            # Envelope reporting an in-band failure (is_error=true /
            # non-empty error) with no structured_output: surface it
            # as an error result. Pre-fix the whole envelope was
            # returned verbatim as if it were a valid parsed finding —
            # a failed run masked as a garbage result (and the
            # parse_cc_freeform comment claiming this check existed
            # here was false). Same redaction + defang rationale as
            # the empty-output path above: the error text comes from
            # the CC subprocess and may carry credentials or
            # terminal-control bytes.
            env_error = _envelope_error(result)
            if env_error is not None:
                out: dict[str, Any] = {
                    "finding_id": finding_id,
                    "error": _sanitise_envelope_error(env_error),
                }
                # Failed runs still cost money — keep the envelope's
                # cost/duration/model telemetry, as parse_cc_freeform
                # does on its error path.
                extract_envelope_metadata(result, out)
                return out
            result.setdefault("finding_id", finding_id)
            return result
    except json.JSONDecodeError:
        pass

    if "```" in content:
        try:
            parts = content.split("```")
            last_valid = None
            for part in parts[1::2]:
                lines = part.strip().split("\n", 1)  # line-model: LLM response fence parsing
                # Drop a language-tag first line ("json") only when it
                # is not itself the JSON start — same brace/bracket
                # pair strip_json_fences uses; the previous "{"-only
                # check dropped the opening line of a fenced ARRAY.
                json_str = (
                    lines[1]
                    if len(lines) > 1
                    and not lines[0].lstrip().startswith(("{", "["))
                    else part
                )
                try:
                    candidate = json.loads(json_str.strip())
                    if isinstance(candidate, dict):
                        last_valid = candidate
                except (json.JSONDecodeError, IndexError):
                    continue
            if last_valid is not None:
                last_valid.setdefault("finding_id", finding_id)
                return last_valid
        except (json.JSONDecodeError, IndexError):
            pass

    try:
        decoder = json.JSONDecoder()
        idx = content.index("{")
        result, _ = decoder.raw_decode(content, idx)
        if isinstance(result, dict):
            result.setdefault("finding_id", finding_id)
            return result
    except (ValueError, json.JSONDecodeError):
        pass

    # Same redaction rationale as the empty-output path above —
    # `content` here may include partial CC envelope text from a
    # broken response that streamed Authorization headers / API keys.
    # escape_nonprintable for symmetry with parse_cc_freeform.
    from core.security.prompt_output_sanitise import escape_nonprintable
    return {
        "finding_id": finding_id,
        "error": f"unparseable output: {escape_nonprintable(redact_secrets(content[:200]))}",
    }


def parse_cc_freeform(stdout: str, stderr: str = "") -> dict[str, Any]:
    """Parse free-form CC output from ``--output-format json`` envelope.

    Extracts the text result and cost metadata.
    """
    content = stdout.strip()
    if not content:
        # Pre-fix the error string only ran the stderr through
        # `redact_secrets`. That covers credential leaks but NOT
        # control bytes / ANSI escape sequences / BIDI overrides.
        # Stderr from `claude` (or any subprocess we exec under
        # cc_dispatch) can carry terminal-formatting bytes that —
        # when interpolated into a log line and rendered to an
        # operator's TTY — let an attacker forge log entries,
        # repaint terminal output, or smuggle right-to-left
        # mark / bidi-override sequences past audit displays.
        # Defang via `escape_nonprintable` after the secret
        # redaction so both classes of harm are neutralised.
        from core.security.prompt_output_sanitise import escape_nonprintable
        stderr_clean = escape_nonprintable(
            redact_secrets((stderr or "")[:500])
        )
        return {
            "content": "",
            "error": f"empty output: {stderr_clean}",
        }

    try:
        envelope = json.loads(content)
        if isinstance(envelope, dict):
            parsed: dict[str, Any] = {"content": envelope.get("result", "")}
            # An envelope with is_error=true (or non-empty error) reports an
            # in-band failure; without this check, "" content would surface
            # as if it were a successful empty response. parse_cc_structured
            # runs the same check via the shared _envelope_error helper —
            # keep behaviour symmetric here.
            env_error = _envelope_error(envelope)
            if env_error is not None:
                parsed["error"] = _sanitise_envelope_error(env_error)
            extract_envelope_metadata(envelope, parsed)
            return parsed
    except json.JSONDecodeError:
        pass

    return {"content": content}


def extract_session_id(stdout: str) -> str | None:
    """Extract ``session_id`` from a ``claude -p --output-format json`` envelope."""
    try:
        envelope = json.loads(stdout.strip())
        if isinstance(envelope, dict):
            sid = envelope.get("session_id")
            if isinstance(sid, str) and sid:
                return sid
    except (json.JSONDecodeError, AttributeError):
        pass
    return None


class CCTransportError(RuntimeError):
    """A claude-CLI transport boundary failure (nonzero exit, timeout).

    The message relays the CLI's OWN error envelope — stderr or the
    stream-json result event's ``error`` field — never model output,
    which rides stdout stream-json content blocks. ``is_api_transport``
    marks the exception transport-corroborated for the message-sniffing
    classifiers (``core.llm.providers.is_api_transport_exception``):
    quota/billing vocabulary in the relayed envelope is provider truth
    on this transport, exactly like a ``status_code`` on an SDK
    exception. Raise it ONLY for CLI process/envelope failures — never
    for errors whose message embeds model-generated content.
    """

    is_api_transport = True


@dataclass
class StreamJsonResult:
    """Parsed result from ``--output-format stream-json --verbose``."""
    content: str = ""
    structured_output: dict[str, Any] | None = None
    session_id: str | None = None
    cost_usd: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_creation_tokens: int = 0
    model: str | None = None
    error: str | None = None


def _finite_cost(value: Any) -> float | None:
    """A cost figure fit for a spend ledger, or ``None`` to refuse.

    Stdlib ``json.loads`` accepts the ``NaN`` / ``Infinity`` literals
    and ``isinstance(x, (int, float))`` passes them (and ``bool``);
    one NaN booked into ``total_cost`` makes every budget comparison
    False and silently disables ``max_cost_per_scan``. Finite,
    non-negative, non-bool only — the same finite-guard idiom as the
    EPSS score gate.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    as_float = float(value)
    if not math.isfinite(as_float) or as_float < 0:
        return None
    return as_float


def _token_count(value: Any) -> int | None:
    """A token count fit for a usage ledger, or ``None`` to refuse.

    Ints only (``bool`` excluded), non-negative — a float NaN or a
    negative figure from a malformed usage block would poison the
    accumulated totals the cost split and telemetry read.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0:
        return None
    return value


def _parse_stream_json_lines(lines: list[str]) -> StreamJsonResult:
    """Parse JSON lines from ``--output-format stream-json --verbose``.

    Each line is a JSON object with a ``type`` field:
    - ``assistant``: contains the model response in ``message.content``
    - ``result``: final metadata — session_id, cost, usage
    - ``system``: hook events (ignored)

    Numeric envelope fields pass the finite guards above — the parse
    boundary refuses non-finite/negative cost and token figures rather
    than booking them into the spend ledgers.
    """
    result = StreamJsonResult()
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        msg_type = obj.get("type")
        if msg_type == "assistant":
            # ACCUMULATE across assistant events — one invocation can
            # emit several ``type: "assistant"`` lines (one per
            # message). Overwriting silently dropped every message but
            # the last from ``content`` and under-counted usage. The
            # final ``result`` event below stays the authoritative
            # override for token totals where present.
            # ``.get(key, default)`` only defaults on a MISSING key —
            # a literal JSON null (or non-object) message/usage/content
            # arrives as None and must degrade to "no content / no
            # token figures", not AttributeError (same malformed-
            # envelope tolerance as extract_envelope_metadata).
            message = obj.get("message")
            if not isinstance(message, dict):
                message = {}
            content_blocks = message.get("content")
            if not isinstance(content_blocks, list):
                content_blocks = []
            texts = [
                text_val
                for block in content_blocks
                if isinstance(block, dict) and block.get("type") == "text"
                and isinstance(text_val := block.get("text"), str)
            ]
            text = "\n".join(texts)
            if text:
                result.content = (
                    f"{result.content}\n{text}" if result.content else text
                )
            usage = message.get("usage")
            if not isinstance(usage, dict):
                usage = {}
            result.input_tokens += _token_count(
                usage.get("input_tokens")) or 0
            result.output_tokens += _token_count(
                usage.get("output_tokens")) or 0
            cache_read = _token_count(usage.get("cache_read_input_tokens"))
            cache_create = _token_count(
                usage.get("cache_creation_input_tokens"))
            if cache_read:
                result.cache_read_tokens += cache_read
            if cache_create:
                result.cache_creation_tokens += cache_create
            result.model = message.get("model") or result.model

        elif msg_type == "result":
            result.session_id = obj.get("session_id")
            # With ``--json-schema``, current CLIs (>= 2.1.x) have the
            # model deliver the object via a StructuredOutput tool call
            # — the assistant messages carry no text blocks, and the
            # validated object arrives here instead. Older CLIs echoed
            # the JSON as assistant text, which is why content-text
            # parsing alone used to work.
            structured = obj.get("structured_output")
            if isinstance(structured, dict):
                result.structured_output = structured
            cost = _finite_cost(obj.get("total_cost_usd"))
            if cost is not None:
                result.cost_usd = cost
            usage = obj.get("usage")
            if not isinstance(usage, dict):
                # A null / non-object ``usage`` on the result event
                # degrades the same way as on assistant events.
                usage = {}
            input_tokens = _token_count(usage.get("input_tokens"))
            if input_tokens is not None:
                result.input_tokens = input_tokens
            output_tokens = _token_count(usage.get("output_tokens"))
            if output_tokens is not None:
                result.output_tokens = output_tokens
            if obj.get("is_error"):
                # ``result`` may be an empty string on abort events
                # (e.g. budget cap: subtype error_max_budget_usd with
                # result "") — fall through to the subtype so the
                # cause is never silently dropped.
                # Redact + escape at the producer: the stream-json
                # envelope's result/subtype are model/CLI-authored and
                # this error string reaches TurnResponse.error_message,
                # loop artifacts, and provider warning logs.
                from core.security.log_sanitisation import (
                    escape_nonprintable as _esc_np,
                )
                result.error = _esc_np(redact_secrets(str(
                    obj.get("result")
                    or obj.get("subtype")
                    or "stream-json reported is_error"
                )[:500]))

    return result


# Retention ceilings for the streamed child's stdout/stderr. The
# drain loop in run_cc_streaming exists to avoid pipe deadlock, but
# pre-fix it retained every line/chunk, so the only memory bound was
# endpoint bandwidth x the call deadline — a hostile or compromised
# endpoint could stream gigabytes into parent memory. Ceilings are
# generous (the largest legitimate stream-json transcripts are a few
# MiB) and env-overridable; a single line's accumulation is bounded
# separately (_STREAM_READ_MAX) so one endless unterminated line
# can't balloon the pending-line buffer — it is flushed in fragments
# the JSON parser skips.
_STREAM_STDOUT_CAP_DEFAULT = 64 * 1024 * 1024
_STREAM_STDERR_CAP_DEFAULT = 8 * 1024 * 1024
_STREAM_READ_MAX = 16 * 1024 * 1024


def _env_byte_cap(name: str, default: int) -> int:
    """Positive-int env override with silent fallback to *default*."""
    import os
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


class _CappedCapture:
    """Head + rolling-tail capture with a cumulative byte ceiling.

    Keeps the HEAD of the stream (init/system lines, the first error
    spew) and a rolling TAIL (the newest bytes — the authoritative
    stream-json ``result`` event always arrives last), dropping the
    middle once the ceiling is hit. Protocol correctness survives
    truncation: :func:`parse_stream_json_lines` skips non-JSON
    fragments, and the result line rides the retained tail.
    """

    def __init__(self, cap: int) -> None:
        from collections import deque
        self._head_cap = cap // 2
        self._tail_cap = cap - self._head_cap
        self._head: list = []
        self._head_bytes = 0
        self._tail: deque[bytes] = deque()
        self._tail_bytes = 0
        self.dropped_bytes = 0

    def append(self, item) -> None:
        size = len(item)
        if not self._tail and self._head_bytes + size <= self._head_cap:
            self._head.append(item)
            self._head_bytes += size
            return
        self._tail.append(item)
        self._tail_bytes += size
        # Evict oldest tail items; always keep the newest one even if
        # it alone exceeds the tail budget (single items are already
        # bounded by the read-size caps at the append sites).
        while self._tail_bytes > self._tail_cap and len(self._tail) > 1:
            dropped = self._tail.popleft()
            self._tail_bytes -= len(dropped)
            self.dropped_bytes += len(dropped)

    @property
    def truncated(self) -> bool:
        return self.dropped_bytes > 0

    def items(self) -> list:
        return self._head + list(self._tail)


def run_cc_streaming(
    cmd: list[str],
    prompt: str,
    env: dict[str, str],
    timeout_s: float | None,
    cwd: str | None = None,
) -> StreamJsonResult:
    """Run ``claude -p --output-format stream-json`` via Popen, reading
    JSON lines as they arrive.

    Returns as soon as the process exits. The assistant message content
    is available from the first ``assistant`` JSON line — typically
    seconds before the process finishes its cleanup.

    ``cwd=None`` (the default) runs the child in :func:`neutral_cwd`,
    NOT the parent's cwd: the CLI loads project context (CLAUDE.md,
    settings hooks, memory bootstrap) from its working directory, so
    inheriting the parent's cwd makes every pure-LLM call boot
    whatever project lives there — measured 98s for a one-line prompt
    from the RAPTOR repo vs 7s from a neutral dir, with per-call cost
    inflated by a similar factor — and executes that project's hooks,
    which is an injection
    surface when the cwd is not operator-controlled. Pass an explicit
    path only when a caller genuinely wants project context loaded.
    """
    import os
    import select
    import subprocess
    import time as _time

    # Spawn-time pin: refuse PATH-dependent (bare-name) and
    # cwd-relative argv[0]. Every spawn from here carries backend
    # credentials in its env, so re-resolving the binary against the
    # ambient PATH at exec time is a substitution surface — callers
    # must pin an absolute path first (see resolve_claude_cli).
    if not cmd or not os.path.isabs(cmd[0]):
        raise FileNotFoundError(
            f"refusing PATH-dependent exec of {cmd[0] if cmd else None!r}: "
            "the claude CLI must be resolved to an absolute path before "
            "spawn (resolve_claude_cli)"
        )

    # Administrative kill switch — the single chokepoint every billed
    # claude dispatch passes through. Raising HERE (not at detection or
    # resolution) keeps transport-shape code paths testable with mocks
    # while making a live spawn — and its spend — impossible when the
    # environment says so.
    if cc_transport_disabled():
        raise RuntimeError(
            "claude CLI transport disabled "
            f"({cc_transport_switch()} is set): refusing live spawn"
        )

    # Binary pipes throughout — every pipe read/write below goes
    # through the raw fds (os.read / os.write), with decoding at the
    # line-split points using errors="replace". A text-mode wrapper
    # would add (a) a second buffering layer the raw-fd reads cannot
    # see, silently losing data, and (b) a strict UTF-8 decode that
    # raises mid-loop on a single invalid byte from the child.
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd if cwd is not None else neutral_cwd(),
    )

    # Feed the prompt through the SAME deadline-governed select loop
    # that drains stdout/stderr, in non-blocking chunks. Pre-fix the
    # full prompt was written in ONE blocking call before the loop
    # started: a prompt larger than the pipe buffer (64KB) sent to a
    # child that is itself blocked writing to stdout/stderr — which
    # nothing was draining yet — deadlocks both processes, and the
    # write sat outside timeout coverage, so the call hung forever
    # instead of raising TimeoutExpired. The stdin fd joins the
    # writable select set until the prompt is fully drained, then
    # closes (EOF for the child); the deadline covers every chunk.
    stdin_data = prompt.encode("utf-8")
    stdin_pos = 0
    stdin_fd = proc.stdin.fileno() if proc.stdin else None
    if stdin_fd is not None:
        os.set_blocking(stdin_fd, False)

    def _close_stdin() -> None:
        nonlocal stdin_fd
        if stdin_fd is None:
            return
        stdin_fd = None
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    collected = _CappedCapture(
        _env_byte_cap("RAPTOR_CC_STREAM_STDOUT_CAP", _STREAM_STDOUT_CAP_DEFAULT),
    )
    # Drain stderr WHILE the child runs. A child that writes more
    # than the 64KB pipe buffer to stderr (network retry spew, node
    # warnings) otherwise blocks in write(2) forever and the call
    # dies as a timeout instead of surfacing the real error. Read via
    # os.read on the raw fd — readline() on the text wrapper could
    # block on a partial line even after select() reports readiness.
    stderr_chunks = _CappedCapture(
        _env_byte_cap("RAPTOR_CC_STREAM_STDERR_CAP", _STREAM_STDERR_CAP_DEFAULT),
    )
    stderr_fd = proc.stderr.fileno() if proc.stderr else None
    # Stdout follows the same raw-fd discipline as stderr: readline()
    # on a buffered wrapper can block on a PARTIAL line (data with no
    # trailing newline yet) even after select() reports the fd
    # readable, blowing past the deadline. os.read chunks accumulate
    # in a byte buffer that is split into lines here. NOTHING else may
    # read proc.stdout — bytes pulled into a wrapper's buffer would be
    # invisible to the raw-fd reads and silently lost.
    stdout_fd = proc.stdout.fileno() if proc.stdout else None
    stdout_buf = bytearray()

    def _split_stdout_lines(final: bool = False) -> None:
        """Move complete lines out of ``stdout_buf`` into ``collected``.

        Bounded per line: an endless unterminated line is flushed in
        ``_STREAM_READ_MAX`` fragments the JSON parser skips, so one
        line can't balloon the buffer. ``final=True`` also flushes a
        trailing newline-less remainder (the child's last line).
        """
        while True:
            nl = stdout_buf.find(b"\n")
            if nl == -1:
                if len(stdout_buf) >= _STREAM_READ_MAX:
                    fragment = bytes(stdout_buf[:_STREAM_READ_MAX])
                    del stdout_buf[:_STREAM_READ_MAX]
                    collected.append(fragment.decode("utf-8", "replace"))
                    continue
                break
            line = bytes(stdout_buf[:nl + 1])
            del stdout_buf[:nl + 1]
            collected.append(line.decode("utf-8", "replace"))
        if final and stdout_buf:
            collected.append(bytes(stdout_buf).decode("utf-8", "replace"))
            stdout_buf.clear()

    start = _time.monotonic()
    deadline = start + timeout_s if timeout_s else None

    # try/finally so ANY abnormal exit from the loop below (select /
    # OS error, a bug in the drain logic) reaps the child — an
    # unhandled raise otherwise leaks a running, billed subprocess.
    try:
        while proc.poll() is None:
            remaining = None
            if deadline is not None:
                remaining = deadline - _time.monotonic()
                if remaining <= 0:
                    _close_stdin()
                    proc.kill()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        for pipe in (proc.stdout, proc.stderr, proc.stdin):
                            if pipe is not None and not pipe.closed:
                                pipe.close()
                    raise subprocess.TimeoutExpired(cmd, timeout_s or 0)
            read_set = [
                fd for fd in (stdout_fd, stderr_fd) if fd is not None
            ]
            write_set = [stdin_fd] if stdin_fd is not None else []
            if not read_set and not write_set:
                # EOF can precede process exit. Wait for that exit directly:
                # an empty select would add up to a second to a finished call.
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    continue  # The deadline path above kills and reaps it.
                break
            ready, writable, _ = select.select(
                read_set, write_set, [], min(remaining or 1.0, 1.0),
            )
            if stdin_fd is not None and stdin_fd in writable:
                try:
                    stdin_pos += os.write(
                        stdin_fd, stdin_data[stdin_pos:stdin_pos + 65536],
                    )
                except BlockingIOError:
                    pass
                except (BrokenPipeError, OSError):
                    # A child that exits at startup (bad flag, missing
                    # backend) closes its end before consuming the
                    # prompt. Swallow so control reaches the returncode
                    # path below, which reports "claude -p exited N"
                    # with the child's stderr instead of crashing the
                    # caller.
                    _close_stdin()
                if stdin_fd is not None and stdin_pos >= len(stdin_data):
                    _close_stdin()
            if stdout_fd is not None and stdout_fd in ready:
                chunk = os.read(stdout_fd, 65536)
                if chunk:
                    stdout_buf += chunk
                    _split_stdout_lines()
                else:
                    # EOF while the child still runs (it closed its
                    # end, or a budget-abort path closed pipes before
                    # exit). Drop the fd from the select set: a
                    # closed-but-open-here pipe reports readable
                    # forever, and re-selecting it spun this loop at
                    # full CPU until the child exited.
                    stdout_fd = None
            if stderr_fd is not None and stderr_fd in ready:
                chunk = os.read(stderr_fd, 65536)
                if chunk:
                    stderr_chunks.append(chunk)
                else:
                    stderr_fd = None

        # Child exited — if it did so without consuming the whole
        # prompt, release our end so nothing lingers.
        _close_stdin()

        # Drain whatever stdout remains without blocking (zero-timeout
        # select guards each read: a grandchild that inherited the
        # write end keeps the pipe open after the child exits, and an
        # unguarded read-to-EOF loop would wedge dispatch forever —
        # same hazard the stderr drain below guards against).
        while stdout_fd is not None:
            ready, _, _ = select.select([stdout_fd], [], [], 0)
            if not ready:
                break
            chunk = os.read(stdout_fd, 65536)
            if not chunk:
                break
            stdout_buf += chunk
            _split_stdout_lines()
        _split_stdout_lines(final=True)
        # Drain whatever stderr remains without blocking (zero-timeout
        # select guards against a grandchild holding the pipe open).
        while stderr_fd is not None:
            ready, _, _ = select.select([stderr_fd], [], [], 0)
            if not ready:
                break
            chunk = os.read(stderr_fd, 65536)
            if not chunk:
                break
            stderr_chunks.append(chunk)
    finally:
        # Normal paths reach here with the process already exited
        # (the loop condition / timeout path saw to it) — this only
        # fires on an abnormal unwind while the child still runs.
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                for pipe in (proc.stdout, proc.stderr, proc.stdin):
                    if pipe is not None and not pipe.closed:
                        pipe.close()

    for stream_name, capture in (
        ("stdout", collected), ("stderr", stderr_chunks),
    ):
        if capture.truncated:
            logger.warning(
                "claude -p %s exceeded the retention ceiling — dropped "
                "%d bytes from the middle of the stream (head and tail "
                "kept)", stream_name, capture.dropped_bytes,
            )

    if proc.returncode != 0:
        stderr_text = b"".join(stderr_chunks.items()).decode("utf-8", "replace")
        from core.security.prompt_output_sanitise import escape_nonprintable
        partial = _parse_stream_json_lines(collected.items())
        # Aborts (budget cap, API refusal) exit nonzero with EMPTY
        # stderr — the cause lives in the final stream-json result
        # event. Prefer stderr when present, else the parsed event's
        # error/subtype, so the operator never sees a bare "exited 1:".
        cause = (stderr_text or "").strip() or (partial.error or "")
        err = StreamJsonResult()
        err.error = (
            f"claude -p exited {proc.returncode}: "
            f"{escape_nonprintable(redact_secrets(cause[:500]))}"
        )
        err.session_id = partial.session_id
        # A failed call still SPENT money — a budget abort
        # (error_max_budget_usd) burns up to the per-call cap before
        # exiting nonzero. Carry the parsed telemetry so the caller
        # can book the spend on its ledger; dropping it here made N
        # budget-aborted calls invisible to max-cost enforcement.
        err.cost_usd = partial.cost_usd
        err.input_tokens = partial.input_tokens
        err.output_tokens = partial.output_tokens
        err.cache_read_tokens = partial.cache_read_tokens
        err.cache_creation_tokens = partial.cache_creation_tokens
        err.model = partial.model
        return err

    return _parse_stream_json_lines(collected.items())
