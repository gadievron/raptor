"""Base class and registry for ASVS-mapped security checks."""

from __future__ import annotations

import abc
import contextlib
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Callable, Dict, List, Optional, Type

if TYPE_CHECKING:
    from packages.web.client import WebClient
    from packages.web.auth import AuthSession
    from core.llm.client import LLMClient
    from core.run.wire_profile import WireProfile


# The DOMAIN attack-shaped checks build probe hosts on (the label part
# is minted per use from the run's wire profile — see
# minted_probe_host). Reserved under RFC 2606/6761, so a probe host can
# NEVER resolve: even a target that dereferences the value sends
# traffic nowhere. Deliberately a constant, not operator configuration
# — a configurable value here would aim target-triggered requests at
# whatever domain was typo'd or planted (the third-party-OAST hazard by
# another door). Probing that needs a REAL callback belongs to the OOB
# listener, which mints its own URLs from operator-asserted
# infrastructure.
PROBE_DOMAIN = "example.com"


def wire_profile_of(client: object) -> "WireProfile":
    """The run's wire profile as carried by *client*.

    Checks reach the profile through the client the scanner stamped at
    construction; check-contract test doubles carry none (or a Mock
    auto-attribute), so anything that is not a real profile falls back
    to a default one rather than fail the check.
    """
    from core.run.wire_profile import WireProfile, default_wire_profile
    profile = getattr(client, "wire_profile", None)
    if not isinstance(profile, WireProfile):
        profile = default_wire_profile()
    return profile


def minted_probe_host(client: object) -> str:
    """A fresh probe host: minted label on the constant reserved domain."""
    return f"{wire_profile_of(client).mint('dns_label')}.{PROBE_DOMAIN}"


def note_transport_error(client: object, count: int = 1) -> None:
    """Count a transport-level probe failure against the scan client.

    Most probes traverse WebClient, whose get/post maintain the
    ``transport_errors`` counter the scanner diffs around each check to
    tell degraded coverage from a clean pass. A few probes legitimately
    bypass WebClient (raw-socket framing probes, off-origin HTTP
    downgrade fetches, verbs the client does not speak) — those sites
    call this so their failures still register as degradation instead
    of silently reading as clean. No-op for client doubles without the
    integer counter.
    """
    recorder = getattr(client, "note_transport_error", None)
    if callable(recorder):
        # Real WebClient: lock-guarded increment (concurrent bare
        # read-modify-write from pool threads lost counts).
        recorder(count)
        return
    counter = getattr(client, "transport_errors", None)
    if isinstance(counter, int) and not isinstance(counter, bool):
        setattr(client, "transport_errors", counter + count)


def checked_connection(
    client: object, url: str, *, socket_only: bool = False,
) -> contextlib.AbstractContextManager[None]:
    """For a probe that bypasses WebClient: see ``WebClient.checked_connection``.

    Without effect for client doubles that have no such method.
    """
    allowed = getattr(client, "checked_connection", None)
    return allowed(url, socket_only=socket_only) if callable(allowed) else contextlib.nullcontext()


class CheckCategory(str, Enum):
    AUTHN       = "V2"    # Authentication
    SESSION     = "V3"    # Session Management
    ACCESS      = "V4"    # Access Control
    INJECTION   = "V5"    # Validation, Sanitization, Encoding
    TLS         = "V9"    # Communication Security
    INFORMATION = "V7"    # Error Handling and Logging
    API         = "V13"   # API and Web Service
    HEADERS     = "V14.4" # Security Headers
    CORS        = "V14.5" # HTTP Request Header Validation


@dataclass
class CheckResult:
    """Output from a single Check.run() call.

    passed=True means the check found no issue. Scanner collects only
    failed (passed=False) results as findings.
    """

    check_id: str
    check_name: str
    category: CheckCategory
    passed: bool
    severity: str       # critical | high | medium | low | informational
    confidence: str     # high | medium | low
    url: str
    evidence: str
    detail: str
    recommendation: str
    asvs_ref: str = ""
    requires_auth: bool = False


class Check(abc.ABC):
    """Abstract base for all security checks.

    Subclasses register with the module-level `registry` via the
    @registry.register() decorator. Constructor receives only the LLM
    provider (may be None). WebClient and AuthSession flow through run().
    """

    check_id: str = ""
    check_name: str = ""
    category: CheckCategory = CheckCategory.HEADERS
    requires_auth: bool = False
    # Scope-receipt tier this check's requests need: "passive" =
    # benign requests + response inspection only; "active" = crafted
    # probe values (attack-shaped headers/params/bodies); "intrusive"
    # = may change target state (lockouts, resets, object creation).
    # The scanner authorizes per check against the run's receipt and
    # skips checks the operator's approval level does not cover.
    risk: str = "passive"
    # Set by the scanner when the run has a live OOB listener: a
    # callable(OobContext) -> canary URL. Checks that inject the canary
    # at URL-bearing positions get callback-verified evidence — the
    # correlation and fresh-token replay happen in Phase 6o, never in
    # the check itself. None when no listener is configured; checks
    # must degrade to their reflection-grade logic silently.
    oob_mint = None
    # Bare-host companion hooks for positions that cannot carry a URL
    # (Host, X-Forwarded-Host): oob_host resolves the listener's
    # reachable host:port LAZILY at use time (so wiring a check never
    # starts the listener — a passive receipt's checks are wired but
    # never probe), and oob_expect(context, path_marker=...) opens a
    # windowed path-scoped expectation. Expectation hits are the LOWER
    # correlation tier (no token can ride) — Phase 6o reports them as
    # needs_review corroboration, never as confirmation.
    _oob_host_resolver = None
    oob_expect = None

    @property
    def oob_host(self):
        if self._oob_host_resolver is None:
            return None
        return self._oob_host_resolver()

    def __init__(self, llm: "LLMClient | None" = None) -> None:
        self.llm = llm

    @abc.abstractmethod
    def run(
        self,
        client: "WebClient",
        target_url: str,
        session: Optional["AuthSession"] = None,
        discovery: Optional[dict] = None,
    ) -> List[CheckResult]:
        """Execute the check. Return empty list when nothing is found."""
        ...

    def _llm_analyse(
        self,
        system: str,
        evidence_text: str,
        schema: dict,
    ) -> dict:
        """Run an enveloped LLM call. Returns {} when no LLM is available."""
        if not self.llm:
            return {}
        from core.security.prompt_defense_profiles import CONSERVATIVE
        from core.security.prompt_envelope import TaintedString, build_prompt

        slots = {"evidence": TaintedString(value=evidence_text, trust="untrusted")}
        bundle = build_prompt(
            system=system,
            profile=CONSERVATIVE,
            untrusted_blocks=(),
            slots=slots,
        )
        prompt = next((m.content for m in bundle.messages if m.role == "user"), "")
        system_prompt = next(
            (m.content for m in bundle.messages if m.role == "system"), None
        )
        try:
            result, _ = self.llm.generate_structured(
                prompt=prompt, schema=schema, system_prompt=system_prompt
            )
            return result or {}
        except Exception:
            return {}

    def _result(
        self,
        *,
        passed: bool,
        url: str,
        evidence: str,
        detail: str,
        recommendation: str,
        severity: str = "medium",
        confidence: str = "high",
        asvs_ref: str = "",
    ) -> CheckResult:
        return CheckResult(
            check_id=self.check_id,
            check_name=self.check_name,
            category=self.category,
            passed=passed,
            severity=severity,
            confidence=confidence,
            url=url,
            evidence=evidence,
            detail=detail,
            recommendation=recommendation,
            asvs_ref=asvs_ref or f"ASVS 5.0 {self.check_id}",
            requires_auth=self.requires_auth,
        )


class CheckRegistry:
    """Global registry of all Check subclasses."""

    def __init__(self) -> None:
        self._checks: Dict[str, Type[Check]] = {}

    def register(
        self,
        category: CheckCategory,
        check_id: str,
        check_name: str = "",
        requires_auth: bool = False,
    ) -> Callable[[Type[Check]], Type[Check]]:
        def decorator(cls: Type[Check]) -> Type[Check]:
            cls.check_id = check_id
            cls.check_name = check_name or cls.__name__
            cls.category = category
            cls.requires_auth = requires_auth
            self._checks[check_id] = cls
            return cls
        return decorator

    def all(self) -> List[Type[Check]]:
        return list(self._checks.values())

    def unauthenticated(self) -> List[Type[Check]]:
        return [c for c in self._checks.values() if not c.requires_auth]

    def authenticated(self) -> List[Type[Check]]:
        return [c for c in self._checks.values() if c.requires_auth]


registry = CheckRegistry()
