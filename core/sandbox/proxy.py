"""Local HTTPS egress proxy for sandboxed subprocesses.

Closes two gaps in the `allowed_tcp_ports=[443]` posture that `cc_dispatch`
and similar Claude-sub-agent callers had to rely on:

1. UDP exfil: Landlock's network rule is TCP-CONNECT only, so a
   compromised sub-agent could previously exfiltrate via DNS/UDP. When
   this proxy is used, callers enable the seccomp UDP block (see
   seccomp.py) — the child has no direct network at all, and every
   outbound connection has to land on the proxy's TCP port, which
   enforces a hostname allowlist.
2. Port-only allowlist: Landlock's TCP allowlist is `(port)` not
   `(host, port)`. A sub-agent with `allowed_tcp_ports=[443]` could
   reach any server on :443, including localhost services (e.g., a
   dev-mode internal HTTPS app). With this proxy, only the proxy's
   ephemeral loopback port is reachable; the proxy validates the
   destination hostname and refuses anything outside the allowlist.

Architecture:
- In-process: runs on a daemon thread inside RAPTOR's Python process.
  No subprocess, no IPC, no lifecycle hooks. Daemon thread terminates
  automatically on interpreter exit; `atexit` handler closes sockets
  as defense-in-depth.
- asyncio event loop in the daemon thread handles many concurrent
  tunnels without thread-per-connection. RAPTOR's main code stays
  fully synchronous — callers just see `get_proxy().port` as an int.
- HTTP CONNECT method only. Proxy tunnels raw TLS bytes between child
  and backend; it does NOT terminate TLS (no MITM, no cert forging).
- Confined request-line parsing: the raw CONNECT request-line bytes —
  the one place hostile bytes from the sandboxed client are
  interpreted — are parsed in a separate, self-confined worker process
  (see parser_jail.py: Landlock read-only-on-own-code, no network,
  rlimits, sanitised environment), never in this process. The worker's
  verdict is re-validated field-by-field before use. If the worker
  cannot be spawned and confined, EgressProxy construction raises and
  mid-life unavailability answers 503 — there is no inline-parse
  fallback. On kernels without Landlock the worker runs on a degraded
  floor (rlimits + fd hygiene + process isolation only); that is made
  loud via a startup warning and a `parser_jail_degraded` audit marker
  in every registration's event buffer.
- Hostname allowlist is UNION across all callers: if cc_dispatch asks
  for {api.anthropic.com} and a later caller asks for {ghcr.io}, both
  hosts are allowed globally. Trust model: RAPTOR's own code is the
  only thing that registers hosts, and all sandboxed children are
  equally untrusted. Per-caller allowlists would require mapping each
  TCP connection back to its originating caller, which isn't worth
  the complexity given the threat model.

Safety hooks baked in:
- Bind: 127.0.0.1 only, NEVER 0.0.0.0. Checked at socket setup.
- Ephemeral port: assigned by the kernel (bind port 0). No collision
  with whatever else is on the box, no well-known port to probe.
- Host validation: resolve the CONNECT target once per tunnel, reject
  if the resolved IP is loopback, private (RFC 1918), link-local, or
  multicast. Stops a compromised child from using the proxy to reach
  internal services on the host's LAN. Applies on BOTH connect paths:
  the direct path vets the addresses we dial; the upstream-proxy path
  vets a literal-IP target outright and pre-vets hostname targets with
  a local resolve before forwarding the CONNECT (residual: the
  upstream proxy resolves independently, so a resolver that answers
  differently for the upstream can still steer the tunnel — see
  _vet_upstream_target).
- DNS pinning: one resolve per tunnel, then connect to that exact IP.
  No mid-tunnel re-resolution — removes the DNS-rebinding window.
- TLS identity peek (best-effort): after the 200, the client's first
  TLS record is peeked; a complete ClientHello whose SNI differs from
  the authorised CONNECT hostname closes the tunnel (cheap domain-
  fronting defence). Non-TLS, SNI-less, fragmented, or inconclusive
  first bytes pass through unchanged and are forwarded verbatim.
- Idle timeout: 300s. Total tunnel duration cap: 3600s. Either bound
  limits how long one compromised child can hold resources open.
- Concurrent tunnels: capped at 4096 (configurable; sized for npm
  install's CONNECT bursts — see _DEFAULT_MAX_TUNNELS history). Hard
  limit on resource consumption by a runaway child.
- Buffer size: 64 KiB per direction. Bounds memory per tunnel.
- Audit log: every CONNECT logs {host, port, result, bytes}, INFO level.
- No Proxy-Authorization: localhost-only bind + same-UID trust model.

HTTP CONNECT protocol (RFC 7231 §4.3.6):
    CONNECT host:port HTTP/1.1\r\n
    Host: host:port\r\n
    (optional headers)\r\n
    \r\n

Response:
    HTTP/1.1 200 Connection established\r\n\r\n
    (then raw bytes in both directions)

Error responses:
    400 Bad Request       — malformed CONNECT line / header budget exceeded
    403 Forbidden         — host not in allowlist OR resolved to blocked IP
    408 Request Timeout   — handshake (request line + headers) exceeded
                            the absolute deadline
    429 Too Many Tunnels  — aggregate tunnel-slot cap reached
    502 Bad Gateway       — backend refused / unreachable
    503 Service Unavailable — confined request-line parser worker
                            unavailable (respawn failing/backing off)
    504 Gateway Timeout   — backend didn't respond within timeout
"""

import asyncio
import atexit
import base64
import contextlib
import errno
import ipaddress
import itertools
import logging
import math
import os
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Optional, Protocol, TypedDict, cast
from urllib.parse import SplitResult, unquote_to_bytes, urlsplit

from core.security.log_sanitisation import sanitise_for_terminal
from core.startup import air_gap

from . import audit_budget, escalation_signatures, own_connections, parser_jail
from ._request_head import CENSUS_CONNECT, CENSUS_NON_CONNECT, ParseRefusal
from ._upstream_connect import UpstreamConnectError, negotiate_connect

# Process-unique lane ids. Labels are NOT unique (two concurrent
# contexts may share caller_label="sandbox"), so event->buffer
# subscription matching keys on this id, never the label.
_LANE_IDS = itertools.count(1)


@dataclass
class _Lane:
    """One attributed ingress transport with its own policy bits.

    A lane is how the proxy knows WHICH sandbox a CONNECT came from:
    netns-tier sandboxes each own a dedicated unix socket; no-netns
    tiers (Landlock-TCP, seatbelt) each own a dedicated loopback
    listener. The main TCP listener has no lane — in-process
    consumers (LLM clients, EgressClient) ride it and are always
    judged by the legacy global flag, which nothing in production
    sets any more. Handler closures capture the lane OBJECT at
    accept time, so a connection racing lane teardown is decided by
    the lane that accepted it — deterministic, never a lookup miss.
    """

    label: str
    audit_log_only: bool = False
    # Set for a child launched beside live keys; leniency is then refused.
    always_enforce: bool = False
    # Per-lane hostname allowlist (lowercased). None = no lane
    # restriction: the connection is governed by the process-global
    # allowlist alone. A set scopes this lane's CONNECTs to ITS
    # sandbox's registered hosts — the global set is a union across
    # concurrent runs, and without lane scoping any sandbox could
    # egress to hosts a sibling run allowlisted.
    allowed_hosts: "frozenset[str] | None" = None
    # Per-lane destination-PORT allowlist. None = any port (legacy
    # lanes). The hostname gates alone authorise HOST only — without
    # a port dimension a child promised "listed hosts on port 443"
    # could CONNECT to any 1-65535 service on those hosts. Always
    # enforcing (like gate 2): the port contract is declared by the
    # caller, not learned, so audit-mode leniency does not apply.
    allowed_ports: "frozenset[int] | None" = None
    # Root pids (host pid-ns view) of the sandbox process trees that
    # may connect to this lane's UNIX socket. Populated per run by the
    # spawn layer (add_lane_peer_root) and drained afterwards. The
    # accept-time SO_PEERCRED gate walks the connecting pid's ancestry
    # against this set — the unix-lane analogue of the loopback-TCP
    # peer-uid gate. Empty set = no active run = only the proxy's own
    # process may connect (in-process consumers / tests).
    allowed_peer_roots: set = field(default_factory=set)
    lane_id: int = field(default_factory=lambda: next(_LANE_IDS))

logger = logging.getLogger(__name__)


def _stderr_write(message: str) -> None:
    """Best-effort immediate stderr write for live escalation banners
    — raw os.write(2, ...) so it survives redirected/odd stdio state.
    Mirrors core.sandbox.tracer._announce_escape_primitive."""
    try:
        os.write(2, message.encode("ascii", errors="replace"))
    except OSError:
        pass


# ─── lane socket placement ──────────────────────────────────────────
# The name every lane socket carries inside its private directory.
LANE_SOCKET_NAME = "lane.sock"
_LANE_DIR_PREFIX = ".raptor-lane-"
# struct sockaddr_un's sun_path is 104 bytes on macOS/BSD and 108 on
# Linux (NUL included). Budget the FULL socket path against the
# smaller limit with margin so bind() can never fail with
# "AF_UNIX path too long" on either platform.
_MAX_LANE_SOCKET_PATH_BYTES = 100
# tempfile.mkdtemp appends this many random characters to the prefix.
_MKDTEMP_SUFFIX_LEN = 8


def make_lane_dir() -> str:
    """Create the per-instance private directory for one lane socket.

    Guarantees, by construction:

    - 0700 with a random per-instance name (``mkdtemp``): sibling
      same-uid processes cannot readdir-discover the socket, and two
      concurrent contexts never collide.
    - The full socket path (``<dir>/<LANE_SOCKET_NAME>``) fits in
      ``sun_path`` on every supported platform. A deep
      environment-supplied temp dir (pytest basetemp via $TMPDIR,
      macOS per-user /var/folders trees) is never honoured when it
      would overflow — the directory falls back to a short system
      base (``/run/user/<uid>`` then ``/tmp``) instead of letting
      ``bind()`` fail with "AF_UNIX path too long".

    Callers own cleanup (``shutil.rmtree`` of the returned dir).
    """
    import tempfile

    budget = _MAX_LANE_SOCKET_PATH_BYTES - len("/" + LANE_SOCKET_NAME)
    candidates = [tempfile.gettempdir(), f"/run/user/{os.getuid()}", "/tmp"]
    for base in candidates:
        dir_len = (len(os.path.abspath(base).encode())
                   + len("/" + _LANE_DIR_PREFIX) + _MKDTEMP_SUFFIX_LEN)
        if dir_len > budget or not os.path.isdir(base):
            continue
        try:
            return tempfile.mkdtemp(prefix=_LANE_DIR_PREFIX, dir=base)
        except OSError:
            continue
    # Unreachable in practice: "/tmp" always fits the budget, so only
    # a host with no usable /tmp at all lands here.
    msg = (
        f"no short-path base for a lane socket: none of {candidates} "
        f"is a writable directory within the {budget}-byte sun_path "
        f"budget"
    )
    raise OSError(msg)


def lane_socket_path(lane_dir: str) -> str:
    """The lane socket path inside a ``make_lane_dir()`` directory."""
    return os.path.join(lane_dir, LANE_SOCKET_NAME)


# Connection bounds — per-tunnel and aggregate. Tunable via EgressProxy
# constructor kwargs but the defaults are deliberately conservative.
_DEFAULT_IDLE_TIMEOUT = 300.0        # seconds of silence before forced close
# Progress-aware cap on a single tunnel. NOT a wall-clock kill switch:
# a tunnel that is still relaying bytes when the cap elapses keeps
# running — pooled LLM connections legitimately live for many hours
# and carry tens of MB, and severing them mid-request forces a full
# retry at wall-clock + token cost. The cap fires only once BOTH
# conditions hold: the cap has elapsed AND the tunnel made no relay
# progress within the last idle window. See
# ``EgressProxy._supervise_relay`` for the security rationale (the cap
# is a DoS bound on hostile no-progress tunnels, which it remains).
_DEFAULT_TOTAL_TIMEOUT = 3600.0
# Concurrent CONNECT tunnels. The history of this knob:
#
#   64  — original conservative default. SCA stress harness on
#         2026-05-09 hit this on bursty resolvers (npm install with
#         its parallel HTTP agent + keep-alive lingering) → cascade
#         of refused tunnels + retries → 14% of popular npm
#         packages timed out at 90s.
#   256 — first bump (#407). Helped marginally but ``npm install
#         --maxsockets=8`` STILL bursts to ~280 concurrent tunnels
#         because npm install via ``HTTPS_PROXY`` ignores
#         ``--maxsockets`` (the flag caps direct fetches, not
#         CONNECT-tunneled fetches; verified with both CLI and
#         ``npm_config_maxsockets`` env var). Direct probe: peak 257
#         tunnels for ``debug``, peak 298 for ``eslint``.
#   1024 — interim (#411). Looked safe at first; later sampling at
#         finer resolution showed peaks up to 792 for ``debug`` and
#         655 for ``eslint`` (earlier 250ms-tick samples missed the
#         instantaneous spikes), so 1024 was only ~1.3× the real
#         burst, not the ~3× the prior comment claimed.
#   4096 — current. Sized at ~5× the observed peak so the per-run
#         burst variance (network jitter + proxy event-loop
#         scheduling can inflate a peak 2× run-to-run) does not
#         brush the cap. Resource-wise this is still cheap (each
#         tunnel ≈ 2 sockets + ~1 KiB proxy-thread state; system
#         FD limit is 524288 by default — a runaway client would
#         need to drive ~250× the cap before exhausting the
#         process FD ceiling).
#
# Consumer note: caps below ~2048 will eventually refuse CONNECTs
# from real-world npm install runs against bursty manifests — set
# the cap via the ``max_tunnels=`` constructor kwarg only when you
# have concrete evidence of FD exhaustion at the default.
_DEFAULT_MAX_TUNNELS = 4096
_DEFAULT_BUFFER_SIZE = 64 * 1024     # relay buffer per direction

# DNS cache TTL. Holds (expires_at, addrinfo_list) per (host, port)
# key (lookups are pinned to SOCK_STREAM, so socktype adds no
# discrimination). 60s is a balance: short enough that a legit DNS
# rotation propagates within a normal scan run, long enough that the
# typical npm/pip-style burst (dozens of CONNECTs to one registry host
# in seconds) only pays the resolver cost once. Gate 2 (resolved-IP
# block) still runs against the cached IP on every CONNECT, so a
# DNS-rebinding attack window doesn't widen.
_DNS_CACHE_TTL = 60.0

# Hard bound on DNS cache entries. The cache key space is CLIENT-
# controlled — audit-mode lanes resolve arbitrary hostnames, and even
# enforcing lanes can mint per-port variants of allowlisted hosts —
# so "natural diversity" is not a bound: a hostile child minting
# distinct names would grow the proxy singleton's memory for the life
# of the process. 4096 entries × a few hundred bytes ≈ ~1 MiB
# worst-case, and is far above the handful-of-registry-hosts working
# set of a legitimate scan burst, so legitimate workloads never see
# an eviction-caused re-resolve.
_DNS_CACHE_MAX_ENTRIES = 4096

# Happy-eyeballs per-attempt budget. RFC 8305 recommends 250ms
# before kicking off the next address family's attempt. We keep that
# default — it matches the broad assumption Linux/macOS/Windows
# stacks already use, so behaviour stays predictable for operators
# who are used to OS-level happy-eyeballs.
_HAPPY_EYEBALLS_DELAY = 0.25

# Per-call timeouts for the proxy's asyncio operations. Promoted from
# inline literals so operators tuning latency/throughput have a single
# knob to adjust. _READ_TIMEOUT_S is the per-IO read budget (between
# successive bytes from upstream/downstream); _CONNECT_TIMEOUT_S is
# the larger budget for CONNECT-time waits where TLS handshake +
# happy-eyeballs eat into the window.
_PROXY_READ_TIMEOUT_S = 10.0
_PROXY_CONNECT_TIMEOUT_S = 30.0

# CONNECT-handshake budgets. The tunnel slot is charged BEFORE the
# request is parsed, and the per-line timeout above resets on every
# header line — without an absolute deadline a client trickling one
# short header per <30s would hold a slot indefinitely, and the slot
# pool is process-wide (4096 shared across every concurrent run), so
# held slots deny egress to sibling runs. Three bounds close that:
# a single absolute deadline covering the request line AND all
# headers, an aggregate header byte budget, and a header count cap.
# All are far above anything a legitimate CONNECT client sends (the
# whole handshake is one line plus a Host header, well under 1 KiB,
# sent in one burst).
_PROXY_HANDSHAKE_DEADLINE_S = 30.0
_PROXY_HANDSHAKE_MAX_HEADER_BYTES = 16 * 1024
_PROXY_HANDSHAKE_MAX_HEADERS = 100

# CONNECT TLS-identity peek. After the 200 the proxy peeks the
# client's first TLS record and, when it parses as a complete
# ClientHello carrying an SNI, requires that SNI to match the
# authorised CONNECT hostname (domain-fronting defence — see the
# check in _serve_tunnel for the honest scope statement). The peek is
# bounded: at most one max-size TLS record (2^14 payload + 5 header
# bytes) and a short deadline, after which the tunnel proceeds
# unchecked. 3s is generous for a client that is going to speak TLS
# at all (a ClientHello follows the 200 immediately) while keeping
# the added first-byte latency for silent/server-speaks-first
# protocols small.
_TLS_PEEK_MAX_BYTES = 2 ** 14 + 5
_TLS_PEEK_TIMEOUT_S = 3.0

# Capacity-refusal request drain. A 429 is decided at accept time,
# before the CONNECT request is read; the refusing handler consumes
# what the client has already sent (bounded, never parsed) so the
# refusal line lands as a clean request/response exchange instead of
# racing the close against the client's send — an unread request makes
# a mid-``sendall`` client see EPIPE on unix lanes, and a TCP close
# with unread inbound data may RST the queued 429 off the wire. Bounds
# trade both directions: larger/longer tolerates slower clients but
# hands a CONNECT flooder a longer slotless hold per refused
# connection; smaller/shorter frees the handler sooner but re-opens
# the send/close race for a client that had not written yet. 1 KiB /
# 250 ms covers a one-burst CONNECT handshake (well under 1 KiB — see
# the handshake budgets above) at negligible hold cost; the refused
# socket never occupies a tunnel slot either way.
_REFUSAL_DRAIN_MAX_BYTES = 1024
_REFUSAL_DRAIN_TIMEOUT_S = 0.25

# TCP keepalive for established tunnel legs. Corporate proxies, NAT
# gateways, and stateful firewalls drop connection state for tunnels
# that go quiet — a thinking model can be silent for minutes while
# its tunnel carries zero bytes, and the response then lands on a
# dead connection. Keepalive probes refresh that per-TCP-leg state.
# They are TCP-level, not tunnel payload: an upstream proxy applying
# an application-level idle timer to RELAYED bytes still fires — the
# probes only keep the transport under the tunnel alive.
_TCP_KEEPALIVE_IDLE_S = 30
_TCP_KEEPALIVE_INTERVAL_S = 10
_TCP_KEEPALIVE_COUNT = 3

# Canonical filename for the per-run proxy events JSONL. Written by
# context.py (post-sandbox flush of unregister_sandbox events). Defined
# here so consumers of the proxy module reference one source-of-truth
# rather than the literal string.
PROXY_EVENTS_FILENAME = "proxy-events.jsonl"

# MAC'd count sidecar next to the events JSONL: authoritative
# written-line count + writer-side tamper flags, persisted after every
# batch so suffix/whole-file truncation of the (target-writable) JSONL
# is detectable at read time. Written by context._persist_proxy_events;
# verified by triage.
PROXY_EVENTS_COUNT_FILENAME = "proxy-events.count.json"

# Canonical set of values the `result` field of a proxy event may take.
# Test consumers (test_proxy_audit, test_e2e_sandbox) filter events by
# this string — silent drift between proxy emits and consumer
# expectations would cause filtered-by-result test queries to return
# nothing. Pinned by structural test (test_audit_filter.py) that scans
# proxy.py for `result="..."` literals and asserts membership in this
# set.
_PROXY_EVENT_RESULTS = frozenset({
    # Connection succeeded (with or without bytes flowed yet)
    "allowed",
    # Gate 1 (hostname allowlist) deny — enforce mode
    "denied_host",
    # Gate 1 audit-mode would-deny (allow + log)
    "would_deny_host",
    # Gate 2 (resolved IP block / DNS-rebinding defense) deny —
    # always enforcing, never audit-allowed. There is NO
    # `would_deny_resolved_ip` event; in audit mode gate 2 still
    # emits `denied_resolved_ip` AND additionally writes a
    # supplementary record to summary via record_denial.
    "denied_resolved_ip",
    # CONNECT TLS-identity deny: the client's first TLS record parsed
    # as a complete ClientHello whose SNI does not match the
    # authorised CONNECT hostname (domain-fronting defence,
    # best-effort — see _peek_tls_identity / the check in
    # _serve_tunnel). Always enforcing; the tunnel is closed after
    # the 200 with nothing forwarded upstream.
    "denied_sni",
    # Lane destination-port deny: the lane carries a declared port
    # contract (run_untrusted_networked: {443}) and the CONNECT names
    # another port. Always enforcing, like gate 2 — the port policy
    # is caller-declared, not learned, so audit-mode leniency does
    # not apply.
    "denied_port",
    # DNS resolution failed (NXDOMAIN, timeout)
    "dns_failed",
    # Gate 2 refusal on the upstream path: local DNS failed for a host
    # admitted only via a wildcard allowlist entry, so gate 2 could not
    # screen the resolved IPs and the DNS-failure fail-open (reserved
    # for exact-pinned hosts) does not apply. Always enforcing, like
    # the other gate-2 denials.
    "denied_unvetted_dns",
    # Upstream (or backend) refused / unreachable
    "upstream_failed",
    # Total tunnel duration cap exceeded mid-relay
    "timed_out",
    # Malformed CONNECT line / bad headers
    "bad_request",
    # Unhandled exception in tunnel handler
    "handler_error",
    # Tunnel-slot cap reached — the CONNECT was refused with 429
    # before the handshake. Slot exhaustion is attacker-forceable
    # (one hostile run flooding CONNECTs starves sibling runs
    # process-wide), so the refusal must land in the audit trail,
    # not only the process log.
    "refused_capacity",
    # Control-plane marker, one per overflowed registration buffer:
    # the per-registration event cap was reached and subsequent
    # events were trimmed (see _append_bounded_locked). Carries
    # `cap`, `denial_reserve`, and live `dropped`/`dropped_denials`
    # counters so consumers of the persisted event list can see the
    # truncation — a capped buffer is never silent.
    "buffer_overflow",
    # Confined request-line parser worker unavailable (respawn
    # failing/backing off) — the CONNECT was refused with 503. Fail
    # closed: hostile request-line bytes are NEVER parsed in-process
    # as a fallback (see parser_jail.py).
    "parser_unavailable",
    # Control-plane marker, one per registration made while the
    # parser worker runs WITHOUT Landlock confinement (kernel lacks
    # Landlock): the degraded floor (rlimits + fd hygiene + process
    # isolation only) must be visible in every run's audit trail,
    # not only the process log. Appended by register_sandbox.
    "parser_jail_degraded",
})

# Per-registration event-buffer bounds. The per-sandbox buffers exist
# so a flood of allowed CONNECTs cannot push an earlier denied CONNECT
# out of a shared ring (see the __init__ comment), but "grows
# independently" was deliberately uncapped — ~300 bytes per event of
# PARENT memory, attacker-paced: a hostile target spinning CONNECTs
# for hours grew the orchestrator without bound. The cap is generous
# (100k events ≈ 30 MB worst case per registration; legitimate runs
# record per-CONNECT, not per-byte, and stay orders of magnitude
# below). Past the cap, one explicit `buffer_overflow` marker record
# is appended (never a silent trim) and further events are counted
# into it rather than buffered — EXCEPT denial-class events, which
# keep a bounded reserve so the flood-then-attack ordering (fill the
# buffer with allowed CONNECTs, then hit a denied host) cannot push
# the attack signal out of the persisted evidence either.
_SANDBOX_BUFFER_MAX_EVENTS = 100_000
_SANDBOX_BUFFER_DENIAL_RESERVE = 10_000

# Denial-class results for the overflow reserve above: the events
# triage and operators must never lose to a volume flood.
_DENIAL_EVENT_RESULTS = frozenset({
    "denied_host",
    "would_deny_host",
    "denied_resolved_ip",
    "denied_sni",
    "denied_port",
})

_KNOWN_DOH_PROVIDERS: frozenset[str] = frozenset({
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "1dot1dot1dot1.cloudflare-dns.com",
    "one.one.one.one",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.adguard.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.mullvad.net",
})


def _warn_doh_hosts(hosts: "set[str] | frozenset[str]") -> None:
    """Emit a warning if any hosts in the set are known DoH providers."""
    matched = hosts & _KNOWN_DOH_PROVIDERS
    if matched:
        logger.warning(
            "egress proxy: allowlisted host(s) serve DNS-over-HTTPS: "
            "%s — a sandboxed child can use them to bypass DNS controls. "
            "Remove from the allowlist unless the workflow requires them, "
            "or block at the upstream proxy.",
            ", ".join(sorted(matched)),
        )

# Verdict groupings for snapshot()'s derived headline numbers. These
# classify RECORD-TIME verdicts (what _record saw), so the groups
# partition cleanly:
#   * denied — the CONNECT was actually refused by a policy gate.
#     `would_deny_host` is deliberately absent: audit mode allows the
#     connection (log-and-allow), so counting it as denied would
#     misstate what the proxy did — it stays visible in the per-result
#     `events` map.
#   * failed — the CONNECT never became a working tunnel for a
#     non-policy reason. `timed_out` is absent because it is a
#     CLOSE-TIME reclassification of an event recorded as `allowed`
#     (it never passes through _record); the scalar
#     `tunnels_timed_out` counter carries it instead.
#     `parser_unavailable` is failed, not denied: the confined
#     request-line parser worker could not serve (respawn failing or
#     backing off), so the CONNECT was refused 503 without any policy
#     gate seeing it.
#   * `parser_jail_degraded` is documented-neither: a per-registration
#     control-plane marker (the parser worker runs without Landlock),
#     never a CONNECT verdict — it is appended directly by
#     register_sandbox, counted into the event census there (the
#     buffer_overflow precedent), and has no connection to headline.
_STATS_DENIED_RESULTS = frozenset({
    "denied_host",
    "denied_resolved_ip",
    "denied_sni",
    "denied_port",
    # Gate-2 refusal on the upstream path (local DNS failed for a
    # wildcard-admitted host, so the resolved-IP screen could not
    # run): a policy gate said no, exactly like the other denied_*
    # verdicts — not a transport failure.
    "denied_unvetted_dns",
})
_STATS_FAILED_RESULTS = frozenset({
    "dns_failed",
    "upstream_failed",
    "bad_request",
    "handler_error",
    "refused_capacity",
    "parser_unavailable",
})

# Cadence of the proxy's structured stats heartbeat line (INFO; see
# _stats_heartbeat). Emitted at most once per interval and ONLY when
# the counters moved since the previous beat, so an idle proxy is
# silent. Lower values make a mid-run degradation (e.g. the netlink
# latch tripping) visible sooner but add log-noise lines to every
# long busy run; higher values save log lines but can leave a
# degradation invisible for the whole gap — 5 minutes bounds the
# blind window while keeping a 12h audit run to at most ~144 lines.
_STATS_HEARTBEAT_INTERVAL_S = 300.0


def _stats_emit_would_hit_closed_stream(
        log: logging.Logger, levelno: int = logging.INFO) -> bool:
    """True when emitting a *levelno* record on *log* would reach a
    handler whose stream is already closed.

    At interpreter/test-harness teardown the stats emitters (summary in
    ``stop()``, heartbeat task) can fire after logging's underlying
    stream (captured stderr, a closed log file) is gone. The
    ``ValueError`` that raises happens INSIDE ``Handler.emit`` — logging
    swallows it via ``Handler.handleError`` and prints a
    "--- Logging error ---" traceback to stderr, so the callers'
    ``contextlib.suppress`` never sees it and the noise lands in test
    output anyway.

    Chosen semantics, on the record:

    - The walk covers the same parent chain ``Logger.callHandlers``
      covers (stopping at ``propagate=False``) and honours per-handler
      LEVEL, so a stale closed handler that would never service the
      record (a CRITICAL-only debug tap left behind by a harness)
      cannot silence INFO stats. Handler FILTERS are deliberately NOT
      consulted — evaluating them needs a built record, and the cost
      of ignoring them is one skipped stats line, never emit noise.
    - A closed handler that WOULD service the record skips the WHOLE
      emit, live sibling handlers included: logging fans one record
      out to every servicing handler under logging's own locks, and
      there is no supported per-handler bypass. A long-lived closed
      handler next to a live one therefore silences the stats trail —
      accepted: losing observability lines beats un-catchable
      "--- Logging error ---" tracebacks in operator/test output, and
      a process in that state has a logging-hygiene bug this guard
      cannot fix.
    - Any exception from a hostile ``stream``/``closed`` attribute
      (real shape: a detached ``TextIOWrapper`` raises ``ValueError``
      on ``.closed``) counts as closed — fail toward skip. The guard
      exists to keep emit-time surprises out of ``stop()``'s callers,
      so it must not raise its own.
    """
    try:
        node: "logging.Logger | None" = log
        while node is not None:
            for handler in node.handlers:
                if handler.level > levelno:
                    continue
                stream = getattr(handler, "stream", None)
                if stream is not None and getattr(stream, "closed", False):
                    return True
            if not node.propagate:
                break
            node = node.parent
    except Exception:  # noqa: BLE001 — hostile stream/.closed properties; fail toward skip, never raise out of a teardown path
        return True
    return False


# Live-escalation: default distinct-denied-host threshold before the
# proxy prints an immediate stderr recon-pattern banner. Shared with
# triage.py's post-hoc `host_recon_pattern` signal via the leaf
# core.sandbox.escalation_signatures module (triage.py depends on this
# module already; importing triage back would be circular), so the
# live notice and the post-hoc signal agree on what counts as recon
# by construction. Re-exported here because context.py and triage.py
# already consume it under this name.
#
# Recon state is LANE-SCOPED (see _live_recon in __init__), mirroring
# _record()'s lane-scoped buffer fan-out: a distinct-host counter per
# registered sandbox context, torn down when its last registration
# unregisters. A process-global counter would conflate
# concurrently-registered sandboxes AND accumulate distinct denied
# hosts across sequential runs for the life of the proxy singleton —
# five unrelated one-host runs would eventually trip a "recon"
# banner no single run earned.
DEFAULT_HOST_RECON_THRESHOLD = (
    escalation_signatures.DEFAULT_HOST_RECON_THRESHOLD)

# Distinct resolved IPs that get their own live denied_resolved_ip
# banner before further alerts collapse into a single "suppressed"
# notice. Bounds both operator-terminal spam and the dedup set's
# memory: a hostile target driving DNS rebinding can mint an unbounded
# stream of distinct resolved IPs, and each is attacker-paced. The
# full, uncapped record remains in proxy-events.jsonl and the run-end
# sandbox-triage.json.
_LIVE_RESOLVED_IP_BANNER_CAP = 8

# Thread-safe singleton. `get_proxy()` is the sole entry point.
_lock = threading.Lock()
_instance: Optional["EgressProxy"] = None

# One-shot guard for the SIGTERM cleanup hook (see
# _install_sigterm_cleanup). Module-level so a stop/restart of the
# singleton doesn't stack handlers.
_sigterm_hook_installed = False

# Bound on how long the SIGTERM handler waits for the deferred
# stop() worker before re-delivering TERM (see _on_sigterm). Longer
# gives the drain more room to finish closing listeners and unlinking
# lane sockets on a loaded host; shorter ends the TERM-to-death
# latency when the teardown is blocked — most notably when TERM
# landed inside a `with _lanes_lock:` region on this very thread, in
# which case the lock cannot be released until the handler returns
# and the worker can never finish. 10s comfortably covers stop()'s
# own internal bounded join (~4s at drain_timeout=0) plus loaded-host
# slack, while keeping a wedged teardown's TERM response well under
# operator/CI escalate-to-KILL horizons.
_SIGTERM_STOP_GRACE_S = 10.0


def _stop_instance_for_signal(inst: "EgressProxy") -> None:
    """Worker-thread body for the SIGTERM hook's deferred teardown."""
    with contextlib.suppress(Exception):
        inst.stop(drain_timeout=0)


def _install_sigterm_cleanup() -> None:
    """Best-effort SIGTERM hook so the proxy tears down on TERM.

    ``atexit`` only runs on normal interpreter exit — a SIGTERM'd
    RAPTOR (operator Ctrl-backslash-less kill, CI timeout, systemd
    stop) died without closing listeners or unlinking the unix-lane
    ``.sock`` files, stranding them in output dirs / $TMPDIR. The hook
    runs ``stop(drain_timeout=0)`` (which unbinds + unlinks every unix
    lane) on a short-lived worker thread with a bounded join — never
    inside the signal frame itself, where its untimed ``_lanes_lock``
    acquires could self-deadlock (see ``_on_sigterm``) — and then
    re-delivers the signal so the process still dies with the default
    TERM disposition, or chains to a pre-existing handler when one
    was installed before us.

    Constraints, all deliberate:

    - main-thread only: ``signal.signal`` raises ValueError elsewhere;
      when ``get_proxy`` first runs off the main thread the hook is
      simply skipped (atexit still covers normal exit).
    - never clobbers SIG_IGN: an operator who ignored TERM keeps that.
    - installed once per process; a callable prior handler is chained
      after our cleanup rather than replaced.
    - SIGKILL residual: nothing can run on KILL — stale lane sockets
      are then bounded by the per-run output dir / $TMPDIR hygiene,
      and the random per-context socket names mean a later run never
      collides with a stale file.
    """
    global _sigterm_hook_installed
    if _sigterm_hook_installed:
        return
    import signal as _signal
    if threading.current_thread() is not threading.main_thread():
        logger.debug(
            "egress proxy: get_proxy() first called off the main "
            "thread — SIGTERM cleanup hook not installed (atexit "
            "still covers normal exit)"
        )
        return
    try:
        prev = _signal.getsignal(_signal.SIGTERM)
    except (ValueError, OSError):
        return
    if prev is _signal.SIG_IGN:
        return

    def _on_sigterm(signum, frame) -> None:
        # Run the teardown OUTSIDE the signal frame. stop() ends in
        # _release_unix_paths()/_retire_lane(), whose _lanes_lock
        # acquires are untimed and non-reentrant — signal handlers
        # run on the main thread between bytecodes, so a TERM landing
        # while THIS thread is inside a `with _lanes_lock:` region
        # (lane bind/rollback) would make an in-frame stop() re-enter
        # the acquire on its own thread and deadlock permanently;
        # suppress() cannot catch a deadlock, so the re-deliver below
        # would never run and the process would ignore TERM for good.
        # A worker thread blocks harmlessly instead, and the BOUNDED
        # join keeps the re-deliver guaranteed either way: on the
        # common path the worker finishes the full teardown well
        # inside the grace; in the lock-held corner the join times
        # out, lane release is skipped (stale sockets stay bounded by
        # run-dir/$TMPDIR hygiene, exactly the SIGKILL residual
        # documented above), and the process still dies by TERM.
        inst = _instance
        if inst is not None:
            worker = None
            try:
                worker = threading.Thread(
                    target=_stop_instance_for_signal, args=(inst,),
                    name="egress-proxy-sigterm-stop", daemon=True,
                )
                worker.start()
            except (RuntimeError, MemoryError):
                # Cannot spawn a thread (interpreter shutdown /
                # resource exhaustion): skip cleanup rather than risk
                # the in-frame deadlock; the re-deliver still runs.
                worker = None
            if worker is not None:
                worker.join(timeout=_SIGTERM_STOP_GRACE_S)
        if callable(prev) and prev not in (_signal.SIG_DFL,
                                           _signal.SIG_IGN):
            prev(signum, frame)
        else:
            # Restore the default disposition and re-deliver so the
            # process exits with the conventional killed-by-TERM
            # status instead of swallowing the signal.
            with contextlib.suppress(ValueError, OSError):
                _signal.signal(_signal.SIGTERM, _signal.SIG_DFL)
            os.kill(os.getpid(), _signal.SIGTERM)

    try:
        _signal.signal(_signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError):
        return
    _sigterm_hook_installed = True


def install_sigterm_cleanup() -> bool:
    """Idempotently pre-install the proxy's SIGTERM cleanup hook.

    Public main-thread entry point for launchers that spawn worker
    lanes which may become the FIRST ``get_proxy()`` callers:
    ``signal.signal`` is main-thread-only, so a worker-thread-first
    acquisition skips the hook and a later TERM strands unix-lane
    sockets (the documented degradation). Calling this on the main
    thread BEFORE lanes spawn installs the hook WITHOUT constructing
    the proxy singleton — the handler reads the live instance at
    signal time and is a no-op re-deliver when none exists.

    Safe to call repeatedly (one-shot per process); off the main
    thread, or with SIGTERM set to SIG_IGN, it degrades to the same
    documented skip as the internal install. Returns True when the
    hook is installed (by this call or a previous one).
    """
    _install_sigterm_cleanup()
    return _sigterm_hook_installed


def _record_proxy_denial(host: str, port: int, resolved_ip: str | None,
                         would_deny: str) -> None:
    """Route a proxy-side audit-mode denial into the per-run sandbox
    summary via core.sandbox.summary.record_denial.

    Called for two cases in audit mode:
    - gate 1 (host not in allowlist) audit-fall-through: the CONNECT
      succeeds and the child sees nothing, so the proxy has to emit
      the record itself or it never lands in the summary.
    - gate 2 (resolved IP blocked) deny: gate 2 stays enforcing in
      audit mode because it's the proxy's DNS-rebinding/DNS-poisoning
      defense, but we ALSO call this so the attack signal lands in
      sandbox-summary.json (not only in proxy-events.jsonl).

    cmd_display uses the CONNECT description (always accurate) rather
    than the originating sandbox's caller_label. The proxy is process-
    wide and serves all registered sandboxes; there's no source-port→
    sandbox mapping at this layer, so any caller-label attribution
    would be a heuristic. Operators wanting attribution can cross-
    reference proxy-events.jsonl which has the matching event with the
    same host/port at the same timestamp.

    Lazy import: keeps core.sandbox.summary out of proxy module load,
    matching the lazy import already used in core/run/metadata.py.

    Performance note: record_denial does sync open/write/close on the
    asyncio event-loop thread. Each record is ~300 bytes and the
    MAX_DENIALS_PER_RUN cap (10000) bounds worst-case I/O volume —
    fine for normal disks. If audit-mode CONNECTs ever stall under
    slow-fs / adversarial-fs conditions, wrap with asyncio.to_thread.
    """
    try:
        from core.sandbox.summary import record_denial
        # ASCII separator rather than Unicode arrow — record_denial
        # writes the JSONL with ensure_ascii=True, so a "→" becomes the
        # escape sequence "→" on disk and operators reading
        # sandbox-summary.json see noise instead of the separator.
        cmd = (f"<egress-proxy CONNECT {host}:{port}>" if resolved_ip is None
               else f"<egress-proxy CONNECT {host}:{port} -> {resolved_ip}>")
        details = {"host": host, "port": port,
                   "would_deny": would_deny, "audit": True}
        if resolved_ip is not None:
            details["resolved_ip"] = resolved_ip
        record_denial(cmd, 0, "network", **details)
    except Exception:
        # Deliberate scope: Exception, not BaseException. SystemExit and
        # KeyboardInterrupt SHOULD propagate so the process can exit.
        # record_denial is documented to never raise either of those —
        # if a future change makes it raise SystemExit, the gate-2 deny
        # path's `await self._write_error(...)` would be skipped because
        # the exception escapes this helper. Don't introduce that path.
        #
        # WARNING (not DEBUG): operators rarely run with DEBUG enabled in
        # production, so a regressed summary writer was effectively
        # invisible — the audit-mode would-deny never lands in
        # sandbox-summary.json and nobody knows. Mirrors the family-wide
        # convention established in c5a4505 ("fix(scorecard): promote
        # producer-error logs DEBUG -> WARNING") — same shape (best-
        # effort recorder), same rationale (default-log visibility).
        logger.warning("_record_proxy_denial: record_denial failed",
                       exc_info=True)


# RFC 6052 NAT64 well-known prefix — see _ip_is_blocked.
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


def _nat64_prefixes() -> list:
    """NAT64 prefixes whose embedded IPv4 must be re-checked.

    Always includes the RFC 6052 well-known prefix. Deployments using
    a NETWORK-SPECIFIC prefix (RFC 6052 §2.2 — an NSP out of the
    operator's own global space, e.g. ``2001:db8:64::/96``) declare it
    via ``RAPTOR_NAT64_PREFIXES`` (comma-separated IPv6 ``/96``
    networks): without the declaration, an attacker-controlled DNS
    answer of ``<NSP>::169.254.169.254`` classifies ``is_global`` and
    the embedded metadata/RFC1918 target is invisible to this gate
    (deployment-conditional: requires an NSP NAT64 translator on the
    egress path AND attacker DNS on an allowlisted host). Parsed per
    call — the proxy consults this on connection handling, not on a
    hot loop — with malformed entries dropped loudly.

    Exactly ``/96`` is accepted, matching where this gate extracts the
    embedded IPv4 (the low 32 bits). RFC 6052's wider prefix lengths
    (/32-/64) place the IPv4 at a prefix-length-dependent position
    with a ``u``-octet gap — decoding them as low-32-bits would
    re-check the WRONG address, and silently accepting them would give
    the operator a false sense of coverage. Declare the deployment's
    /96 form; wider-prefix positional decode is deliberately
    unsupported until a deployment needs it.
    """
    nets = [_NAT64_NET]
    raw = os.environ.get("RAPTOR_NAT64_PREFIXES", "")
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            logger.warning(
                "RAPTOR_NAT64_PREFIXES: ignoring malformed prefix %r",
                tok,
            )
            continue
        if net.version != 6 or net.prefixlen != 96:
            logger.warning(
                "RAPTOR_NAT64_PREFIXES: ignoring %r (exactly an IPv6 "
                "/96 network is required — this gate extracts the "
                "embedded IPv4 from the low 32 bits; RFC 6052's wider "
                "prefixes place it elsewhere)", tok,
            )
            continue
        nets.append(net)
    return nets


def _peer_pid_in_trees(peer_pid: int, roots: "set[int]",
                       max_hops: int = 64) -> bool:
    """True iff *peer_pid* is one of *roots* or a /proc-visible
    descendant of one (PPid-chain walk, bounded).

    Fail-closed: an unreadable /proc entry (peer died mid-walk, pid
    recycled) returns False — the legitimate peers (per-run forwarder
    processes) simply reconnect, while a denied verdict on a vanished
    pid costs nothing.
    """
    pid = peer_pid
    for _ in range(max_hops):
        if pid in roots:
            return True
        if pid <= 1:
            return False
        try:
            with open(f"/proc/{pid}/status", "rb") as f:
                data = f.read(4096)
        except OSError:
            return False
        ppid = None
        for line in data.splitlines():
            if line.startswith(b"PPid:"):
                try:
                    ppid = int(line.split()[1])
                except (IndexError, ValueError):
                    return False
                break
        if ppid is None:
            return False
        pid = ppid
    return False


def _unix_peer_credentials(sock) -> "tuple[int, int] | None":
    """(pid, uid) of the connected AF_UNIX peer via SO_PEERCRED, or
    None when the kernel cannot say (non-Linux, closed socket)."""
    import socket as _socket
    import struct as _struct
    try:
        # struct ucred is (pid_t pid, uid_t uid, gid_t gid): pid is
        # signed, uid/gid are UNSIGNED 32-bit. Unpacking uid as signed
        # ('3i') decodes uid >= 2^31 (SSSD/AD idmap ranges) as negative,
        # so the peer gate would reject the sandbox's own children.
        raw = sock.getsockopt(
            _socket.SOL_SOCKET, _socket.SO_PEERCRED,
            _struct.calcsize("iII"),
        )
        pid, uid, _gid = _struct.unpack("iII", raw)
    except (OSError, AttributeError, ValueError):
        return None
    return pid, uid


def _normalise_lane_hosts(hosts) -> "frozenset[str] | None":
    """Lowercased frozenset for a lane allowlist; None/empty -> None
    (no lane restriction — global allowlist alone governs)."""
    if not hosts:
        return None
    return frozenset(h.lower() for h in hosts if h)


def _normalise_lane_ports(ports) -> "frozenset[int] | None":
    """Destination-port allowlist for a lane; None/empty -> None (any
    port — legacy lanes without a port contract)."""
    if not ports:
        return None
    return frozenset(int(p) for p in ports)


def _hex_v4(ip: str) -> str:
    """/proc/net/tcp spelling of an IPv4 address (little-endian hex)."""
    return socket.inet_aton(ip)[::-1].hex().upper()


def _hex_v6(ip: str) -> str:
    """/proc/net/tcp6 spelling of an IPv6 address — four 32-bit words,
    each printed as the little-endian hex of its raw bytes."""
    raw = socket.inet_pton(socket.AF_INET6, ip)
    return b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)).hex().upper()


# Whether this host HAS the kernel socket table the peer-uid lookup
# reads. Distinguishes "lookup unavailable on this platform" (macOS —
# every peer resolves None; the gate stays advisory) from "lookup
# failed for THIS peer" (Linux — fail closed after one retry).
# Computed once: platform capability, not per-connection state.
_PEER_UID_TABLE_AVAILABLE = os.path.exists("/proc/net/tcp")


def _peer_uid_via_proc_scan(peer, sockname) -> "int | None":
    """UID of a connected loopback TCP peer via the /proc socket table.

    Fallback path (and netlink-miss second opinion) behind the
    _loopback_peer_uid dispatcher below: find the peer's socket row in
    /proc/net/tcp{,6} (its local_address == the peer's addr:port, its
    rem_address == our listener-side addr:port) and read the uid
    column. Same owner field the kernel serves over NETLINK_SOCK_DIAG
    (both render sock_i_uid of the same struct sock).

    Only ESTABLISHED rows (st == 01) are matched: TIME_WAIT rows
    report uid 0 regardless of who created the socket, and a peer we
    are still serving holds an established socket by definition.

    Returns None when the UID cannot be determined — non-Linux hosts
    (no /proc/net), malformed peername tuples, or a row that vanished
    because the peer closed mid-lookup.

    Cost: an O(host-sockets) linear read of the table (the scan stops
    at the first matching established row, but a miss walks the whole
    table). That is why this is NOT the primary path: when it must
    run per-connection (netlink structurally unavailable) the caller
    offloads it to an executor instead of blocking the event loop.
    """
    try:
        peer_ip, peer_port = peer[0], peer[1]
        local_ip, local_port = sockname[0], sockname[1]
    except (TypeError, IndexError):
        return None
    try:
        if ":" in peer_ip:
            table = "/proc/net/tcp6"
            local_hex = f"{_hex_v6(peer_ip)}:{peer_port:04X}"
            rem_hex = f"{_hex_v6(local_ip)}:{local_port:04X}"
        else:
            table = "/proc/net/tcp"
            local_hex = f"{_hex_v4(peer_ip)}:{peer_port:04X}"
            rem_hex = f"{_hex_v4(local_ip)}:{local_port:04X}"
    except OSError:
        return None
    try:
        with open(table, encoding="ascii") as f:
            next(f, None)  # column header
            for line in f:
                cols = line.split()
                if len(cols) < 8 or cols[3] != "01":
                    continue
                if cols[1] == local_hex and cols[2] == rem_hex:
                    try:
                        return int(cols[7])
                    except ValueError:
                        return None
    except OSError:
        return None
    return None


# --- NETLINK_SOCK_DIAG exact-match peer-uid lookup -------------------
#
# The primary peer-uid primitive. Instead of linearly scanning the
# rendered /proc/net/tcp{,6} text (O(host-sockets) per connection, on
# the event-loop thread), ask the kernel for exactly one socket by its
# 4-tuple: SOCK_DIAG_BY_FAMILY without NLM_F_DUMP is a hash-table
# lookup (inet_diag_find_one_icsk) that returns a single
# inet_diag_msg. The idiag_uid field it carries is sock_i_uid() of the
# same struct sock whose uid the /proc row prints — the same owner
# fact, fetched in O(1).
_NETLINK_SOCK_DIAG = 4        # linux/netlink.h NETLINK_SOCK_DIAG
_SOCK_DIAG_BY_FAMILY = 20     # linux/sock_diag.h
_NLM_F_REQUEST = 0x1
_NLMSG_ERROR = 0x2
_NLMSG_HDRLEN = 16            # sizeof(struct nlmsghdr)
_TCP_ESTABLISHED = 1          # linux/tcp_states.h TCP_ESTABLISHED
_INET_DIAG_NOCOOKIE = 0xFFFFFFFF
_INET_DIAG_MSG_LEN = 72       # sizeof(struct inet_diag_msg)
_INET_DIAG_UID_OFFSET = 64    # offsetof(struct inet_diag_msg, idiag_uid)


class _SockDiagUnavailableError(Exception):
    """The NETLINK_SOCK_DIAG lookup is structurally unusable here.

    Raised for socket()/send/recv failures (kernel without inet_diag,
    seccomp/LSM denying AF_NETLINK), unexpected netlink errnos, and
    unparseable replies. Distinct from a plain miss (None): a miss is
    an answer about ONE peer; this says the primitive itself does not
    work, so the dispatcher latches it off and uses the /proc scan
    from then on.
    """


def _sock_diag_peer_uid(peer, sockname) -> "int | None":
    """UID of a connected loopback TCP peer via NETLINK_SOCK_DIAG.

    Exact-match query for the PEER'S socket: its local end is the
    peer's (addr, port), its remote end is our listener-side
    (addr, port). Returns the owning UID, or None when the kernel has
    no such established socket (ENOENT, or a non-ESTABLISHED state —
    TIME_WAIT reports uid 0 regardless of who created the socket, so
    it must never satisfy the gate). Raises
    _SockDiagUnavailableError when the primitive itself fails.

    Runs synchronously on the event-loop thread by design: one
    AF_NETLINK socket + one request/reply round-trip against a kernel
    hash lookup is microseconds, with no dependency on host socket
    count — unlike the /proc scan it replaces.
    """
    try:
        peer_ip, peer_port = peer[0], peer[1]
        local_ip, local_port = sockname[0], sockname[1]
    except (TypeError, IndexError):
        return None
    family = socket.AF_INET6 if ":" in peer_ip else socket.AF_INET
    try:
        src_raw = socket.inet_pton(family, peer_ip)
        dst_raw = socket.inet_pton(family, local_ip)
    except OSError:
        return None
    # struct inet_diag_sockid: sport/dport are big-endian, addresses
    # occupy 16 bytes each (IPv4 in the first 4), idiag_if = 0 (the
    # loopback peer's socket is not device-bound; if it somehow is,
    # the lookup misses and the dispatcher's scan fallback answers),
    # cookie = INET_DIAG_NOCOOKIE ("match any").
    sockid = (
        struct.pack("!HH", peer_port, local_port)
        + src_raw.ljust(16, b"\x00")
        + dst_raw.ljust(16, b"\x00")
        + struct.pack("=III", 0, _INET_DIAG_NOCOOKIE, _INET_DIAG_NOCOOKIE)
    )
    # struct inet_diag_req_v2 + nlmsghdr. idiag_states = ESTABLISHED
    # only, mirroring the scan's `st == 01` filter.
    req = struct.pack(
        "=BBBBI", family, socket.IPPROTO_TCP, 0, 0, 1 << _TCP_ESTABLISHED,
    ) + sockid
    msg = struct.pack(
        "=IHHII", _NLMSG_HDRLEN + len(req), _SOCK_DIAG_BY_FAMILY,
        _NLM_F_REQUEST, 1, 0,
    ) + req
    try:
        nl = socket.socket(
            socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_SOCK_DIAG,
        )
    except (AttributeError, OSError) as exc:
        raise _SockDiagUnavailableError(f"socket: {exc}") from exc
    try:
        # Belt-and-braces bound: the kernel answers an exact-match
        # request immediately; the timeout only guards against a
        # pathological filter swallowing the reply.
        nl.settimeout(1.0)
        try:
            nl.sendto(msg, (0, 0))
            # Only the KERNEL's answer counts: netlink permits
            # user-to-user unicast, so a local process that guessed
            # this socket's autobound portid could inject a forged
            # "uid = proxy uid" reply. Kernel-origin datagrams carry
            # sender pid 0 — drain anything else. Bound iterations
            # (plus the 1s timeout) so a spoof flood degrades to the
            # scan fallback instead of blocking the lookup; the /proc
            # scan has no such injection channel, so verdicts stay
            # trustworthy either way.
            for _ in range(32):
                resp, sender = nl.recvfrom(4096)
                if sender and sender[0] == 0:
                    break
            else:
                raise _SockDiagUnavailableError(
                    "no kernel-origin reply (spoofed datagrams only)")
        except OSError as exc:
            raise _SockDiagUnavailableError(f"query: {exc}") from exc
    finally:
        nl.close()
    off = 0
    while off + _NLMSG_HDRLEN <= len(resp):
        nl_len, nl_type = struct.unpack_from("=IH", resp, off)
        if nl_len < _NLMSG_HDRLEN or off + nl_len > len(resp):
            raise _SockDiagUnavailableError("truncated netlink reply")
        payload = resp[off + _NLMSG_HDRLEN:off + nl_len]
        if nl_type == _NLMSG_ERROR:
            if len(payload) < 4:
                raise _SockDiagUnavailableError("short NLMSG_ERROR")
            err = -struct.unpack_from("=i", payload, 0)[0]
            if err == errno.ENOENT:
                return None  # no such established socket — a miss
            raise _SockDiagUnavailableError(f"netlink errno {err}")
        if nl_type == _SOCK_DIAG_BY_FAMILY:
            if len(payload) < _INET_DIAG_MSG_LEN:
                raise _SockDiagUnavailableError("short inet_diag_msg")
            if payload[1] != _TCP_ESTABLISHED:  # idiag_state
                return None
            return struct.unpack_from(
                "=I", payload, _INET_DIAG_UID_OFFSET,
            )[0]
        off += (nl_len + 3) & ~3
    raise _SockDiagUnavailableError("no inet_diag message in reply")


# Whether NETLINK_SOCK_DIAG is worth attempting at all. Starts from
# platform capability (AF_NETLINK exists = Linux) and is latched False
# by the dispatcher on the first structural failure so a kernel/LSM
# that refuses inet_diag costs one failed attempt, not one per
# connection. Module-level (not per-proxy): the capability is a host
# fact, like _PEER_UID_TABLE_AVAILABLE above.
_SOCK_DIAG_USABLE = hasattr(socket, "AF_NETLINK")

# Executor slots for /proc-scan peer-uid lookups when the scan IS the
# per-connection path (netlink latched off). Lower values serialise
# accept-time gating under connection bursts (peers queue behind the
# semaphore before their CONNECT is even read); higher values just
# multiply concurrent full-table /proc reads that contend on the same
# kernel seq_file iteration without any of them finishing sooner —
# the scan is kernel-CPU-bound, not blocked on I/O worth overlapping.
_PEER_SCAN_MAX_CONCURRENCY = 4

# Signal channel between EgressProxy._lookup_peer_uid and the real
# dispatcher below. Armed on the event-loop thread around the INLINE
# dispatcher call, it tells the dispatcher to report "scan still owed"
# (pending=True, verdict None) instead of walking /proc on the loop —
# a peer doing connect-then-reset churn can force a netlink miss on
# every CONNECT, and the miss-path scan must go to the same bounded
# executor as the latched-off fallback. Thread-local because the same
# dispatcher also runs, unarmed, inside executor workers, where the
# scan is exactly what should happen. Monkeypatched seam fakes never
# touch it: pending stays False and their verdict is final, preserving
# the seam contract (one two-argument call, return value = verdict).
_INLINE_SCAN_DEFER = threading.local()


def _loopback_peer_uid(peer, sockname) -> "int | None":
    """Best-effort UID of a connected loopback TCP peer.

    TCP sockets have no SO_PEERCRED, so the equivalent is asking the
    kernel who owns the peer's socket. Two primitives answer that,
    both reading the same struct-sock owner field (sock_i_uid):

    1. NETLINK_SOCK_DIAG exact-match lookup (primary) — O(1) kernel
       hash lookup by 4-tuple; microseconds, host-socket-count
       independent.
    2. /proc/net/tcp{,6} row scan (fallback, and second opinion on a
       netlink miss) — O(host-sockets); also covers the edge where
       the peer's socket is device-bound and the idiag_if=0 lookup
       misses it. The union keeps this dispatcher a strict semantic
       superset of the historical scan-only behaviour: it can only
       resolve MORE peers, never fewer, so every None still means
       "the kernel shows no established socket for this 4-tuple".

    Returns None when the UID cannot be determined — non-Linux hosts,
    malformed peername tuples, or a socket that vanished because the
    peer closed mid-lookup. The caller's policy on None is
    capability-scoped: on hosts WITH the socket table
    (_PEER_UID_TABLE_AVAILABLE) an undetermined UID is retried once
    and then REFUSED — allowing it let a different-uid local process
    race connect-vs-row-visibility (or exhaust the row scan) to ride
    the proxy's allowlisted egress. On hosts without the table
    (macOS) None is the permanent answer for every peer, honest or
    not, and the gate stays layered defense only (loopback-only bind
    + hostname allowlist). Residual: a same-UID process can still
    hand its connected fd to another principal (SCM_RIGHTS); no
    kernel socket-owner view defends that.

    Synchronous. EgressProxy._lookup_peer_uid is the event-loop-side
    wrapper that decides where this runs: inline while the verdict
    comes from netlink alone (cheap), in a bounded executor whenever
    the /proc scan owes the verdict — scan-only hosts, and the
    netlink-miss / just-latched cases, which the wrapper detects via
    the _INLINE_SCAN_DEFER signal above (the linear read must never
    block the loop, and a hostile peer can force the miss case on
    every connection).
    """
    global _SOCK_DIAG_USABLE
    if _SOCK_DIAG_USABLE:
        try:
            uid = _sock_diag_peer_uid(peer, sockname)
        except _SockDiagUnavailableError as exc:
            _SOCK_DIAG_USABLE = False
            logger.info(
                "egress proxy: NETLINK_SOCK_DIAG unusable (%s) — peer-uid "
                "lookups fall back to the /proc/net/tcp scan", exc,
            )
        else:
            if uid is not None:
                return uid
            # Netlink says "no such socket": rare organically (row-lag
            # race, device-bound peer socket) but forcible on demand
            # (connect-then-reset churn). Give the scan the last word
            # so a miss here never refuses a peer the historical
            # behaviour would have identified.
        if getattr(_INLINE_SCAN_DEFER, "armed", False):
            # Inline on the event loop: the scan verdict is still owed,
            # but the O(host-sockets) walk must not run here.
            # _lookup_peer_uid re-runs this dispatcher in the bounded
            # executor (where this branch is unarmed) for the verdict.
            _INLINE_SCAN_DEFER.pending = True
            return None
    return _peer_uid_via_proc_scan(peer, sockname)


class _Gate2BlockedError(OSError):
    """A dial attempt hit gate 2 (blocked resolved IP).

    OSError subclass so the happy-eyeballs race machinery — which
    catches (OSError, TimeoutError) to try the next address — treats
    it like any failed attempt, while the CONNECT handler can still
    tell a policy denial apart from a connect failure and emit
    ``denied_resolved_ip`` (banner + audit record) instead of the
    triage-invisible ``upstream_failed``.
    """

    def __init__(self, blocked_ip: str) -> None:
        super().__init__(f"IP {blocked_ip} blocked by gate 2")
        self.blocked_ip = blocked_ip


def _ip_is_blocked(ip_str: str) -> bool:
    """Reject any address that isn't routable on the public Internet.

    Prevents a compromised child from using the proxy to pivot into
    internal services on the host's LAN or the host's own loopback
    interface (where a dev-mode HTTPS service might be exposed), or
    into cloud metadata endpoints (169.254.169.254).

    Implementation: `ipaddress.IPvXAddress.is_global == False` covers
    the full "not for public routing" set in one attribute — loopback,
    private (RFC 1918), carrier-grade NAT (100.64.0.0/10), link-local,
    multicast, reserved / future-use (240.0.0.0/4, 2002::/16 6to4,
    TEST-NET-*/documentation ranges), unspecified, and IPv4-mapped
    IPv6 forms of all of the above. An earlier OR-chain missed
    CGNAT 100.64/10, which is_private doesn't flag.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable → reject, fail-closed
    if not ip.is_global:
        return True
    # IPv6 forms that EMBED an IPv4 address evade the is_global check
    # for the embedded target: NAT64 well-known prefix
    # (64:ff9b::/96, RFC 6052 — a NAT64 gateway forwards to the
    # embedded IPv4) and the deprecated IPv4-compatible ::a.b.c.d
    # form both classify as global while smuggling
    # 169.254.169.254/RFC 1918 targets past gate 2 (verified live:
    # 64:ff9b::169.254.169.254 has is_global=True). ipv4_mapped
    # (::ffff:) is already handled by is_global itself; sixtofour
    # (2002::/16) is classified non-global wholesale. Extract every
    # embedded IPv4 and re-check it.
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = []
        # Well-known prefix plus any operator-declared network-specific
        # prefixes (RAPTOR_NAT64_PREFIXES) — an NSP deployment's
        # translator forwards to the embedded IPv4 exactly like the
        # WKP, so the same re-check applies.
        if any(ip in net for net in _nat64_prefixes()):
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        # IPv4-compatible ::a.b.c.d (deprecated, ::/96 minus ::/112).
        if (int(ip) >> 32) == 0 and int(ip) > 1:
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.ipv4_mapped is not None:
            embedded.append(ip.ipv4_mapped)
        for v4 in embedded:
            if not v4.is_global:
                return True
    return False


class ProxyAddressError(ValueError):
    """The address of the user's proxy is mistyped, so nothing can use it."""


# Real kinds of proxy that the egress proxy cannot use, while other programs can.
_OTHER_PROXY_SCHEMES = frozenset({"socks4", "socks4a", "socks5", "socks5h"})


def _split_proxy_url(url: str) -> SplitResult:
    """Check and split a proxy URL. No message repeats the URL or a part of its
    login: the value may hold a password, also where a typing error hides it.

    An address without a scheme, such as ``proxy:3128``, is an http:// proxy.
    """
    # "http:/proxy:3128" or "http//proxy:3128" is no address without a scheme.
    no_beginning = "://" not in url and ("/" in url or url.endswith(":"))
    if "://" not in url:
        url = "http://" + url
    try:
        parsed = urlsplit(url)
        # An unescaped / ? or # in the login ends the address too early: what
        # follows, and the real host with it, would be taken for a path.
        cut_short = "@" in parsed.path + parsed.query + parsed.fragment
        # "http://http://proxy:3128" would name a host "http".
        no_beginning = no_beginning or parsed.path.startswith("//")
        port_is_valid = parsed.port is None or parsed.port >= 0
    except ValueError:
        cut_short, port_is_valid = "@" in url, False
    if cut_short:
        msg = (
            "egress proxy: the proxy URL is not valid. Special characters in the "
            "login must be percent-encoded (for example / as %2F, ? as %3F, # as "
            "%23, @ as %40), and the port must be a number up to 65535. Correct "
            "HTTPS_PROXY/ALL_PROXY/HTTP_PROXY."
        )
        raise ProxyAddressError(msg)
    if no_beginning:
        raise ProxyAddressError(
            "egress proxy: the proxy URL does not begin correctly. Write it as http://host:port")
    if not port_is_valid:
        raise ProxyAddressError("egress proxy: the host or port in the proxy URL is not valid")
    if parsed.scheme == "https":
        msg = (
            "egress proxy: an https:// upstream proxy URL is not "
            "supported — the upstream leg is opened in plaintext, so "
            "honouring it would silently downgrade the TLS you asked "
            "for. Point HTTPS_PROXY/ALL_PROXY at an http:// CONNECT "
            "proxy (the tunnelled traffic itself stays end-to-end "
            "TLS), or unset the variable for direct egress."
        )
        raise ValueError(msg)
    if parsed.scheme != "http":
        msg = (
            "egress proxy: unsupported scheme in the upstream proxy URL — "
            "only http:// is honoured"
        )
        raise (ValueError if parsed.scheme in _OTHER_PROXY_SCHEMES else ProxyAddressError)(msg)
    if not parsed.hostname:
        raise ProxyAddressError("egress proxy: no host in the upstream proxy URL")
    return parsed


def _parse_proxy_url(url: str | None) -> tuple | None:
    """Parse a proxy URL like `http://corp-proxy:3128` into (host, port).

    Returns None if url is None/empty. Raises ValueError for malformed
    URLs so startup fails fast rather than silently skipping upstream
    tunnelling (which would be a data-exfil footgun in a corporate
    network where DIRECT egress is blocked but a bypass via the
    our-proxy-direct path would route around the corp proxy).

    Only http:// is accepted. The upstream leg is opened with plain
    asyncio.open_connection (no ssl=), so a TLS proxy would get the CONNECT
    metadata in plaintext. The honest behaviour is to refuse at parse time
    with an actionable message.

    The result never holds a login: see :func:`_parse_proxy_login`.
    """
    if not url:
        return None
    parsed = _split_proxy_url(url)
    return (parsed.hostname, parsed.port or 80)


def _parse_proxy_login(url: str | None) -> bytes | None:
    """The Proxy-Authorization value for a login in the proxy URL, or None.

    Basic is the only scheme that a URL can express. Kerberos and NTLM proxies
    need a local helper proxy.
    """
    if not url:
        return None
    parsed = _split_proxy_url(url)
    if not parsed.username and not parsed.password:
        return None
    user = unquote_to_bytes(os.fsencode(parsed.username or ""))
    password = unquote_to_bytes(os.fsencode(parsed.password or ""))
    if b":" in user:
        raise ProxyAddressError("egress proxy: the user name in the proxy URL contains a colon")
    return b"Basic " + base64.b64encode(user + b":" + password)


def _operator_proxy_url() -> str | None:
    """The user's own proxy, from the first variable that is set."""
    from core.security.env_sanitisation import normalise_proxy_url
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                 "HTTP_PROXY", "http_proxy"):
        if os.environ.get(name):
            return normalise_proxy_url(os.environ[name]) or None
    return None


def check_operator_proxy() -> None:
    """Raise ProxyAddressError if the address of the user's proxy is mistyped.

    The message is safe to print. A proxy of another kind is no mistake.
    """
    try:
        _parse_proxy_login(_operator_proxy_url())
    except ProxyAddressError:
        raise
    except ValueError:
        return


def operator_proxy_for(host: str) -> tuple | None:
    """(host, port) of the user's proxy on the way to ``host``, None without one.

    Raises ValueError for an address that the egress proxy would refuse. The
    message is safe to print.
    """
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy")
    if _host_in_no_proxy(host, _parse_no_proxy(no_proxy)):
        return None
    return _parse_proxy_url(_operator_proxy_url())


def _parse_no_proxy(value: str | None) -> list:
    """Parse NO_PROXY (comma-separated host patterns).

    Each entry is a host suffix: `internal.corp` matches
    `foo.internal.corp` and `internal.corp` exactly but not `nope.com`.
    A leading dot is tolerated (`.internal.corp`). `*` is treated as
    "bypass all" — equivalent to no upstream. Empty string = no
    exclusions (route everything through upstream).
    """
    if not value:
        return []
    patterns = []
    for raw in value.split(","):
        p = raw.strip().lower().lstrip(".")
        if p:
            patterns.append(p)
    return patterns


def _host_matches_allowlist(host: str, entries) -> bool:
    """Exact-or-suffix-pattern allowlist membership (host lowercased
    by the caller; entries lowercased at insertion).

    A ``*.``-prefixed entry matches any host ending with the entry's
    remainder — which keeps the leading dot, so the match is
    label-boundary safe and the bare suffix host itself is NOT
    matched (that host must be allowlisted explicitly if wanted).
    """
    if host in entries:
        return True
    return any(
        e.startswith("*.") and host.endswith(e[1:])
        for e in entries
    )


def _host_in_no_proxy(host: str, patterns: list) -> bool:
    """Check if a host matches any NO_PROXY pattern (suffix match)."""
    h = host.lower()
    for p in patterns:
        if p == "*":
            return True
        if h == p or h.endswith("." + p):
            return True
    return False


# Env knob for the upstream-proxy handshake budget (see
# _upstream_handshake_timeout). Distinct from the per-IO read budget:
# widening THAT would also slow failure detection on dead targets.
_UPSTREAM_HANDSHAKE_TIMEOUT_ENV = "RAPTOR_PROXY_UPSTREAM_HANDSHAKE_TIMEOUT_S"


def _upstream_handshake_timeout() -> float:
    """Budget for connecting to + CONNECT-negotiating with the
    operator's upstream proxy.

    Defaults to the per-IO budget (``_PROXY_READ_TIMEOUT_S``). Slow /
    authenticated / loaded corporate proxies can legitimately need
    more; a too-small budget turns a working-but-slow proxy into a
    502 + full SDK retry cycle. Non-finite, invalid or non-positive values fall
    back to the default.
    """
    raw = os.environ.get(_UPSTREAM_HANDSHAKE_TIMEOUT_ENV)
    if raw is None:
        return _PROXY_READ_TIMEOUT_S
    try:
        value = float(raw)
    except ValueError:
        logger.warning(
            "%s=%r is not a number — using default %ss",
            _UPSTREAM_HANDSHAKE_TIMEOUT_ENV, raw, _PROXY_READ_TIMEOUT_S,
        )
        return _PROXY_READ_TIMEOUT_S
    if not math.isfinite(value) or value <= 0:
        logger.warning(
            "%s=%r must be finite and positive — using default %ss",
            _UPSTREAM_HANDSHAKE_TIMEOUT_ENV, raw, _PROXY_READ_TIMEOUT_S,
        )
        return _PROXY_READ_TIMEOUT_S
    return value


def _enable_tcp_keepalive(writer: asyncio.StreamWriter) -> None:
    """Turn on TCP keepalive for one tunnel leg.

    Only meaningful for TCP legs — unix-socket client legs (sandbox
    lanes) are skipped by the family check. Platform spelling: Linux
    exposes TCP_KEEPIDLE, macOS calls the same idle knob
    TCP_KEEPALIVE; interval/count set where the platform has them.
    Failure is non-fatal — keepalive is a resilience optimisation,
    never worth killing an established tunnel over.
    """
    sock = writer.get_extra_info("socket")
    if sock is None or sock.family not in (socket.AF_INET, socket.AF_INET6):
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_KEEPIDLE,
                _TCP_KEEPALIVE_IDLE_S,
            )
        elif hasattr(socket, "TCP_KEEPALIVE"):
            sock.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_KEEPALIVE,
                _TCP_KEEPALIVE_IDLE_S,
            )
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_KEEPINTVL,
                _TCP_KEEPALIVE_INTERVAL_S,
            )
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_KEEPCNT,
                _TCP_KEEPALIVE_COUNT,
            )
    except OSError:
        logger.debug("egress proxy: TCP keepalive setup failed",
                     exc_info=True)


def _split_addrinfo_by_family(
    addrinfo: list,
) -> tuple[list, list]:
    """Partition an addrinfo list into (v6, v4) buckets, preserving
    each bucket's internal order.

    Happy-eyeballs (RFC 8305) prefers attempting IPv6 first because
    when v6 works it usually has the better path; v4 is the fallback
    if v6 stalls. Splitting by family lets the dialer race one
    address from each bucket in parallel rather than walking the
    full list serially with a 10s OS timeout per attempt — which is
    what bites npm-style burst traffic when an upstream's first
    addrinfo entry happens to be an IPv6 address the local link
    can't reach.
    """
    v6, v4 = [], []
    for entry in addrinfo:
        family = entry[0]
        if family == socket.AF_INET6:
            v6.append(entry)
        elif family == socket.AF_INET:
            v4.append(entry)
        # Other families (AF_UNIX etc) ignored — getaddrinfo with
        # SOCK_STREAM on a hostname won't yield them in practice.
    return v6, v4


def _client_hello_server_name(body: bytes) -> str | None:
    """server_name (RFC 6066) from a ClientHello handshake body, or
    None when the extension is absent. Raises ValueError/IndexError/
    UnicodeDecodeError on malformed input — the caller treats any
    parse failure as inconclusive (pass through), never as a match.
    """
    pos = 0
    pos += 2 + 32                                # client_version + random
    sid_len = body[pos]
    pos += 1 + sid_len                           # session_id
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2 + cs_len                            # cipher_suites
    comp_len = body[pos]
    pos += 1 + comp_len                          # compression_methods
    if pos == len(body):
        return None                              # no extensions block
    ext_total = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = pos + ext_total
    if end > len(body):
        raise ValueError("extensions length overruns ClientHello body")
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
        pos += 4
        if pos + ext_len > end:
            raise ValueError("extension overruns extensions block")
        if ext_type == 0:                        # server_name
            data = body[pos:pos + ext_len]
            if len(data) < 2:
                raise ValueError("short server_name extension")
            list_end = 2 + int.from_bytes(data[:2], "big")
            if list_end > len(data):
                raise ValueError("server_name_list overruns extension")
            lpos = 2
            while lpos + 3 <= list_end:
                name_type = data[lpos]
                name_len = int.from_bytes(data[lpos + 1:lpos + 3], "big")
                lpos += 3
                if lpos + name_len > list_end:
                    raise ValueError("server_name overruns list")
                if name_type == 0:               # host_name
                    return data[lpos:lpos + name_len].decode("ascii")
                lpos += name_len
            return None
        pos += ext_len
    return None


def _parse_tls_client_hello_sni(buf: bytes) -> "tuple[str, str | None]":
    """Classify the first bytes a CONNECT client sends after the 200.

    Returns ``(status, sni)``:

    - ``("incomplete", None)`` — could still become a complete first
      TLS record; the peek loop should read more (it is bounded by
      byte cap and deadline, so "incomplete" never spins forever).
    - ``("sni", hostname)`` — a complete, well-formed ClientHello in
      the first record, carrying a server_name.
    - ``("pass", None)`` — everything else: non-TLS first bytes, a
      non-ClientHello record, a ClientHello without SNI, a hello
      fragmented across records, or malformed structure. Best-effort
      by design: doubt always passes through, never blocks.
    """
    if not buf:
        return ("incomplete", None)
    if buf[0] != 0x16:                           # not a handshake record
        return ("pass", None)
    if len(buf) >= 2 and buf[1] != 0x03:         # not an SSL3+/TLS version
        return ("pass", None)
    if len(buf) < 5:
        return ("incomplete", None)
    rec_len = int.from_bytes(buf[3:5], "big")
    if rec_len < 4 or rec_len > 2 ** 14:         # RFC 8446 record limit
        return ("pass", None)
    if len(buf) < 5 + rec_len:
        return ("incomplete", None)
    record = buf[5:5 + rec_len]
    if record[0] != 0x01:                        # not a ClientHello
        return ("pass", None)
    hs_len = int.from_bytes(record[1:4], "big")
    if hs_len > rec_len - 4:
        # ClientHello spans multiple records — inconclusive.
        return ("pass", None)
    try:
        sni = _client_hello_server_name(record[4:4 + hs_len])
    except (ValueError, IndexError):             # incl. UnicodeDecodeError
        return ("pass", None)
    if sni is None:
        return ("pass", None)
    return ("sni", sni)



def _submit_to_loop(coroutine, loop):
    """Release the actual coroutine if its loop rejects submission."""
    try:
        return asyncio.run_coroutine_threadsafe(coroutine, loop)
    except BaseException:
        coroutine.close()
        raise


class _UnixServerOptions(TypedDict, total=False):
    cleanup_socket: bool


class _ProxyIdleOptions(TypedDict, total=False):
    idle_timeout: float


class _ExecutorShutdown(Protocol):
    # Supported Python >=3.12 loops accept the bounded shutdown timeout;
    # typeshed's AbstractEventLoop still exposes only the older signature.
    async def shutdown_default_executor(self, timeout: float | None = None) -> None: ...


@dataclass(eq=False)
class _LaneBinding:
    """Retain a listener through cross-thread activation and rollback."""

    lane: _Lane
    path: str | None = None
    server: asyncio.AbstractServer | None = None
    raw_socket: socket.socket | None = None
    inode: tuple[int, int] | None = None
    port: int | None = None
    abandoned: bool = False
    creating: bool = False
    retired: bool = False

    def unlink(self) -> None:
        # A path is a name, not an ownership token. Never delete a
        # replacement socket or file installed after our bind.
        if self.path is None or self.inode is None:
            return
        try:
            current = os.lstat(self.path)
        except FileNotFoundError:
            return
        if (current.st_dev, current.st_ino) == self.inode:
            os.unlink(self.path)


class _ProxyStreamOwner:
    """Own dial results through cancellation and explicit handoff.

    Adoption happens inside the connector, before its result crosses an
    await boundary. Late results after scope exit are closed immediately.
    Abandoned streams have no useful queued application data: abort after
    close so stalled transport shutdown cannot retain their descriptors.
    """

    def __init__(self, registry: set):
        self._registry = registry
        self._writers: set = set()
        self._closed = False

    def adopt(self, writer) -> None:
        self._writers.add(writer)
        self._registry.add(writer)
        if self._closed:
            self.close()
            raise asyncio.CancelledError

    def transfer(self, writer, destination=None) -> None:
        if destination is not None:
            destination.adopt(writer)
        self._writers.discard(writer)
        if destination is None:
            self._registry.discard(writer)

    def close(self) -> None:
        self._closed = True
        for writer in tuple(self._writers):
            with contextlib.suppress(OSError, RuntimeError):
                writer.close()
            # Keep failures registered for the proxy's final cleanup retry.
            try:
                writer.transport.abort()
            except (OSError, RuntimeError):
                continue
            self._writers.discard(writer)
            self._registry.discard(writer)


def _positive_proxy_timeout(value, name: str):
    """Validate before acquiring resources or widening shared configuration."""
    valid = type(value) in (int, float) and value > 0
    try:
        valid = valid and math.isfinite(value)
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError(f"{name} must be a finite positive number")
    return value


def _proxy_count(value, name: str, *, allow_zero: bool = False):
    if type(value) is not int or value < (0 if allow_zero else 1):
        qualifier = "nonnegative" if allow_zero else "positive"
        raise ValueError(f"{name} must be a {qualifier} integer")
    return value


class EgressProxy:
    """HTTPS CONNECT proxy with hostname allowlist.

    Not typically constructed directly — use module-level get_proxy().
    """

    def __init__(self, allowed_hosts: Iterable[str],
                 idle_timeout: float = _DEFAULT_IDLE_TIMEOUT,
                 total_timeout: float = _DEFAULT_TOTAL_TIMEOUT,
                 max_tunnels: int = _DEFAULT_MAX_TUNNELS,
                 buffer_size: int = _DEFAULT_BUFFER_SIZE,
                 upstream_proxy: str | None = None,
                 no_proxy: str | None = None,
                 audit_log_only: bool = False,
                 audit_enforce: bool = False) -> None:
        """Start a proxy after validating timer and resource budgets.

        Timeouts are finite positive numbers. Buffer size is a positive
        integer; max_tunnels is a nonnegative integer, with zero retaining
        the explicit refuse-all behavior.
        """
        idle_timeout = _positive_proxy_timeout(idle_timeout, "idle_timeout")
        total_timeout = _positive_proxy_timeout(total_timeout, "total_timeout")
        max_tunnels = _proxy_count(max_tunnels, "max_tunnels", allow_zero=True)
        buffer_size = _proxy_count(buffer_size, "buffer_size")
        self._exit_callback: Callable[[], None] | None = None
        self._hosts_lock = threading.Lock()
        self._allowed_hosts: set[str] = {h.lower() for h in allowed_hosts}
        with contextlib.suppress(OSError, ValueError):
            _warn_doh_hosts(self._allowed_hosts)
        # When True, gate 1 (hostname allowlist) emits a `would_deny_host`
        # event AND a record_denial entry, then falls through to the
        # connect path — operator workflows that hit gate 1 keep working
        # but the policy violation is logged. Gate 2 (resolved-IP block)
        # is the proxy's DNS-rebinding/DNS-poisoning defense and stays
        # ENFORCING regardless — on the direct path AND on the
        # upstream-proxy path (see _vet_upstream_target): it has no
        # legitimate-workflow false positives (an allowlisted hostname
        # resolving to a private/loopback IP is purely an attack
        # signal). In audit mode gate 2 additionally records the deny
        # into the summary.
        #
        # Scope: this global flag now governs ONLY connections with
        # no lane — i.e. the shared main TCP listener that in-process
        # consumers ride. Sandbox contexts get per-lane audit bits
        # (set_lane_audit on their unix socket / TCP lane), so a
        # concurrent non-audit sandbox is never downgraded by an
        # audit sibling. Production code no longer calls
        # acquire/release_audit_log_only; the API and the constructor
        # kwarg remain for direct test construction and as the legacy
        # main-listener toggle.
        self._audit_log_only = audit_log_only
        # When True, gate 1 in audit mode switches from log-and-allow to
        # log-and-deny — the allowlist is enforced even in audit mode.
        # Default False preserves the documented audit-permissive semantics
        # (gate 1 audit mode is for diagnosis while building an allowlist;
        # once the allowlist is mature, operators can set audit_enforce=True
        # or set the RAPTOR_PROXY_AUDIT_ENFORCE env var to one of the
        # accepted truthy spellings — case-insensitive, whitespace-stripped:
        #     "1" / "true" / "yes" / "on"
        # Any other value (including "0" / "false" / "no" / "off" / "" /
        # the unset variable) leaves audit-mode in its default log-only
        # behaviour. The env-var parse lives at the `get_proxy()` read
        # below; this kwarg accepts the already-parsed bool.
        # Gate 2 is always enforcing regardless of this flag — on the
        # direct path and on the upstream-proxy path alike.
        self._audit_enforce = audit_enforce
        # Ref-count for concurrent acquire/release. Each audit-mode
        # sandbox via use_egress_proxy=True acquires on entry, releases
        # on exit. Gate 1 is in audit-log mode iff count > 0. Without
        # this, mixed-profile concurrent sandboxes would race —
        # specifically, a non-audit sandbox could see its CONNECTs
        # silently downgraded to allow-and-log (security weakening)
        # because a sibling audit sandbox flipped the singleton's flag.
        self._audit_lock = threading.Lock()
        self._audit_count = 1 if audit_log_only else 0
        # Lane registries: unix lanes keyed by socket path, TCP lanes
        # by listener port. Guarded by _lanes_lock; handler closures
        # hold direct lane references so decisions never require the
        # registry after accept.
        self._lanes_lock = threading.Lock()
        self._unix_lanes: dict[str, _Lane] = {}
        self._tcp_lanes: dict[int, _Lane] = {}
        self._tcp_lane_servers: dict[int, asyncio.AbstractServer] = {}
        self._lane_bindings: set[_LaneBinding] = set()
        self._idle_timeout = idle_timeout
        self._idle_timeout_lock = threading.Lock()
        self._total_timeout = total_timeout
        self._max_tunnels = max_tunnels
        self._buffer_size = buffer_size
        self._active_tunnels = 0
        self._active_lock = threading.Lock()
        # Bounds concurrent executor-offloaded /proc peer-uid scans
        # (only used when NETLINK_SOCK_DIAG is unusable). Created
        # lazily by _lookup_peer_uid so it binds to the proxy's own
        # event loop, not whichever loop (if any) is current in the
        # constructing thread.
        self._peer_scan_sem: "asyncio.Semaphore | None" = None
        # Upstream proxy support — for corporate environments where the
        # user's HTTPS_PROXY env var points at an outbound HTTP proxy
        # that must be traversed to reach any external host. Parsed URL
        # stored as (host, port) tuple; None = direct connect. The
        # upstream host is trusted to resolve to any IP (private
        # corporate addresses are expected), unlike target hostnames.
        self._upstream: tuple | None = _parse_proxy_url(upstream_proxy)
        # Only for the request to the upstream itself. Never log it, never add
        # it to an event and never hand it to a child.
        self._upstream_login: bytes | None = _parse_proxy_login(upstream_proxy)
        # Budget for the upstream-proxy leg: TCP connect to the
        # corporate proxy plus the CONNECT negotiation round-trip.
        # Slow, authenticated, or loaded corporate proxies can
        # legitimately exceed the 10s per-IO default — and each 502
        # this side returns costs the caller a full SDK retry cycle.
        # Read once at construction (the proxy is a long-lived
        # singleton); the default stays at the per-IO budget so a
        # genuinely dead upstream keeps failing fast.
        self._upstream_handshake_timeout = _upstream_handshake_timeout()
        # NO_PROXY honoured when an upstream is configured: any host
        # matching a pattern bypasses the upstream and connects directly
        # (so internal services like git-server.corp remain reachable).
        self._no_proxy_patterns: list = _parse_no_proxy(no_proxy)
        # Per-(host, port) DNS cache. Map key → (expires_at,
        # addrinfo_list). Bursty resolvers (npm install, pip-compile)
        # hit the same registry host dozens of times in seconds; without
        # caching, each CONNECT pays a fresh getaddrinfo. The cache lives
        # only on the proxy's event-loop thread so no lock is needed —
        # asyncio is single-threaded and reads/writes serialise on the
        # loop.
        self._dns_cache: dict = {}
        # Per-proxy event sequence. Stamped on every event at record
        # time so downstream de-dup (context.py's cm-block drain
        # persists only block events not already persisted per-spawn)
        # can tell "the same event fanned into two buffers" (same
        # seq) from two genuinely distinct events that happen to
        # share (t, host, port) — time.monotonic() ties are rare but
        # real under bursty tunnels.
        self._event_seq = itertools.count(1)
        # Event ring buffer for observability. Each entry is a dict:
        #   {"proxy_seq": int (unique per proxy instance; distinct from
        #    the persisted stream "seq" the JSONL writer stamps),
        #    "t": monotonic_seconds, "host": str, "port": int,
        #    "result": one of _PROXY_EVENT_RESULTS (see module-level
        #              constant — pinned by structural test so any
        #              new result string fires the test until added),
        #    "reason": str|None, "resolved_ip": str|None,
        #    "bytes_c2u": int, "bytes_u2c": int, "duration": float}
        # `t` uses time.monotonic() for monotonicity across clock jumps.
        #
        # Per-sandbox buffers. Each active sandbox() context registers
        # via register_sandbox(), receives a token, and on exit reads
        # back its accumulated event list via unregister_sandbox().
        # Fan-out is lane-aware (D3): run-global buffers get every
        # event; lane-subscribed buffers get only their own lane's
        # events (see _record for the rule).
        # Per-sandbox buffers (rather than one shared ring) eliminate
        # the flood-masks-attack evasion of the old time-windowed deque
        # design: a child making 10 000 CONNECTs to allow-listed hosts
        # can no longer push an earlier denied CONNECT out of a shared
        # 1024-entry deque before the sandbox ends and flushes to file.
        # Each sandbox's buffer grows independently, bounded at
        # _SANDBOX_BUFFER_MAX_EVENTS (~300 bytes per event); past the
        # cap an explicit buffer_overflow marker is appended and
        # denial-class events keep a bounded reserve — see
        # _append_bounded_locked.
        self._sandbox_buffers: dict = {}
        # Per-token overflow state, created lazily on the first trim:
        # {"marker": <the in-buffer marker dict>, "denials_kept": int}.
        # Guarded by _buffer_lock like the buffers themselves.
        self._sandbox_buffer_overflow: dict = {}
        self._sandbox_labels: dict = {}
        # Per-token lane subscription (lane_id or None). None = the
        # run-global view: the buffer receives EVERY event (the
        # pre-lane fan-out behaviour). A lane_id-subscribed buffer
        # receives only its own lane's events, so concurrent runs no
        # longer see each other's would-deny records (design doc D3).
        self._sandbox_lane_subs: dict = {}
        self._next_token = 0
        self._buffer_lock = threading.Lock()
        # Live host-recon escalation state, LANE-SCOPED like the event
        # buffers: bucket key is a lane_id (int) or None for run-global
        # registrations, value is {"hosts": set, "escalated": bool,
        # "threshold": int, "refs": int}. Created by register_sandbox
        # (refs counts registrations sharing the bucket), torn down
        # when the last registration on the bucket unregisters — so
        # distinct-host counts are per sandbox context, never
        # accumulated across sequential runs or conflated across
        # concurrent ones. `escalated` makes the recon banner one-shot
        # per bucket. `threshold` starts at the default and can only
        # be tightened (never loosened) within a bucket — same
        # "callers can tighten, never accidentally weaken a sibling's
        # setting" pattern as update_idle_timeout's max-semantics
        # above, scoped to the bucket.
        self._live_recon: dict = {}
        # Fallback resolved-IP state for events recorded outside any active
        # sandbox registration. Registered runs keep their own state in the
        # lane bucket below so one run hitting the cap cannot silence another.
        self._live_resolved_ip_escalated: set[str] = set()
        self._live_resolved_ip_cap_announced = False
        # Pre-built (buffer, lane_subscription) tuple, re-bound by
        # register/unregister inside `_buffer_lock`. A previous design
        # had `_record` read this snapshot WITHOUT the lock as a
        # throughput optimisation; that opened a lost-event window
        # against unregister_sandbox's pop+copy (see _record's
        # docstring), so `_record` now iterates it under the lock —
        # recording is per-CONNECT, not per-byte, and one short
        # critical section per CONNECT is noise. The tuple survives
        # as a cheap pre-computed view (and for introspection/tests).
        self._sandbox_buffers_snapshot: tuple = ()

        # ----- observability counters (read via snapshot()) -----
        # Race-freedom contract: both dicts are FIXED-KEY — every key
        # is inserted here and none is ever added or removed later, so
        # a cross-thread `dict(...)` copy can never observe a resize
        # in progress. Mutation sites:
        #   * _stats_events (per-result verdict counts): incremented
        #     inside _record()'s / _append_bounded_locked()'s existing
        #     _buffer_lock critical sections — _record is the one
        #     counter seam that is exercised off the event-loop thread
        #     (tests hammer it cross-thread), and it already holds the
        #     lock;
        #   * _stats (scalar counters): incremented only on the
        #     proxy's own event-loop thread (handshake parse, uid
        #     lookup, relay, tunnel close), where the single loop
        #     serialises every read-modify-write — no lock needed and
        #     none taken, so the hot path pays nothing;
        #   * _peak_tunnels: updated inside the existing _active_lock
        #     critical section, beside the _active_tunnels increment
        #     it tracks.
        # Readers (snapshot(), the heartbeat, stop()'s summary) take
        # GIL-atomic per-key reads; a reader racing a loop-thread
        # increment sees a value at most one event stale, never torn.
        self._started_at: float = time.monotonic()
        self._peak_tunnels: int = 0
        # Record-time verdict counts, one bucket per known result
        # string plus a pre-declared "other" fallback (never add keys
        # at runtime — see the fixed-key contract above).
        self._stats_events: dict[str, int] = {
            r: 0 for r in sorted(_PROXY_EVENT_RESULTS)}
        self._stats_events["other"] = 0
        self._stats: dict[str, int] = {
            # Handshake parse outcomes: well-formed CONNECT request
            # lines vs request lines whose method is not CONNECT
            # (malformed-but-CONNECT lines are neither — they show up
            # as bad_request in _stats_events). The classification is
            # computed by the confined parser worker and rides the
            # verdict's census field (see _request_head.CENSUS_*):
            # this process never splits the hostile bytes itself.
            # Requests the jail could not classify stay uncounted —
            # parser_unavailable refusals (nothing parsed the bytes)
            # and worker-crash refusals (census defaults to neither).
            "requests_connect": 0,
            "requests_non_connect": 0,
            # Established tunnels that reached close, and the subset
            # severed by the progress-aware total cap.
            "tunnels_closed": 0,
            "tunnels_timed_out": 0,
            # Bytes relayed per direction, folded once per tunnel at
            # close from the tunnel's own counters (never per chunk).
            "bytes_c2u": 0,
            "bytes_u2c": 0,
            # Relay termination contract: EOFs propagated as
            # write_eof() vs full pair teardowns (reset, failed
            # half-close, dead destination).
            "relay_eof_propagated": 0,
            "relay_pair_teardowns": 0,
            # Peer-uid resolution outcomes (see _lookup_peer_uid):
            # inline netlink answer / inline None verdict (final, no
            # scan owed) / executor scan hit and miss (miss-path and
            # latch-path alike) / lookups routed straight to the
            # executor because netlink was latched off or unsupported
            # at entry / CONNECTs refused fail-closed because the uid
            # never resolved (see _handle_client).
            "uid_netlink_hit": 0,
            "uid_inline_none": 0,
            "uid_scan_hit": 0,
            "uid_scan_miss": 0,
            "uid_latch_fallback": 0,
            "uid_unresolvable_failclosed": 0,
            # Executor-scan permit contention: lookups that arrived
            # while every _PEER_SCAN_MAX_CONCURRENCY permit was held
            # (they queued), current holders, and the peak holders
            # ever observed.
            "scan_permits_deferred": 0,
            "scan_concurrency_cur": 0,
            "scan_concurrency_peak": 0,
        }
        # Heartbeat change token (monotonic totals at the last emitted
        # line); (0, 0) so an idle proxy never emits. Written by
        # _log_stats_line from its two callers — the heartbeat task
        # (loop thread) and stop()'s one-shot summary (arbitrary
        # caller thread). Those callers are NOT mutually serialised:
        # the write is a single reference swap of an immutable tuple,
        # so a stop() racing an in-flight heartbeat can at worst
        # duplicate one aggregate line — never tear the token or
        # corrupt a counter.
        self._stats_last_beat: "tuple[int, int]" = (0, 0)
        self._summary_emitted = False
        self._heartbeat_task: "asyncio.Task | None" = None

        # Synchronise startup: the thread runs the asyncio loop and signals
        # `_ready` once the server is bound and port is known. The calling
        # thread blocks on _ready before returning from __init__, so
        # callers see a fully-ready proxy or an exception.
        self._ready = threading.Event()
        self._start_error: BaseException | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self._unix_servers: dict = {}
        self._unix_lock = threading.Lock()
        self._unix_tasks: set = set()
        self._client_tasks: set = set()
        self._stopping = False
        self._shutdown_task: "asyncio.Task | None" = None
        self._loop_exiting = False
        self._shutdown_complete = False
        self._client_writers: set = set()
        self._upstream_writers: set = set()
        self._startup_cancelled = threading.Event()
        self._startup_task: "asyncio.Task[asyncio.Server] | None" = None

        # Request-line parsing is delegated to the confined parser
        # worker — this process never interprets raw CONNECT
        # request-line bytes (see parser_jail.py for the trust model).
        # Eager, BEFORE the listener thread starts: if the worker
        # cannot be spawned and confined, this raises and no proxy
        # comes up at all (fail-closed — there is no inline-parse
        # fallback anywhere in this module).
        self._parser_jail: parser_jail.ParserJail = parser_jail.get_parser_jail()

        self._thread = threading.Thread(
            target=self._run_loop,
            name="raptor-egress-proxy",
            daemon=True,
        )
        try:
            self._thread.start()
            # Bound the readiness wait. Pre-fix `self._ready.wait()` was
            # unbounded — if the proxy thread crashed before reaching the
            # `self._ready.set()` call AND before assigning to
            # `_start_error` (race window between thread start and the
            # first listening-socket bind), the caller would block forever
            # holding the singleton lock that wraps `EgressProxy.start()`.
            # Every subsequent sandbox acquire would then block waiting
            # for the same lock — operator saw "everything hung after
            # /scan started". 30s is well above any realistic
            # asyncio-loop-startup latency on a busy host (sub-second in
            # practice).
            if not self._ready.wait(timeout=_PROXY_CONNECT_TIMEOUT_S):
                # Defensive: stop the thread so we don't leak a zombie
                # background loop trying forever to bind. Pre-fix the
                # raise just abandoned ``self._thread`` (daemon, so it
                # died with the process — but every retry stacked another
                # daemon thread on top, multiplying the bind churn).
                # Use the actual timeout constant in the message so an
                # operator bumping ``_PROXY_CONNECT_TIMEOUT_S`` sees a
                # consistent error rather than the hardcoded "30s" lie.
                msg = (
                    f"egress proxy did not become ready within "
                    f"{_PROXY_CONNECT_TIMEOUT_S:.0f}s "
                    f"(thread may have crashed before signalling)"
                )
                raise RuntimeError(msg)
            if self._start_error is not None:
                # Same cleanup: if the thread came up far enough to set
                # ``_start_error`` but not ``_ready``, stop it before
                # propagating so a future retry from the same process
                # doesn't see an orphan thread holding the listening
                # socket.
                msg = f"egress proxy failed to start: {self._start_error}"
                raise RuntimeError(msg) from self._start_error
        except BaseException:
            self._stop_thread_best_effort()
            raise

    # ----- public API -----

    def add_hosts(self, hosts: Iterable[str]) -> None:
        """Extend the allowlist. Idempotent. Thread-safe."""
        with self._hosts_lock:
            new = {h.lower() for h in hosts}
            self._allowed_hosts.update(new)
            with contextlib.suppress(OSError, ValueError):
                _warn_doh_hosts(new)

    def update_idle_timeout(self, seconds: float) -> None:
        """Raise the idle timeout if *seconds* exceeds the current value.

        Max semantics: callers can widen the window but never shrink it,
        so a late caller (e.g. LLM egress needing 1800s for thinking
        models) doesn't regress the timeout for earlier callers.
        """
        seconds = _positive_proxy_timeout(seconds, "idle_timeout")
        with self._idle_timeout_lock:
            if seconds > self._idle_timeout:
                prev = self._idle_timeout
                self._idle_timeout = seconds
                with contextlib.suppress(OSError, ValueError):
                    logger.info(
                        "egress proxy: idle timeout raised %.0fs → %.0fs",
                        prev, seconds,
                    )

    def acquire_audit_log_only(self) -> None:
        """Increment the audit-mode reference count and ensure
        audit-log mode is engaged on the hostname gate.

        LEGACY SCOPE: after lane scoping, this global flag decides
        only un-laned connections (the shared main listener).
        Sandbox contexts use set_lane_audit on their own transport
        instead; production code has no callers of this API.

        Ref-counted to prevent concurrent mixed-profile sandboxes
        from racing on the singleton: when an audit-mode sandbox
        enters via use_egress_proxy=True, it acquires; on exit it
        releases. The gate is in audit-log mode iff at least one
        audit-mode sandbox is active. A concurrent NON-audit sandbox
        does NOT release the count (it never acquired in the first
        place), so its CONNECTs stay properly enforced.

        Without ref-counting, a non-ref-counted setter on the
        singleton (the design that pre-dated this acquire/release
        API) would have allowed a sibling non-audit sandbox to
        unset audit mode while an audit-mode peer was still active
        — weakening the gate's enforcement under concurrent
        mixed-profile usage. And vice-versa: an audit-mode set
        would have allowed a non-audit peer's CONNECTs to non-
        allowlisted hosts to slip through.

        Gate 2 (resolved-IP block) is unaffected — it's the proxy's
        DNS-rebinding defense and stays enforcing in every mode.
        """
        with self._audit_lock:
            self._audit_count += 1
            self._audit_log_only = (self._audit_count > 0)
            # Log the first acquisition (security-property change
            # visibility — matches the disable_from_cli WARNING style).
            if self._audit_count == 1:
                logger.warning(
                    "egress proxy: hostname gate switched to "
                    "AUDIT-LOG mode (CONNECT to non-allowlisted "
                    "hosts will be ALLOWED and logged, not denied). "
                    "Engaged by `--audit` flag."
                )

    def release_audit_log_only(self) -> None:
        """Decrement the audit-mode reference count. When it reaches
        zero, the hostname gate returns to enforcing mode.

        Idempotent at zero — extra release()s are silently clamped
        (defensive: an exception path that runs cleanup twice
        shouldn't push the count negative). Logs the transition only
        when count was actually decremented from 1 to 0; idempotent
        zero-releases don't log so an over-eager cleanup path doesn't
        spam the operator with misleading "returned to enforcing"
        messages when nothing actually changed.
        """
        with self._audit_lock:
            transitioned_to_zero = False
            if self._audit_count > 0:
                self._audit_count -= 1
                transitioned_to_zero = (self._audit_count == 0)
            self._audit_log_only = (self._audit_count > 0)
            if transitioned_to_zero:
                logger.info(
                    "egress proxy: hostname gate returned to "
                    "ENFORCING mode (no audit-mode sandbox active)"
                )

    def bind_unix(self, path: str, *, label: str = "sandbox",
                  allowed_hosts: "Iterable[str] | None" = None,
                  allowed_ports: "Iterable[int] | None" = None) -> None:
        """Start an additional asyncio Unix socket server at *path*.

        Reuses ``_handle_client`` — the CONNECT protocol is transport-
        agnostic (StreamReader/StreamWriter work identically over TCP
        and Unix sockets). Multiple Unix sockets can be active at once
        (one per concurrent netns-enforced sandbox).

        Thread-safe: schedules server creation on the proxy's event
        loop and blocks until it is ready.
        """
        path = os.fsdecode(os.fspath(path))
        self._bind_lane(_LaneBinding(
            _Lane(label=label,
                  allowed_hosts=_normalise_lane_hosts(allowed_hosts),
                  allowed_ports=_normalise_lane_ports(allowed_ports)), path=path))

    def bind_tcp_lane(self, *, label: str = "sandbox",
                      allowed_hosts: "Iterable[str] | None" = None,
                      allowed_ports: "Iterable[int] | None" = None) -> int:
        """Start a dedicated loopback listener with its own lane.

        For sandbox tiers that cannot use a unix socket (Landlock-TCP
        children pinned by ``allowed_tcp_ports``, macOS seatbelt
        children pinned by SBPL): a per-context port gives their
        connections the same attribution the netns tier gets from its
        per-context unix socket — and pins the children AWAY from the
        shared main listener that in-process consumers ride.

        Returns the kernel-assigned port. Raises RuntimeError if the
        event loop is not running or the bind fails; callers treat
        that as "no lane" and fail CLOSED (audit leniency unavailable,
        enforcement intact).
        """
        binding = _LaneBinding(_Lane(
            label=label, allowed_hosts=_normalise_lane_hosts(allowed_hosts),
            allowed_ports=_normalise_lane_ports(allowed_ports)))
        self._bind_lane(binding)
        assert binding.port is not None
        return binding.port

    def _bind_lane(self, binding: _LaneBinding) -> None:
        loop = self._loop
        if self._stopping or loop is None or not loop.is_running():
            raise RuntimeError("proxy event loop is stopping or not running")
        if threading.current_thread() is self._thread:
            raise RuntimeError("blocking lane bind cannot run on the proxy loop")
        # Reserve the Unix name before submitting work. A concurrent bind
        # cannot replace either an active listener or a pending activation.
        with self._lanes_lock:
            if binding.path is not None:
                with self._unix_lock:
                    exists = binding.path in self._unix_servers
                if exists or any(b.path == binding.path for b in self._lane_bindings):
                    raise RuntimeError("proxy Unix lane path is already owned")
            self._lane_bindings.add(binding)
        try:
            future = _submit_to_loop(self._activate_lane(binding), loop)
        except BaseException:
            with self._lanes_lock:
                self._lane_bindings.discard(binding)
            raise
        try:
            future.result(timeout=_PROXY_CONNECT_TIMEOUT_S)
        except BaseException:
            # Publication and abandonment share one lock. Even a bind that
            # completed just before result() timed out must be rolled back.
            with self._lanes_lock:
                binding.abandoned = True
            future.cancel()
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self._rollback_lane, binding)
            raise
        with contextlib.suppress(OSError, ValueError):
            logger.debug("egress proxy: lane %r bound (%s)", binding.lane.label,
                         binding.path if binding.path is not None else binding.port)

    async def _activate_lane(self, binding: _LaneBinding) -> None:
        # run_coroutine_threadsafe may have a cancelled destination future.
        # Retrieve the owned task's result even when no caller can receive it.
        def finished(task):
            if not task.cancelled():
                task.exception()
        task = asyncio.current_task()
        assert task is not None
        task.add_done_callback(finished)
        committed = False
        binding.creating = True
        try:
            if binding.abandoned or self._stopping:
                raise RuntimeError("proxy stopped before listener creation")
            handler = lambda r, w: self._track_client(r, w, lane=binding.lane)
            if binding.path is not None:
                # Bind without asyncio's implicit unlink of an existing name.
                # Set permissions BEFORE listening, without changing the
                # process-wide umask across an asynchronous operation.
                sock = binding.raw_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.setblocking(False)
                sock.bind(binding.path)
                st = os.lstat(binding.path)
                binding.inode = (st.st_dev, st.st_ino)
                os.chmod(binding.path, 0o600)
                kwargs: _UnixServerOptions = (
                    {"cleanup_socket": False} if sys.version_info >= (3, 13) else {})
                binding.server = await asyncio.start_unix_server(
                    handler, sock=sock, start_serving=False, **kwargs)
            else:
                binding.server = await asyncio.start_server(
                    handler, host="127.0.0.1", port=0, start_serving=False)
            if binding.abandoned or self._stopping:
                raise RuntimeError("proxy stopped during listener creation")
            if binding.path is None:
                binding.port = binding.server.sockets[0].getsockname()[1]
            await binding.server.start_serving()
            with self._lanes_lock:
                if binding.abandoned or self._stopping:
                    raise RuntimeError("proxy stopped during listener creation")
                if binding.path is None:
                    assert binding.port is not None
                    self._tcp_lanes[binding.port] = binding.lane
                    self._tcp_lane_servers[binding.port] = binding.server
                else:
                    with self._unix_lock:
                        self._unix_servers[binding.path] = binding.server
                    self._unix_lanes[binding.path] = binding.lane
                committed = True
        finally:
            binding.creating = False
            if not committed:
                self._rollback_lane(binding)

    def _rollback_lane(self, binding: _LaneBinding) -> None:
        # Called only on the owning loop (or after it has closed). Keep the
        # handle and reservation if close/unlink fails so shutdown can retry.
        if binding.creating:
            # The factory may already own the prebound socket while its
            # result is suspended. Let activation's finally retire it; do
            # not close the socket underneath that server's ownership.
            return
        try:
            self._retire_lane(binding)
        except (OSError, RuntimeError):
            with contextlib.suppress(OSError, ValueError):
                logger.warning("egress proxy: listener cleanup retained for retry")

    def _retire_lane(self, binding: _LaneBinding) -> None:
        if binding.retired:
            return
        if binding.server is not None:
            binding.server.close()
        if binding.raw_socket is not None:
            binding.raw_socket.close()
        binding.unlink()
        with self._lanes_lock:
            if binding.path is None:
                port = binding.port
                if port is not None and self._tcp_lane_servers.get(port) is binding.server:
                    self._tcp_lane_servers.pop(port, None)
                    self._tcp_lanes.pop(port, None)
            else:
                with self._unix_lock:
                    if self._unix_servers.get(binding.path) is binding.server:
                        self._unix_servers.pop(binding.path, None)
                        self._unix_lanes.pop(binding.path, None)
            binding.retired = True
            self._lane_bindings.discard(binding)

    def _close_lane(self, key: str | int) -> None:
        # Leave registries intact until the owning loop confirms close.
        def close() -> None:
            with self._lanes_lock:
                bindings = [b for b in self._lane_bindings
                            if (b.path == key if isinstance(key, str)
                                else b.path is None and b.port == key)]
                for binding in bindings:
                    binding.abandoned = True
            for binding in bindings:
                if not binding.creating:
                    self._retire_lane(binding)

        loop = self._loop
        if loop is None:
            return
        if loop.is_closed() or threading.current_thread() is self._thread:
            with contextlib.suppress(RuntimeError, OSError):
                close()
        elif loop.is_running():
            async def on_loop():
                close()
            with contextlib.suppress(RuntimeError, TimeoutError, OSError):
                future = _submit_to_loop(on_loop(), loop)
                future.result(timeout=2.0)

    def close_tcp_lane(self, port: int) -> None:
        """Stop accepting on a TCP lane; retain ownership until closed.

        Idempotent. Existing tunnels retain their captured lane and continue
        relaying. Failed or delayed closes remain available for retry/stop.
        """
        self._close_lane(port)

    def set_lane_audit(self, key: "str | int", value: bool) -> bool:
        """Set the audit-log-only bit on one lane.

        *key* is the unix socket path (netns tier) or the TCP lane
        port. Returns False when no such lane exists, or when leniency
        is asked of a lane that must always enforce — callers MUST
        treat False as "leniency unavailable" and stay enforcing,
        never fall back to the global flag.
        """
        with self._lanes_lock:
            lane = (self._unix_lanes.get(key) if isinstance(key, str)
                    else self._tcp_lanes.get(key))
        if lane is None:
            return False
        with self._audit_lock:
            if value and lane.always_enforce:
                return False
            lane.audit_log_only = value
        if value:
            logger.warning(
                "egress proxy: lane %r switched to AUDIT-LOG mode "
                "(this sandbox's CONNECTs to non-allowlisted hosts "
                "will be ALLOWED and logged; other lanes and the "
                "main listener stay ENFORCING).", lane.label,
            )
        return True

    def enforce_unix_lane(self, path: str) -> bool:
        """Make one live unix lane refuse unlisted hosts for good.

        Used for a child launched beside live keys: audit mode's log-and-allow
        leniency would let it reach any public host. Returns False when this
        proxy does not own a live lane at *path*.
        """
        with self._lanes_lock:
            lane = self._unix_lanes.get(path)
        if lane is None or self._stopping or not self.is_alive():
            return False
        with self._audit_lock:
            lenient, lane.audit_log_only = lane.audit_log_only, False
            lane.always_enforce = True
        if lenient:
            logger.warning(
                "egress proxy: lane %r returned to ENFORCING, because keys "
                "are live: hosts outside its allowlist are now denied and "
                "recorded.", lane.label)
        return True

    def add_lane_peer_root(self, key: "str | int", pid: int) -> bool:
        """Authorise *pid*'s process tree to connect to lane *key*'s
        unix socket for the duration of a run.

        Called by the spawn layer right after forking the sandbox
        setup child. Returns False when no such lane exists OR when
        *key* names a TCP lane (callers treat False as "gate stays
        closed", mirroring set_lane_audit).

        UNIX lanes only, by honest refusal: the peer-root ancestry
        gate is enforced with SO_PEERCRED at the unix-lane accept
        path; TCP lanes have no equivalent enforcement point (their
        controls are the same-UID loopback gate and the
        Landlock/SBPL port pin), so accepting a TCP-lane
        registration and returning True sold a cross-context-refusal
        property nothing delivered — silently dead policy.
        """
        if not isinstance(key, str):
            return False
        with self._lanes_lock:
            lane = self._unix_lanes.get(key)
            if lane is None:
                return False
            lane.allowed_peer_roots.add(int(pid))
        return True

    def discard_lane_peer_root(self, key: "str | int", pid: int) -> None:
        """Withdraw a per-run peer-root authorisation. Idempotent (a
        TCP-lane key was never registrable — nothing to discard)."""
        if not isinstance(key, str):
            return
        with self._lanes_lock:
            lane = self._unix_lanes.get(key)
            if lane is not None:
                lane.allowed_peer_roots.discard(int(pid))

    def unbind_unix(self, path: str) -> None:
        """Stop the Unix socket server at *path* and unlink the file.

        Thread-safe. Idempotent — no-op if *path* was never bound or
        was already unbound.
        """
        self._close_lane(os.fsdecode(os.fspath(path)))

    async def _handle_unix_client(
        self, reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        lane: "_Lane | None" = None,
    ) -> None:
        """Wrapper for Unix socket connections.

        Delegates to ``_handle_client``. The only difference: Unix
        socket peers have no IP address, so the loopback-only peer
        check in ``_handle_client`` sees ``peername=None`` — we
        override the extra-info so it reports ``("unix", 0)`` instead
        of failing the non-loopback rejection.
        """
        # Peer-credential gate — the unix-lane analogue of the
        # loopback-TCP peer-uid check. The socket file's 0700 mode is
        # necessary but not sufficient: every sandbox child runs as
        # the SAME uid, so a sibling sandbox (or any same-uid host
        # process) that can reach the inode would have its CONNECTs
        # judged against THIS lane's allowlist and audit bit — a
        # cross-context confused deputy. SO_PEERCRED is authoritative
        # on Linux (credentials captured at connect(2) time): require
        # our own uid AND a pid that is either the proxy's own process
        # (in-process consumers) or inside a process tree the spawn
        # layer registered for this lane's current run. Fail-closed —
        # undeterminable credentials or an unregistered tree get the
        # connection dropped without a protocol response.
        _sock = writer.get_extra_info("socket")
        _is_af_unix = (
            _sock is not None
            and getattr(_sock, "family", None) == socket.AF_UNIX
        )
        if lane is not None and _is_af_unix and sys.platform == "linux":
            _cred = _unix_peer_credentials(_sock)
            _denied = None
            if _cred is None:
                _denied = "peer credentials undeterminable"
            else:
                _pid, _uid = _cred
                if _uid != os.geteuid():
                    _denied = f"peer uid {_uid} != proxy uid {os.geteuid()}"
                elif _pid != os.getpid():
                    with self._lanes_lock:
                        _roots = set(lane.allowed_peer_roots)
                    if not _peer_pid_in_trees(_pid, _roots):
                        _denied = (
                            f"peer pid {_pid} is outside this lane's "
                            f"registered sandbox process trees "
                            f"({sorted(_roots) or 'none registered'})"
                        )
            if _denied:
                logger.warning(
                    "egress proxy: rejecting unix-lane peer on lane "
                    "%r — %s (cross-context lane use is refused)",
                    lane.label, _denied,
                )
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
                return
        task = asyncio.current_task()
        if task is not None:
            self._unix_tasks.add(task)
        try:
            await self._handle_client(reader, writer, lane=lane)
        finally:
            if task is not None:
                self._unix_tasks.discard(task)

    def is_host_allowed(self, host: str) -> bool:
        """Check if a host is in the allowlist (case-insensitive).

        Entries with a leading ``*.`` are suffix patterns for
        region-sharded registry CDNs (the only current producer is
        the curated OCI registry-family table via
        ``KNOWN_CDN_SUFFIX_PATTERNS`` — repo-derived host values are
        grammar-validated and cannot carry ``*``). Matching is
        label-boundary safe: ``*.data.mcr.microsoft.com`` admits
        ``centralus.data.mcr.microsoft.com`` but neither the bare
        suffix host nor ``evildata.mcr.microsoft.com``.
        """
        with self._hosts_lock:
            return _host_matches_allowlist(
                host.lower(), self._allowed_hosts,
            )

    def _is_host_exactly_allowlisted(self, host: str,
                                     lane: "_Lane | None" = None) -> bool:
        """True when the operator pinned this exact host — in the
        process-global allowlist AND (when the gating lane carries its
        own allowlist) in the lane's set — rather than admitting it
        through a ``*.`` wildcard entry. Gates the upstream-path
        local-DNS-failure fail-open: an exact entry is a deliberate
        operator pin, a wildcard match is an attacker-chosen subdomain.
        """
        h = host.lower()
        with self._hosts_lock:
            if h not in self._allowed_hosts:
                return False
        return (lane is None or lane.allowed_hosts is None
                or h in lane.allowed_hosts)

    def register_sandbox(self, caller_label: str | None = None,
                         lane_key: "str | int | None" = None,
                         host_recon_threshold: int | None = None) -> int:
        """Register an active sandbox and receive a token.

        While registered, tunnel events the proxy records are fanned
        into this sandbox's private event list. `caller_label`
        (if provided) is stamped onto each event as `event["caller"]`
        so post-mortem filtering can separate, e.g., claude-sub-agent
        traffic from codeql-pack-download even when they share the
        proxy singleton.

        ``lane_key`` scopes the buffer to ONE lane (the unix socket
        path or TCP lane port the caller's sandbox transport rides):
        only events attributed to that lane land in this buffer, so
        concurrent runs no longer see each other's would-deny records.
        With ``lane_key=None`` (default) the buffer is run-global and
        receives every event — the pre-lane behaviour, and the home
        for events that carry no lane attribution (main-listener
        traffic): un-laned events are never dropped from the global
        view, and never leak into lane-scoped views. Handler errors
        and capacity refusals are lane-attributed whenever the
        accepting transport was a lane, so a run's own mid-tunnel
        handler crashes land in its scoped buffer too.

        Fail-open on lookup miss BY DESIGN for the audit trail: a
        ``lane_key`` that matches no live lane degrades to the
        run-global subscription (over-capture, never under-capture) —
        the caller keeps a complete event view rather than a silently
        empty one.

        `host_recon_threshold` (optional): a per-profile override for
        the live host-recon escalation threshold (see
        DEFAULT_HOST_RECON_THRESHOLD). Scoped to this registration's
        recon bucket (the resolved lane, or the run-global bucket for
        lane-less registrations) and min-combined within it: a
        registration passing a looser threshold never weakens an
        already-tighter sibling ON THE SAME bucket — mirrors
        update_idle_timeout's max-semantics, inverted because tighter
        is the more-sensitive direction here. Different lanes keep
        fully independent thresholds, so a debug-profile sandbox never
        loosens (or tightens) a concurrent full-profile run's recon
        sensitivity.

        Must be paired with `unregister_sandbox(token)` — typically via
        try/finally around the sandboxed subprocess invocation. The
        token is opaque; callers must not inspect it.
        """
        lane_sub = None
        if lane_key is not None:
            with self._lanes_lock:
                lane = (self._unix_lanes.get(lane_key)
                        if isinstance(lane_key, str)
                        else self._tcp_lanes.get(lane_key))
            if lane is not None:
                lane_sub = lane.lane_id
            else:
                logger.warning(
                    "egress proxy: register_sandbox lane_key %r matches "
                    "no live lane — buffer degrades to the run-global "
                    "view (over-capture, never dropped).", lane_key,
                )
        with self._buffer_lock:
            self._next_token += 1
            token = self._next_token
            self._sandbox_buffers[token] = []
            if self._parser_jail.landlocked is False:
                # Degraded-floor audit marker: the parser worker runs
                # WITHOUT Landlock confinement (kernel lacks Landlock).
                # One marker per registration so every run's audit
                # trail states its floor. Appended directly (not via
                # _record): the marker is registration-scoped, not a
                # tunnel event, and _record's lane fan-out would not
                # deliver a lane_id=None marker to lane-subscribed
                # buffers — exactly the registrations that must see it.
                self._sandbox_buffers[token].append({
                    "proxy_seq": next(self._event_seq),
                    "t": time.monotonic(),
                    "host": None, "port": None,
                    "result": "parser_jail_degraded",
                    "reason": (
                        "request-line parser worker is running "
                        "without Landlock confinement (kernel lacks "
                        "Landlock) — degraded floor: rlimits, fd "
                        "hygiene, sanitised environment, and process "
                        "isolation only"),
                    "resolved_ip": None,
                    "lane": None, "lane_id": None,
                    "bytes_c2u": 0, "bytes_u2c": 0, "duration": 0.0,
                })
                # Marker events bypass _record (appended directly, one
                # per degraded registration) — fold them into the
                # per-result event census here, under the same
                # _buffer_lock, exactly like the buffer_overflow
                # marker in _append_bounded_locked.
                self._stats_events["parser_jail_degraded"] += 1
            self._sandbox_labels[token] = caller_label
            self._sandbox_lane_subs[token] = lane_sub
            self._sandbox_buffers_snapshot = tuple(
                (tok, buf, self._sandbox_lane_subs[tok])
                for tok, buf in self._sandbox_buffers.items()
            )
            state = self._live_recon.get(lane_sub)
            if state is None:
                state = {"hosts": set(), "escalated": False,
                         "threshold": DEFAULT_HOST_RECON_THRESHOLD,
                         "resolved_ips": set(),
                         "resolved_ip_cap_announced": False,
                         "refs": 0}
                self._live_recon[lane_sub] = state
            state["refs"] += 1
            if host_recon_threshold is not None:
                state["threshold"] = min(state["threshold"],
                                         host_recon_threshold)
            return token

    def unregister_sandbox(self, token: int) -> list[dict]:
        """Stop forwarding events to this sandbox and return its buffer.

        The returned list is a fresh copy of each event with the
        caller_label stamped onto it (if set at registration). Copying
        happens HERE rather than at record-time because some event
        fields (bytes_c2u, bytes_u2c, duration) are mutated in place
        after the tunnel CONNECT is first recorded — keeping a
        reference in the buffer and copying at unregister means the
        caller sees the final stats, not the at-open snapshot. The
        returned dicts are caller-owned; further mutation by the proxy
        (another tunnel under a different sandbox) is invisible.

        Idempotent on an unknown token — returns [] so callers in
        finally blocks can always call this without a try/except.
        """
        with self._buffer_lock:
            if token in self._sandbox_buffers:
                # Tear down this registration's recon bucket when the
                # last registration sharing it leaves — per-context
                # distinct-host counts must not survive into the next
                # run on the same proxy singleton. Guarded by buffer
                # membership so the idempotent-unknown-token path
                # never decrements a live bucket.
                lane_sub = self._sandbox_lane_subs.get(token)
                state = self._live_recon.get(lane_sub)
                if state is not None:
                    state["refs"] -= 1
                    if state["refs"] <= 0:
                        del self._live_recon[lane_sub]
            events = self._sandbox_buffers.pop(token, [])
            label = self._sandbox_labels.pop(token, None)
            self._sandbox_lane_subs.pop(token, None)
            self._sandbox_buffer_overflow.pop(token, None)
            self._sandbox_buffers_snapshot = tuple(
                (tok, buf, self._sandbox_lane_subs[tok])
                for tok, buf in self._sandbox_buffers.items()
            )
            # Pre-fix the copy `[{**e, "caller": label} for e in events]`
            # happened OUTSIDE the lock. Per the docstring some event
            # fields (bytes_c2u, bytes_u2c, duration) are mutated in
            # place after the at-open record. If the recorder thread
            # mid-mutated a dict during the spread (`{**e}` reads
            # keys/values one at a time, not atomically), the copied
            # dict captured a half-updated state — bytes_c2u updated
            # but bytes_u2c stale, or duration updated but the bytes
            # counters not yet. Operators reading the audit trail saw
            # nonsensical inconsistencies they had to filter out.
            #
            # Move the copy inside the lock. The one post-record
            # mutate path — the close-time counters/duration update in
            # `_serve_tunnel`'s finally — goes through
            # `_finalize_tunnel_event`, which also takes
            # `_buffer_lock`, so the spread happens with the mutator
            # serialised out. (`_record` appends under this lock too,
            # so an event either lands before this pop+copy — and is
            # returned — or not at all; it can no longer land on the
            # orphaned post-pop list and vanish.)
            # Cost: a few extra microseconds per event in unregister;
            # benefit: consistent snapshots in the audit trail.
            if label is not None:
                return [{**e, "caller": label} for e in events]
            return [dict(e) for e in events]

    def _finalize_tunnel_event(self, event: dict, **fields) -> None:
        """Apply the close-time in-place update (byte counters,
        duration, outcome) to an already-recorded event.

        MUST hold ``_buffer_lock``: ``unregister_sandbox`` copies the
        buffered events under that lock precisely so a concurrent
        mutation can't be observed half-applied (bytes_c2u updated,
        duration stale). This runs once per tunnel CLOSE — not the
        hot path — so the lock cost is irrelevant; without it the
        torn-snapshot race the unregister comment describes is back.
        """
        with self._buffer_lock:
            event.update(**fields)

    def _record(self, event: dict) -> None:
        """Fan a tunnel event into the subscribed sandbox buffers.

        Fan-out rule (design doc D3 — lane-scoped buffers):

          - run-global buffers (registered with ``lane_key=None``)
            receive EVERY event — the pre-lane behaviour;
          - lane-subscribed buffers receive only events whose
            ``lane_id`` matches their subscription, so concurrent
            runs' events segregate;
          - an event with no lane attribution (``lane_id`` absent or
            None: main-listener traffic, including main-listener
            handler errors and capacity refusals) goes to the
            run-global buffers only — never dropped from the global
            view, never leaked into another run's lane view. Handler
            errors and capacity refusals on a LANED transport carry
            that lane's attribution and reach its scoped buffers.

        Each buffer holds a REFERENCE to the same event dict, NOT a
        copy. That's deliberate: the tunnel handler records at CONNECT
        open (so short tunnels completing around subprocess-end still
        appear) and then updates bytes_c2u / bytes_u2c / duration in
        place when the tunnel closes. A record-time copy would freeze
        the event with bytes==0 / duration==initial. Copying is
        deferred to `unregister_sandbox` where we can do it once per
        caller with the caller_label stamp.

        No-op when no sandbox is registered (rare — means the proxy is
        processing a CONNECT that happened outside any register /
        unregister window, e.g. during proxy shutdown).

        Serialised on ``_buffer_lock``: ``unregister_sandbox`` pops
        the buffer and takes its defensive copy under that lock, so
        appending under the same lock means an event either lands
        BEFORE the pop (delivered in the returned copy) or the
        recorder observes the post-unregister snapshot (the buffer is
        gone; nothing to deliver). The previous lock-free snapshot
        read left a window where a recorder holding the pre-pop
        snapshot appended AFTER the copy — the sandbox's final audit
        event (e.g. a denied CONNECT racing context exit) landed on
        the orphaned list and silently vanished from the persisted
        evidence. _record runs once per CONNECT (never per relayed
        byte), so this is a cold path and the lock cost is noise;
        the snapshot tuple is still maintained by register/unregister
        for cheap introspection, but the fan-out no longer trusts it
        outside the lock.
        """
        lane_id = event.get("lane_id")
        # Identity stamp (see __init__): every recorded event carries
        # a unique seq; the same dict fanned into several buffers
        # keeps the one seq through the unregister copies.
        event.setdefault("proxy_seq", next(self._event_seq))
        with self._buffer_lock:
            # Verdict counter fold (see the fixed-key contract in
            # __init__). Inside the existing critical section because
            # _record is the one counter seam callers may drive off
            # the event-loop thread; the "other" bucket is
            # pre-declared, so no key is ever added here.
            result = event.get("result")
            self._stats_events[
                result if result in self._stats_events else "other"] += 1
            for tok, buf, sub in self._sandbox_buffers_snapshot:
                if sub is None or (lane_id is not None and sub == lane_id):
                    self._append_bounded_locked(tok, buf, event)
            shared = any(sub is None for _tok, _buf, sub in self._sandbox_buffers_snapshot)
        if lane_id is None:
            own_connections.note(event, shared=shared)
        self._live_escalate(event)

    def _append_bounded_locked(self, token: int, buf: list,
                               event: dict) -> None:
        """Append one event to one registration's buffer, bounded.

        MUST hold ``_buffer_lock`` (the caller does). Below
        ``_SANDBOX_BUFFER_MAX_EVENTS`` this is a plain append. At the
        cap, the first over-cap event appends an explicit
        ``buffer_overflow`` marker record — a capped buffer is NEVER
        silent: the marker rides the normal unregister copy into
        proxy-events.jsonl and every other consumer of the event
        list. Past the cap:

          - denial-class events (``_DENIAL_EVENT_RESULTS``) are still
            buffered, up to ``_SANDBOX_BUFFER_DENIAL_RESERVE`` per
            registration, so a flood of allowed CONNECTs followed by
            a denied one cannot push the attack signal out of the
            evidence (the mirror image of the flood-masks-attack
            ordering the per-sandbox buffers already defeat);
          - everything else is counted into the marker's ``dropped``
            (and ``dropped_denials`` once the reserve is spent too)
            and not buffered.

        The marker dict is mutated in place under the lock;
        ``unregister_sandbox`` copies under the same lock, so readers
        always see consistent counters. Per-buffer state, keyed by
        registration token: the same event dict fans into several
        buffers, each of which caps independently.
        """
        overflow = self._sandbox_buffer_overflow.get(token)
        if overflow is None:
            if len(buf) < _SANDBOX_BUFFER_MAX_EVENTS:
                buf.append(event)
                return
            marker = {
                "proxy_seq": next(self._event_seq),
                "t": time.monotonic(),
                "host": None, "port": None,
                "result": "buffer_overflow",
                "reason": (
                    f"per-registration event cap "
                    f"({_SANDBOX_BUFFER_MAX_EVENTS}) reached; "
                    f"further events are trimmed and counted here "
                    f"(denial-class events keep a "
                    f"{_SANDBOX_BUFFER_DENIAL_RESERVE}-event "
                    f"reserve)"),
                "resolved_ip": None,
                "lane": None, "lane_id": None,
                "bytes_c2u": 0, "bytes_u2c": 0, "duration": 0.0,
                "cap": _SANDBOX_BUFFER_MAX_EVENTS,
                "denial_reserve": _SANDBOX_BUFFER_DENIAL_RESERVE,
                "dropped": 0,
                "dropped_denials": 0,
            }
            overflow = {"marker": marker, "denials_kept": 0}
            self._sandbox_buffer_overflow[token] = overflow
            buf.append(marker)
            # Marker events bypass _record (appended directly, once
            # per overflowed registration) — count them here, under
            # the same _buffer_lock the caller already holds.
            self._stats_events["buffer_overflow"] += 1
            logger.warning(
                "egress proxy: per-registration event buffer cap "
                "(%d) reached — further events trimmed (denials keep "
                "a %d-event reserve); buffer_overflow marker "
                "appended.",
                _SANDBOX_BUFFER_MAX_EVENTS,
                _SANDBOX_BUFFER_DENIAL_RESERVE,
            )
        marker = overflow["marker"]
        if (event.get("result") in _DENIAL_EVENT_RESULTS
                and overflow["denials_kept"]
                < _SANDBOX_BUFFER_DENIAL_RESERVE):
            overflow["denials_kept"] += 1
            buf.append(event)
            return
        marker["dropped"] += 1
        if event.get("result") in _DENIAL_EVENT_RESULTS:
            marker["dropped_denials"] += 1

    def _live_bucket_states(self, event: dict) -> list[dict]:
        """Return the active lane/global live-escalation buckets for event."""
        lane_id = event.get("lane_id")
        buckets = []
        if lane_id is not None:
            lane_state = self._live_recon.get(lane_id)
            if lane_state is not None:
                buckets.append(lane_state)
        global_state = self._live_recon.get(None)
        if global_state is not None and all(
                global_state is not state for state in buckets):
            buckets.append(global_state)
        return buckets

    def _live_escalate(self, event: dict) -> None:
        """Immediate stderr escalation for HIGH-severity proxy signals,
        ahead of the run-end sandbox-triage.json classification —
        mirrors core.sandbox.tracer._announce_escape_primitive /
        seatbelt_audit._announce_credential_path_touch. Print-only, no
        change to the CONNECT decision already made by gates 1/2 above.

        Called from `_record()` on the proxy's single event-loop
        thread, AFTER `_record` has released `_buffer_lock` — no lock
        taken for the dedup-state mutations below (stderr writes must
        not run under the buffer lock). The
        recon buckets ARE created/torn down by register/unregister on
        other threads (under `_buffer_lock`), but this path only
        `.get()`s a bucket ref and mutates its contents — GIL-atomic
        dict/set ops; the worst-case race is one host counted into a
        bucket mid-teardown, which is discarded with the bucket.
        """
        if audit_budget.live_escalation_disabled():
            return
        result = event.get("result")

        if result == "denied_resolved_ip":
            resolved_ip = event.get("resolved_ip")
            if not resolved_ip:
                return
            buckets = self._live_bucket_states(event)
            emit_banner = False
            emit_suppression = False
            if buckets:
                for state in buckets:
                    escalated = state["resolved_ips"]
                    if resolved_ip in escalated:
                        continue
                    if len(escalated) >= _LIVE_RESOLVED_IP_BANNER_CAP:
                        if not state["resolved_ip_cap_announced"]:
                            state["resolved_ip_cap_announced"] = True
                            emit_suppression = True
                        continue
                    escalated.add(resolved_ip)
                    emit_banner = True
            else:
                # Events outside a register/unregister window keep the
                # pre-lane fallback behaviour for diagnostics/tests.
                if resolved_ip in self._live_resolved_ip_escalated:
                    return
                if (len(self._live_resolved_ip_escalated)
                        >= _LIVE_RESOLVED_IP_BANNER_CAP):
                    if not self._live_resolved_ip_cap_announced:
                        self._live_resolved_ip_cap_announced = True
                        emit_suppression = True
                else:
                    self._live_resolved_ip_escalated.add(resolved_ip)
                    emit_banner = True
            if not emit_banner and not emit_suppression:
                return
            if emit_banner:
                # The hostname is attacker-controlled (the sandboxed
                # target picked it); sanitise + bound before it reaches
                # the operator's terminal. resolved_ip comes from our own
                # resolver — safe to embed as-is.
                _host = sanitise_for_terminal(str(event.get("host")))
                _stderr_write(
                    f"RAPTOR sandbox ALERT: proxy CONNECT resolved to a "
                    f"blocked IP range: {resolved_ip} (host="
                    f"'{_host}'). Consistent with an "
                    f"SSRF/DNS-rebinding/cloud-metadata probing attempt, "
                    f"not ordinary allowlist noise. See sandbox-"
                    f"triage.json at run end for full context.\n"
                )
            if emit_suppression:
                # Bound the dedup set AND the terminal spam — a DNS-
                # rebinding target can mint unlimited distinct IPs.
                _stderr_write(
                    f"RAPTOR sandbox ALERT: further blocked-"
                    f"resolved-IP alerts suppressed after "
                    f"{_LIVE_RESOLVED_IP_BANNER_CAP} distinct IPs — "
                    f"full list in proxy-events.jsonl / sandbox-"
                    f"triage.json at run end.\n"
                )
            return

        if result in ("denied_host", "would_deny_host"):
            host = event.get("host")
            if not host:
                return
            # Mirror the buffer fan-out: the event counts toward its
            # own lane's recon bucket (if one is registered) AND the
            # run-global bucket (if a lane-less registration exists) —
            # over-capture into the global view, never leakage into a
            # sibling lane's view. No registered bucket → no live
            # counting, matching the buffer semantics for events that
            # arrive outside any register/unregister window; triage
            # still sees them post-hoc via proxy-events.jsonl.
            buckets = self._live_bucket_states(event)
            for state in buckets:
                if state["escalated"]:
                    continue
                state["hosts"].add(host)
                if len(state["hosts"]) >= state["threshold"]:
                    state["escalated"] = True
                    _stderr_write(
                        f"RAPTOR sandbox ALERT: {len(state['hosts'])} "
                        f"distinct hosts denied by the egress proxy "
                        f"within one sandbox context "
                        f"(threshold={state['threshold']}) — "
                        f"consistent with a host-recon/C2-discovery "
                        f"pattern, not a single missing allowlist entry. "
                        f"See sandbox-triage.json at run end for full "
                        f"context.\n"
                    )

    async def _cached_getaddrinfo(self, host: str, port: int) -> list:
        """Resolve `host:port` with a TTL cache.

        On the proxy event-loop thread; no lock needed (asyncio is
        single-threaded and the cache dict is only touched from this
        thread). Cache miss → call `loop.getaddrinfo` and stash the
        result with `now + _DNS_CACHE_TTL` as expiry. Cache hit →
        return the stored addrinfo list directly.

        Bounded, because the key space is client-controlled (see
        _DNS_CACHE_MAX_ENTRIES): the host is lowercased in the key
        (DNS is case-insensitive — case variants of one name must not
        mint distinct entries), expired entries are swept on every
        insert (a dead entry no longer needs ITS key re-looked-up to
        disappear), and when the cache is still full after the sweep
        the oldest-expiring entries are evicted to make room.

        Errors are NOT cached — getaddrinfo failures are usually
        transient (DNS hiccup, brief network glitch) and caching
        NXDOMAIN would amplify the outage's impact for as long as the
        TTL.
        """
        key = (host.lower(), port)
        now = time.monotonic()
        cached = self._dns_cache.get(key)
        if cached is not None and cached[0] > now:
            return cached[1]
        addrinfo = await asyncio.wait_for(
            self._loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),  # type: ignore[union-attr]
            timeout=_PROXY_READ_TIMEOUT_S,
        )
        # Insert-time hygiene (single-threaded on the event loop; no
        # awaits between here and the insert, so no interleaving).
        expired = [k for k, (expires_at, _a) in self._dns_cache.items()
                   if expires_at <= now]
        for k in expired:
            del self._dns_cache[k]
        while len(self._dns_cache) >= _DNS_CACHE_MAX_ENTRIES:
            oldest = min(self._dns_cache,
                         key=lambda k: self._dns_cache[k][0])
            del self._dns_cache[oldest]
        self._dns_cache[key] = (now + _DNS_CACHE_TTL, addrinfo)
        return addrinfo

    async def _vet_upstream_target(
            self, host: str, port: int,
            exact_allowlisted: bool = False) -> tuple[str | None, str]:
        """Gate 2 (blocked-IP defense) for the upstream-proxy path.

        Returns ``(blocked_ip, vet)``: ``blocked_ip`` is the offending
        address when the CONNECT must be denied, or None when it may
        be forwarded to the upstream. ``vet`` is the telemetry honesty
        tag — ``"screened"`` when the target was actually judged
        (literal IP or every locally-resolved address vetted),
        ``"skipped_local_dns_failure"`` on the documented fail-open
        forward below, and ``"denied_unvetted_dns"`` when local
        resolution failed for a host that did not earn the fail-open
        (the caller must refuse the tunnel) — so event consumers can
        tell a vetted tunnel from one this gate never screened.
        Pre-fix the
        upstream branch forwarded every allowlist-passing CONNECT with
        NO IP vetting at all — a child on a corporate-proxy host could
        CONNECT to ``10.0.0.5:443`` or ``169.254.169.254:443`` and the
        upstream (which legitimately reaches private space) would
        happily complete the pivot that gate 2 exists to stop.

        Two cases:

        - literal-IP target: judged directly by ``_ip_is_blocked`` —
          no resolver involved, no TOCTOU, unconditional.
        - hostname target: resolved LOCALLY and every returned address
          is vetted; any blocked record denies the CONNECT
          (fail-closed on mixed public/private answers, because we
          cannot control which record the upstream dials).

        Documented residual (TOCTOU vs the upstream resolver): the
        upstream proxy resolves the hostname independently, so a DNS
        server that answers differently for the upstream (split-horizon
        or an active rebinding attack timed between our resolve and
        the upstream's) can still steer the tunnel to a private
        address from the upstream's vantage point. Closing that fully
        would require the upstream to accept pre-resolved IP CONNECTs,
        which HTTP proxies do not offer. Local resolution failure
        (NXDOMAIN/timeout) proceeds WITH a warning rather than
        denying — but ONLY for hosts the operator pinned as an EXACT
        allowlist entry (``exact_allowlisted``, computed by the caller
        against the allowlists that actually gated this tunnel): on
        locked-down corporate networks external names often resolve
        only at the upstream proxy, and failing closed there would
        break the entire upstream path. In that case the upstream
        proxy's own egress policy is the remaining control. A host
        admitted only via a WILDCARD entry (``*.corp.example``) never
        takes the fail-open: under split-horizon DNS the subdomain is
        attacker-chosen, local NXDOMAIN is the expected shape for
        internal-only names, and the corporate upstream legitimately
        reaches the private space this gate exists to screen — so the
        unresolvable wildcard tunnel is denied instead of forwarded.

        Like the direct-path gate 2, this is ENFORCING in audit mode
        too — an allowlisted target vetting to a private/loopback/
        metadata address is purely an attack signal, never a
        legitimate-workflow false positive.
        """
        try:
            ipaddress.ip_address(host)
        except ValueError:
            literal_ip = False
        else:
            literal_ip = True
        if literal_ip:
            return (host if _ip_is_blocked(host) else None), "screened"
        try:
            addrinfo = await self._cached_getaddrinfo(host, port)
        except (asyncio.TimeoutError, OSError, UnicodeError) as e:
            # OSError covers socket.gaierror plus the rarer plain-
            # OSError resolver shapes; UnicodeError is the IDNA-
            # encoding failure raised from inside getaddrinfo. All are
            # local-resolution failures; only an exact-pinned host
            # takes the documented fail-open forward below.
            if not exact_allowlisted:
                logger.warning(
                    "egress proxy: could not resolve %s locally to vet "
                    "the upstream-path CONNECT (%s) and the host is "
                    "admitted only by a wildcard allowlist entry — "
                    "denying; add the exact host to the allowlist to "
                    "permit the unvetted forward.",
                    host, e.__class__.__name__,
                )
                return None, "denied_unvetted_dns"
            logger.warning(
                "egress proxy: could not resolve %s locally to vet the "
                "upstream-path CONNECT (%s) — forwarding; the upstream "
                "proxy's own egress policy is the remaining control "
                "for this tunnel.",
                host, e.__class__.__name__,
            )
            return None, "skipped_local_dns_failure"
        for entry in (addrinfo or []):
            candidate = entry[4][0]
            if _ip_is_blocked(candidate):
                return candidate, "screened"
        return None, "screened"

    async def _open_owned_connection(self, owner, timeout, **kwargs):
        """Register a stream before timeout/cancellation can hide its result."""
        async def dial():
            reader, writer = await asyncio.open_connection(**kwargs)
            owner.adopt(writer)
            return reader, writer
        return await asyncio.wait_for(dial(), timeout=timeout)

    async def _retire_connectors(self, tasks) -> None:
        """Await bounded cancellation, including a late successful loser."""
        pending = {task for task in tasks if not task.done()}
        for _ in range(2):
            for task in pending:
                task.cancel()
            if pending:
                _, pending = await asyncio.wait(pending, timeout=1.0)
        for task in tasks:
            if task.done() and not task.cancelled():
                task.exception()

    async def _happy_eyeballs_connect(
        self, addrinfo: list, port: int, *, owner=None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
        """RFC 8305 happy-eyeballs dial across an addrinfo list.

        Returns ``(reader, writer, dialed_ip)`` for the first address
        that connects. Cancels the loser. Falls back to the original
        sequential walk if the addrinfo list has only one family
        (no race needed).

        Why this matters: the previous code did
        ``asyncio.open_connection(host=addrinfo[0][4][0], ...)`` and
        ate a 10s ``asyncio.wait_for`` per attempt. When a host's
        first record is an IPv6 address the local link can't reach,
        the entire CONNECT stalled 10s before failing. Under bursty
        npm traffic that's a wallclock catastrophe. Happy-eyeballs
        kicks off the v4 attempt 250ms after v6 starts; whichever
        wins wins, and the loser is cancelled.

        Gate-2 (resolved-IP block) is re-applied per attempt — a
        DNS-poisoned response that returns one good and one bad IP
        won't slip the bad one in via the race.
        """
        v6, v4 = _split_addrinfo_by_family(addrinfo)
        streams = _ProxyStreamOwner(self._upstream_writers)
        tasks = []
        winner = None
        handed_off = False
        gate2_error = last_error = None

        async def attempt(entry):
            family, _socktype, _proto, _, sockaddr = entry
            ip = sockaddr[0]
            if _ip_is_blocked(ip):
                raise _Gate2BlockedError(ip)
            reader, writer = await self._open_owned_connection(
                streams, _PROXY_READ_TIMEOUT_S,
                host=ip, port=port, family=family)
            return reader, writer, ip

        def result(task):
            nonlocal gate2_error, last_error
            try:
                return task.result()
            except _Gate2BlockedError as exc:
                gate2_error = exc
            except (OSError, asyncio.TimeoutError) as exc:
                last_error = exc
            return None

        async def walk(entries):
            nonlocal gate2_error, last_error
            for entry in entries:
                try:
                    return await attempt(entry)
                except _Gate2BlockedError as exc:
                    gate2_error = exc
                except (OSError, asyncio.TimeoutError) as exc:
                    last_error = exc
            if gate2_error is not None:
                raise gate2_error
            raise last_error if last_error is not None else OSError("no addresses to dial")

        try:
            if not v6 or not v4:
                winner = await walk(v6 or v4)
            else:
                v6_task = asyncio.create_task(attempt(v6[0]))
                tasks.append(v6_task)
                done, _ = await asyncio.wait(
                    {v6_task}, timeout=_HAPPY_EYEBALLS_DELAY,
                    return_when=asyncio.FIRST_COMPLETED)
                if done:
                    winner = result(v6_task)
                if winner is None:
                    tasks.append(asyncio.create_task(attempt(v4[0])))
                    pending = {task for task in tasks if not task.done()}
                    while pending and winner is None:
                        done, pending = await asyncio.wait(
                            pending, return_when=asyncio.FIRST_COMPLETED)
                        # Stable preference when both succeed in one turn;
                        # every successful result remains owned until handoff.
                        for task in tasks:
                            if task in done:
                                candidate = result(task)
                                if candidate is not None and winner is None:
                                    winner = candidate
                    if winner is None:
                        remainder = []
                        for index in range(1, max(len(v6), len(v4))):
                            if index < len(v6):
                                remainder.append(v6[index])
                            if index < len(v4):
                                remainder.append(v4[index])
                        winner = await walk(remainder)
            # Retirement is part of the transaction. Cancellation here must
            # close the provisional winner too, rather than leaking it.
            await self._retire_connectors(tasks)
            streams.transfer(winner[1], owner)
            handed_off = True
            return winner
        finally:
            try:
                if not handed_off:
                    await self._retire_connectors(tasks)
            finally:
                streams.close()

    def stop(self, *, drain_timeout: float = 5.0) -> None:
        """Stop accepting, drain all lanes, and join the loop's cleanup.

        One loop-owned shutdown task serves repeated/concurrent callers.
        Calls from the loop thread request shutdown without joining itself.
        Final task/transport retirement is also used after unexpected exit.
        A blocked loop may outlive the bounded join; it remains owned and a
        later stop can join it. No final stats are emitted before cleanup.
        """
        if (type(drain_timeout) not in (int, float) or drain_timeout < 0):
            raise ValueError("drain_timeout must be a finite nonnegative number")
        try:
            finite = math.isfinite(drain_timeout)
        except OverflowError:
            finite = False
        if not finite:
            raise ValueError("drain_timeout must be a finite nonnegative number")
        self._stopping = True
        self._startup_cancelled.set()
        loop = self._loop
        if loop is not None and not loop.is_closed():
            def request_stop() -> None:
                if self._shutdown_task is None and not self._loop_exiting:
                    self._shutdown_task = loop.create_task(
                        self._drain_and_stop(drain_timeout))
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(request_stop)
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=min(drain_timeout + 4.0, threading.TIMEOUT_MAX))
        if loop is not None and loop.is_closed():
            self._release_unix_paths()

    def _release_unix_paths(self) -> None:
        """Release explicit-stop path ownership, including after loop death."""
        with self._lanes_lock:
            bindings = [b for b in self._lane_bindings if b.path is not None]
        for binding in bindings:
            self._rollback_lane(binding)

    def _close_listeners(self) -> list:
        """Close every listener on its owning loop, retaining lane handles.

        A failed close never skips sibling servers. Unix paths retain
        the existing unbind behavior on explicit stop; unexpected loop
        exit retains handles for the caller's later explicit release.
        """
        servers = set()
        with self._lanes_lock:
            bindings = list(self._lane_bindings)
            for binding in bindings:
                binding.abandoned = True
                if binding.server is not None:
                    servers.add(binding.server)
        if self._server is not None:
            servers.add(self._server)
        with self._unix_lock:
            unix = list(self._unix_servers.items())
            servers.update(server for _, server in unix)
        with self._lanes_lock:
            servers.update(self._tcp_lane_servers.values())
        for server in servers:
            with contextlib.suppress(RuntimeError, OSError):
                server.close()
        if self._startup_cancelled.is_set():
            self._release_unix_paths()
        return list(servers)

    async def _drain_and_stop(self, timeout: float) -> None:
        try:
            self._close_listeners()
            # Server.wait_closed can include client transports on newer
            # Python versions, and the main server says nothing about
            # lane clients. Wait on the actual owned handlers instead.
            handlers = {task for task in self._client_tasks | self._unix_tasks
                        if not task.done()}
            if handlers and timeout:
                await asyncio.wait(handlers, timeout=timeout)
        finally:
            if not self._loop_exiting:
                loop = self._loop
                assert loop is not None
                loop.stop()

    async def _retire_loop_work(self) -> bool:
        """Retire all work on this private loop before closing it.

        Include relay/parse child tasks, not just top-level handlers. Keep
        references until cancellation has executed their finally blocks.
        A bounded second cancellation plus transport abort handles cleanup
        suspended in wait_closed without abandoning sibling resources.
        """
        current = asyncio.current_task()
        pending = {task for task in asyncio.all_tasks()
                   if task is not current and not task.done()}
        for task in pending:
            task.cancel()
        if pending:
            _, pending = await asyncio.wait(pending, timeout=1.0)
        for writer in tuple(self._client_writers | self._upstream_writers):
            with contextlib.suppress(OSError, RuntimeError):
                writer.close()
            if pending or writer in self._upstream_writers:
                try:
                    writer.transport.abort()
                except (OSError, RuntimeError):
                    pass
                else:
                    self._upstream_writers.discard(writer)
        for task in pending:
            task.cancel()
        if pending:
            _, pending = await asyncio.wait(pending, timeout=1.0)
        # Run connection_lost and task done callbacks while the loop lives.
        await asyncio.sleep(0)
        self._client_tasks.difference_update(
            task for task in tuple(self._client_tasks) if task.done())
        self._unix_tasks.difference_update(
            task for task in tuple(self._unix_tasks) if task.done())
        # Parser RPC and peer lookup run in this loop's executor. Closing
        # a loop only requests executor shutdown; join idle workers here so
        # they cannot outlive a completed proxy stop. Busy workers retain
        # asyncio's bounded timeout warning rather than blocking forever.
        loop = self._loop
        assert loop is not None
        await cast(_ExecutorShutdown, loop).shutdown_default_executor(timeout=1.0)
        return not pending and not self._upstream_writers

    def _stop_thread_best_effort(self) -> None:
        """Cancel startup even if the worker has not created its loop yet."""
        self._startup_cancelled.set()
        loop = self._loop
        if loop is not None:
            def cancel_startup() -> None:
                task = self._startup_task
                if task is not None and not task.done():
                    task.cancel()
                elif self._ready.is_set():
                    loop.stop()
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(cancel_startup)
        if self._thread is not None:
            with contextlib.suppress(RuntimeError):
                self._thread.join(timeout=2.0)

    def is_alive(self) -> bool:
        """True if the proxy's event-loop thread is still running.

        `get_proxy()` checks this on re-entry — if the singleton exists
        but its thread died (e.g. asyncio.start_server raised post-init,
        or an unhandled exception escaped), we tear down the zombie
        instance so the next call can create a fresh one instead of
        handing back a broken proxy that silently fails every
        connection.
        """
        return self._thread is not None and self._thread.is_alive()

    # ----- observability -----

    def snapshot(self) -> dict:
        """One-call health snapshot: counters, gauges, latch state,
        uptime. Thread-safe from any thread; read-only (no counter is
        reset). Numbers only — no hostnames, no peer-derived strings —
        so renderers need no further sanitisation.

        Keys:
          * ``uptime_s`` — seconds since construction (monotonic).
          * ``peer_uid_netlink_latched`` — True when this host HAS
            netlink support but the process-lifetime transient-failure
            latch has switched peer-uid lookups to the bounded /proc
            scan (the un-retried degradation the hotpath series
            documents; silent throughput loss without this flag).
            False on hosts without netlink at all — that is the
            platform's permanent shape, not a degradation.
          * ``tunnels_active`` / ``tunnels_peak`` — gauge + high-water
            mark of occupied tunnel slots, including connections awaiting
            their request or allow/deny decision.
          * ``connections_accepted`` / ``_denied`` / ``_failed`` —
            headline groupings of the record-time verdicts (see
            _STATS_DENIED_RESULTS / _STATS_FAILED_RESULTS for what
            counts where and why ``would_deny_host`` / ``timed_out``
            are in neither).
          * ``events`` — the full per-result verdict map.
          * ``counters`` — the scalar counters declared in __init__
            (parse outcomes, byte totals, relay termination, uid
            resolution outcomes, scan-permit contention).
        """
        with self._active_lock:
            active = self._active_tunnels
            peak = self._peak_tunnels
        with self._buffer_lock:
            events = dict(self._stats_events)
        counters = dict(self._stats)
        return {
            "uptime_s": round(time.monotonic() - self._started_at, 3),
            "peer_uid_netlink_latched": (
                hasattr(socket, "AF_NETLINK") and not _SOCK_DIAG_USABLE),
            "tunnels_active": active,
            "tunnels_peak": peak,
            "connections_accepted": events["allowed"],
            "connections_denied": sum(
                events[r] for r in _STATS_DENIED_RESULTS),
            "connections_failed": sum(
                events[r] for r in _STATS_FAILED_RESULTS),
            "events": events,
            "counters": counters,
        }

    def _log_stats_line(self, kind: str, *, force: bool = False) -> bool:
        """Emit one structured INFO stats line; True when emitted.

        Change-gated unless *force*: the monotonic totals (verdict
        counts + scalar counters, excluding the transient
        ``scan_concurrency_cur`` gauge) are compared against the last
        emitted beat, so an idle proxy adds no log lines. Content is
        aggregate numbers plus operator-authored constants only —
        nothing peer- or target-derived — so the line satisfies the
        log-sanitisation posture by construction.

        Totals and peaks cover this proxy's lifetime. Byte totals include
        closed tunnels only; open tunnels fold their bytes at close. The
        active gauge is current at a heartbeat and final at shutdown.

        Emits nothing when a handler that would service this INFO
        record sits on an already-closed stream (interpreter/harness
        teardown): the write error would surface as logging's internal
        "--- Logging error ---" stderr noise, not as a catchable
        exception at this call site. Semantics and trade-offs:
        ``_stats_emit_would_hit_closed_stream``.
        """
        if _stats_emit_would_hit_closed_stream(logger, logging.INFO):
            return False
        snap = self.snapshot()
        c = snap["counters"]
        token = (
            sum(snap["events"].values()),
            sum(v for k, v in c.items() if k != "scan_concurrency_cur"),
        )
        if not force and token == self._stats_last_beat:
            return False
        self._stats_last_beat = token
        latch_note = (
            " DEGRADED: netlink sock_diag latched off — peer-uid "
            "lookups ride the bounded /proc scan"
            if snap["peer_uid_netlink_latched"] else "")
        logger.info(
            "egress proxy %s: window=since_start uptime=%.0fs "
            "connections_total[accepted=%d denied=%d failed=%d] "
            "tunnel_slots[%s=%d peak_active=%d] "
            "closed_tunnel_bytes_total[c2u=%d u2c=%d] "
            "uid_events_total[netlink_hit=%d scan_hit=%d scan_miss=%d "
            "latch_fallback=%d failclosed_connects=%d] "
            "scan_permits[deferred_total=%d peak_active=%d] "
            "relay_total[eof_propagated=%d pair_teardowns=%d "
            "tunnels_timed_out=%d]%s",
            kind, snap["uptime_s"], snap["connections_accepted"],
            snap["connections_denied"], snap["connections_failed"],
            "active_at_shutdown" if kind == "summary" else "current_active",
            snap["tunnels_active"], snap["tunnels_peak"],
            c["bytes_c2u"], c["bytes_u2c"],
            c["uid_netlink_hit"], c["uid_scan_hit"], c["uid_scan_miss"],
            c["uid_latch_fallback"], c["uid_unresolvable_failclosed"],
            c["scan_permits_deferred"], c["scan_concurrency_peak"],
            c["relay_eof_propagated"], c["relay_pair_teardowns"],
            c["tunnels_timed_out"], latch_note,
        )
        return True

    async def _stats_heartbeat(self) -> None:
        """Low-frequency stats heartbeat on the proxy's own loop.

        Sleeps _STATS_HEARTBEAT_INTERVAL_S between beats and delegates
        to _log_stats_line, which suppresses no-change beats — so this
        costs one timer per interval and NOTHING per connection.
        Cancelled by _run_loop's finally (and retired there so no
        pending-task finalizer outlives the loop). Logging failures
        (stream closed during interpreter teardown) must not kill the
        task's parent loop.
        """
        while True:
            await asyncio.sleep(_STATS_HEARTBEAT_INTERVAL_S)
            with contextlib.suppress(OSError, ValueError):
                self._log_stats_line("heartbeat")

    # ----- thread entry -----

    def _run_loop(self) -> None:
        try:
            if self._startup_cancelled.is_set():
                return
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            if self._startup_cancelled.is_set():
                return
            self._startup_task = self._loop.create_task(
                asyncio.start_server(
                    self._on_client_connected,
                    host="127.0.0.1",     # loopback ONLY
                    port=0,               # ephemeral
                    reuse_address=False,
                )
            )
            tcp_server = self._loop.run_until_complete(self._startup_task)
            self._server = tcp_server
            if self._startup_cancelled.is_set():
                return
            sock = tcp_server.sockets[0]
            bound_host, bound_port = sock.getsockname()[:2]
            # Defence against a misconfigured interpreter or OS that
            # somehow bound to a non-loopback address.
            if bound_host != "127.0.0.1":
                self._server.close()
                msg = f"proxy bound to non-loopback {bound_host!r} — refusing to serve"
                raise RuntimeError(msg)
            self.port = bound_port
            logger.debug(
                "egress proxy listening on 127.0.0.1:%s (allowlist: %s)", self.port, sorted(self._allowed_hosts)
            )
            # Signal readiness from a running loop, not in the gap
            # before run_forever where immediate lane binds would fail.
            self._loop.call_soon(self._ready.set)
            self._heartbeat_task = self._loop.create_task(
                self._stats_heartbeat())
            self._loop.run_forever()
        except BaseException as e:  # noqa: BLE001
            self._start_error = e
            self._ready.set()
            return
        finally:
            self._stopping = True
            self._loop_exiting = True
            self._close_listeners()
            loop = self._loop
            if loop is not None:
                # run_forever's stop latch is cleared on return. Complete
                # cancellation on that same loop before releasing transports.
                with contextlib.suppress(RuntimeError, OSError):
                    self._shutdown_complete = loop.run_until_complete(
                        self._retire_loop_work())
                loop.close()
                if not self._shutdown_complete:
                    with contextlib.suppress(OSError, ValueError):
                        logger.error("egress proxy: loop cleanup incomplete")
                elif not self._summary_emitted:
                    self._summary_emitted = True
                    with contextlib.suppress(OSError, ValueError):
                        self._log_stats_line("summary", force=True)

    # ----- async CONNECT handler -----

    def _on_client_connected(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        self._track_client(reader, writer)

    def _track_client(self, reader, writer, *, lane=None) -> None:
        """Own accepted sockets before the handler's first scheduler turn.

        Cancellation can precede coroutine entry or occur during the peer
        check, before _handle_client's tunnel finally exists. The done
        callback closes the accepted writer on every exit, including those
        early paths, and retrieves failures from the owned task.
        """
        if self._stopping:
            writer.close()
            return
        coroutine = (self._handle_unix_client(reader, writer, lane=lane)
                     if lane is not None else self._handle_client(reader, writer))
        try:
            task = asyncio.ensure_future(coroutine)
        except BaseException:
            coroutine.close()
            writer.close()
            raise
        tasks = self._unix_tasks if lane is not None else self._client_tasks
        self._client_writers.add(writer)
        tasks.add(task)

        def finished(task):
            try:
                with contextlib.suppress(OSError, RuntimeError):
                    writer.close()
                if not task.cancelled():
                    task.exception()
            finally:
                tasks.discard(task)
                self._client_writers.discard(writer)
        task.add_done_callback(finished)

    async def _lookup_peer_uid(self, peer, sockname) -> "int | None":
        """Event-loop-side peer-uid lookup with hot-path protection.

        While NETLINK_SOCK_DIAG is usable the module-level
        _loopback_peer_uid runs inline: the exact-match query is an
        O(1) kernel lookup, cheaper than an executor hop. The inline
        call is armed via _INLINE_SCAN_DEFER, so on a netlink miss
        (or a structural failure that just latched netlink off) the
        dispatcher reports "scan still owed" instead of walking /proc
        on the loop — a peer doing connect-then-reset churn can force
        that miss on every CONNECT, and the O(host-sockets) walk
        must never be loop-blocking on demand.

        Whenever the scan owes the verdict — scan-only hosts, and the
        miss/just-latched cases above — the full dispatcher runs in
        the default executor, bounded by _PEER_SCAN_MAX_CONCURRENCY
        so a connection burst cannot occupy every executor worker
        with table scans. (The executor re-runs the whole dispatcher,
        so a socket whose row appears late still gets the cheap
        netlink answer there before the scan.)

        Every branch resolves the verdict through the module-global
        _loopback_peer_uid name (tests monkeypatch that seam; the
        verdict policy in _handle_client must see the patched answers
        either way). A patched fake never arms the defer signal's
        pending flag, so its answer — including None — is final and
        never triggers the executor re-run.

        Observability: outcomes and permit contention fold into the
        _stats counters (see __init__). Every increment below runs on
        the event-loop thread — the executor scan's RESULT is consumed
        here, after the await — so no locking is needed. `stats` is
        looked up defensively because tests exercise this method as an
        unbound function against a minimal namespace carrying only
        `_peer_scan_sem`; counting is best-effort observability and
        must never change the verdict path.
        """
        stats = getattr(self, "_stats", None)
        if _SOCK_DIAG_USABLE:
            _INLINE_SCAN_DEFER.armed = True
            _INLINE_SCAN_DEFER.pending = False
            try:
                uid = _loopback_peer_uid(peer, sockname)
            finally:
                _INLINE_SCAN_DEFER.armed = False
            if uid is not None or not _INLINE_SCAN_DEFER.pending:
                if stats is not None:
                    stats["uid_netlink_hit" if uid is not None
                          else "uid_inline_none"] += 1
                return uid
        elif stats is not None:
            # Netlink latched off (or absent): every lookup rides the
            # bounded executor scan. Counted at entry so the latch's
            # ongoing cost stays visible, independent of scan outcome.
            stats["uid_latch_fallback"] += 1
        if self._peer_scan_sem is None:
            self._peer_scan_sem = asyncio.Semaphore(
                _PEER_SCAN_MAX_CONCURRENCY)
        if stats is not None and self._peer_scan_sem.locked():
            # All permits held at arrival: this lookup queues.
            stats["scan_permits_deferred"] += 1
        async with self._peer_scan_sem:
            if stats is not None:
                stats["scan_concurrency_cur"] += 1
                if (stats["scan_concurrency_cur"]
                        > stats["scan_concurrency_peak"]):
                    stats["scan_concurrency_peak"] = (
                        stats["scan_concurrency_cur"])
            try:
                uid = await asyncio.get_running_loop().run_in_executor(
                    None, _loopback_peer_uid, peer, sockname,
                )
            finally:
                if stats is not None:
                    stats["scan_concurrency_cur"] -= 1
        if stats is not None:
            stats["uid_scan_hit" if uid is not None
                  else "uid_scan_miss"] += 1
        return uid

    async def _handle_client(self, reader: asyncio.StreamReader,
                             writer: asyncio.StreamWriter,
                             lane: "_Lane | None" = None) -> None:
        peer = writer.get_extra_info("peername")
        # Unix socket peers: peername is "" (empty string) or None.
        if peer is None or peer in {"", b""}:
            client_ip = "unix"
        elif isinstance(peer, tuple):
            client_ip = peer[0] if peer else "?"
        else:
            client_ip = str(peer) or "unix"

        # Belt-and-braces: reject any inbound connection that isn't
        # from loopback or a unix socket. Unix socket connections have
        # no peer IP — they're admitted here because their real gates
        # live elsewhere: the socket sits in a random 0700
        # make_lane_dir() directory (bind_unix binds under umask
        # 0o077), and _handle_unix_client enforces the
        # SO_PEERCRED + ancestry check per connection.
        if client_ip not in ("127.0.0.1", "::1", "unix"):
            logger.warning("egress proxy: rejecting non-loopback peer %s", client_ip)
            writer.close()
            return

        # Same-UID gate for loopback TCP peers (main listener AND TCP
        # lanes; unix lanes are already mode-0600 via bind_unix's
        # umask AND carry the SO_PEERCRED+ancestry gate). Loopback is
        # shared with EVERY local user — without this, any other
        # account on the host could ride the proxy's allowlisted
        # egress. TCP has no SO_PEERCRED, so the peer's UID comes from
        # the kernel socket table (NETLINK_SOCK_DIAG exact-match, with
        # the /proc/net/tcp{,6} row scan as fallback). On hosts that
        # HAVE the table, an undeterminable UID is retried once (the
        # peer's row can lag its connect by a beat) and then REFUSED:
        # the old unconditional allow-on-None handed a different-uid
        # local process a deterministic ride — race the connect
        # against row visibility, or pad the table past the scan.
        # Hosts without the table (macOS) keep the advisory behaviour;
        # None there is the permanent answer for every honest peer.
        if client_ip != "unix" and isinstance(peer, tuple) and len(peer) >= 2:
            sockname = writer.get_extra_info("sockname")
            peer_uid = await self._lookup_peer_uid(peer, sockname)
            if peer_uid is None and _PEER_UID_TABLE_AVAILABLE:
                await asyncio.sleep(0.01)
                peer_uid = await self._lookup_peer_uid(peer, sockname)
                if peer_uid is None:
                    logger.warning(
                        "egress proxy: rejecting loopback peer %s:%s — "
                        "its socket row never appeared in the kernel "
                        "table, so its uid cannot be verified "
                        "(fail-closed; same-uid callers should not "
                        "hit this — retry, or use the unix lane)",
                        client_ip, peer[1],
                    )
                    self._stats["uid_unresolvable_failclosed"] += 1
                    writer.close()
                    return
            if peer_uid is not None and peer_uid != os.geteuid():
                logger.warning(
                    "egress proxy: rejecting loopback peer %s:%s owned "
                    "by uid %d (proxy runs as uid %d) — cross-user "
                    "loopback connections are refused",
                    client_ip, peer[1], peer_uid, os.geteuid(),
                )
                writer.close()
                return

        # Aggregate tunnel cap. Check-and-increment is atomic under
        # _active_lock, so the bound holds exactly.
        #
        # Must NOT `await` while holding a threading.Lock — the lock is
        # sync, so a second _handle_client task hitting `with
        # self._active_lock:` on the same event-loop thread would call
        # lock.acquire() which blocks the ENTIRE event loop (not just
        # the task). The first task's in-flight `writer.drain()` then
        # never fires — deadlock. Decide the verdict under the lock,
        # then drop it before issuing the rejection.
        full = False
        with self._active_lock:
            if self._active_tunnels >= self._max_tunnels:
                full = True
            else:
                self._active_tunnels += 1
                # High-water mark rides the same critical section as
                # the gauge it tracks — no extra locking.
                if self._active_tunnels > self._peak_tunnels:
                    self._peak_tunnels = self._active_tunnels
        if full:
            logger.warning(
                "egress proxy: max tunnels (%s) reached — refusing new connection", self._max_tunnels
            )
            # Slot exhaustion is attacker-forceable, so the refusal
            # must be visible in proxy-events.jsonl / triage, not
            # only the process log — same "capped is never silent"
            # property the buffer-overflow marker guarantees. No
            # host/port: the handshake is never PARSED on this path
            # (the bounded drain below reads bytes for delivery
            # semantics only — parsing a CONNECT line for a slotless
            # connection would defeat the cap).
            event = {
                "t": time.monotonic(),
                "host": None, "port": None,
                "result": "refused_capacity",
                "reason": f"tunnel cap {self._max_tunnels} reached",
                "resolved_ip": None,
                "lane": lane.label if lane is not None else "main",
                "lane_id": lane.lane_id if lane is not None else None,
                "bytes_c2u": 0, "bytes_u2c": 0, "duration": 0.0,
            }
            self._record(event)
            # Bounded request drain before the refusal line — rationale
            # and both-direction bound trade-offs at the constants
            # (_REFUSAL_DRAIN_*). Timeout → the client hadn't written
            # yet; proceed to the write, today's race window returns
            # but the 429 stays queued for a client that reads.
            with contextlib.suppress(OSError, RuntimeError,
                                     asyncio.TimeoutError):
                await asyncio.wait_for(
                    reader.read(_REFUSAL_DRAIN_MAX_BYTES),
                    timeout=_REFUSAL_DRAIN_TIMEOUT_S)
            try:
                await self._write_error(writer, 429, "Too Many Tunnels")
            finally:
                # The reject path used to `return` before the try/finally
                # below the cap-counter, so the writer was never closed
                # on rejection — every 429 leaked the inbound socket.
                # Peer may already be gone (OSError); transport may be
                # detached during loop shutdown (RuntimeError).
                with contextlib.suppress(OSError, RuntimeError):
                    writer.close()
                    await writer.wait_closed()
            return

        try:
            await self._serve_tunnel(reader, writer, lane=lane)
        except asyncio.CancelledError:
            # Event-loop shutdown or tunnel-guard timeout — propagate.
            raise
        except Exception as exc:
            # Any uncaught exception inside a tunnel handler must NOT
            # kill the event loop. Log with exception info and move on;
            # the rest of the proxy (other tunnels, singleton lifetime)
            # stays up. Record the incident as a proxy event with
            # result="handler_error" so post-mortem log review sees it.
            logger.exception(
                "egress proxy: unhandled exception in tunnel handler — "
                "connection aborted, proxy stays up"
            )
            event = {
                "t": time.monotonic(),
                "host": None, "port": None,
                "result": "handler_error",
                "reason": f"{exc.__class__.__name__}: {exc}",
                "resolved_ip": None,
                # Lane attribution: production registrations are
                # lane-scoped, so an un-laned handler_error from a
                # laned transport landed only in run-global buffers —
                # i.e. nowhere, for exactly the runs using lane
                # isolation. The lane is in scope here; stamp it.
                "lane": lane.label if lane is not None else "main",
                "lane_id": lane.lane_id if lane is not None else None,
                "bytes_c2u": 0, "bytes_u2c": 0, "duration": 0.0,
            }
            self._record(event)
        finally:
            with self._active_lock:
                self._active_tunnels -= 1
            # Peer may already be gone (OSError); transport may be
            # detached during loop shutdown (RuntimeError).
            with contextlib.suppress(OSError, RuntimeError):
                writer.close()
                await writer.wait_closed()

    async def _serve_tunnel(self, reader: asyncio.StreamReader,
                            writer: asyncio.StreamWriter,
                            lane: "_Lane | None" = None) -> None:
        owner = _ProxyStreamOwner(self._upstream_writers)
        try:
            return await self._serve_tunnel_owned(reader, writer, lane=lane, owner=owner)
        finally:
            owner.close()

    async def _serve_tunnel_owned(self, reader, writer, lane=None, *, owner):
        t_start = time.monotonic()
        event = {
            "t": t_start, "host": None, "port": None,
            "result": None, "reason": None, "resolved_ip": None,
            "lane": lane.label if lane is not None else "main",
            # Subscription key for lane-scoped buffers (labels are not
            # unique across concurrent contexts; the id is). None =
            # main listener — such events reach only run-global
            # (unsubscribed) buffers.
            "lane_id": lane.lane_id if lane is not None else None,
            "bytes_c2u": 0, "bytes_u2c": 0, "duration": 0.0,
        }

        # Read CONNECT line + headers. Enforce small header budget to
        # prevent memory-exhaustion by a client that streams headers,
        # and an ABSOLUTE deadline over the whole handshake (request
        # line + every header) so a slot charged in _handle_client is
        # never held open by trickled lines — each _read_line call
        # below gets only the remaining slice of the deadline, not a
        # fresh full timeout.
        handshake_deadline = t_start + _PROXY_HANDSHAKE_DEADLINE_S
        raw_line = await _read_raw_line(
            reader, max_len=4096,
            timeout=max(0.0, handshake_deadline - time.monotonic()))
        if raw_line is None:
            event.update(result="bad_request", reason="empty/overlong CONNECT line",
                         duration=time.monotonic() - t_start)
            self._record(event)
            await self._write_error(writer, 400, "Bad Request")
            return

        # Interpretation of the hostile request-line bytes happens in
        # the confined parser worker, never in this process: the raw
        # bytes go to the jail, a re-validated verdict comes back (see
        # parser_jail.py for the trust model; _request_head.py for the
        # parse itself — the former inline parse, extracted verbatim,
        # so refusal reasons and per-case host/port attribution on the
        # events below are unchanged). asyncio.to_thread because the
        # round-trip is blocking (mutex-serialised) — the event loop
        # stays free for other tunnels.
        try:
            verdict = await asyncio.to_thread(
                self._parser_jail.parse, raw_line)
        except parser_jail.ParserJailUnavailable as exc:
            # No confined worker and respawn is failing / backing off.
            # Fail closed: refuse the request — hostile bytes are NEVER
            # parsed in-process as a fallback. No method census either:
            # nothing parsed the bytes, so neither counter can honestly
            # move (the parser_unavailable event census carries the
            # incident instead).
            event.update(result="parser_unavailable", reason=str(exc),
                         duration=time.monotonic() - t_start)
            self._record(event)
            await self._write_error(writer, 503, "Service Unavailable")
            return
        # Method census (see the _stats comment in __init__): the
        # classification rides the verdict — only the confined parser
        # sees the split method, and re-splitting here would move
        # hostile-byte interpretation back in-process. Same conditions
        # and counters as the former inline counting; increments run on
        # the event-loop thread (this coroutine resumed after the
        # await), per the _stats thread contract.
        if isinstance(verdict, ParseRefusal):
            if verdict.census == CENSUS_CONNECT:
                self._stats["requests_connect"] += 1
            elif verdict.census == CENSUS_NON_CONNECT:
                self._stats["requests_non_connect"] += 1
            # Worker death on this input surfaces as a refusal too
            # (its reason string says so): poison input costs the
            # client its request and the jail one respawn — nothing
            # else. Attribution fields are per-refusal-class, set only
            # when the parser stamped them.
            if verdict.host is not None:
                event["host"] = verdict.host
            if verdict.port is not None:
                event["port"] = verdict.port
            event.update(result="bad_request", reason=verdict.reason,
                         duration=time.monotonic() - t_start)
            self._record(event)
            await self._write_error(writer, 400, "Bad Request")
            return
        self._stats["requests_connect"] += 1
        host = verdict.host
        port = verdict.port
        event["host"] = host
        event["port"] = port

        # Drain remaining headers (we don't use them, but we must read
        # past them to honour the protocol). Bounded three ways — see
        # the _PROXY_HANDSHAKE_* constants: the absolute deadline
        # (408: client too slow overall), the aggregate byte budget
        # and the header count cap (400: client sent more header
        # material than any legitimate CONNECT ever carries). A
        # per-line timeout alone is NOT a bound: both the number of
        # lines and the pacing are client-controlled. Normal
        # handshakes (a handful of headers, one burst) never come
        # near any of these limits.
        header_bytes = 0
        header_count = 0
        while True:
            remaining = handshake_deadline - time.monotonic()
            if remaining <= 0:
                event.update(result="bad_request",
                             reason="handshake deadline exceeded",
                             duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 408, "Request Timeout")
                return
            hdr = await _read_line(reader, max_len=4096, timeout=remaining)
            if hdr is None:
                timed_out = time.monotonic() >= handshake_deadline
                event.update(
                    result="bad_request",
                    reason=("handshake deadline exceeded" if timed_out
                            else "incomplete or overlong CONNECT headers"),
                    duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(
                    writer, 408 if timed_out else 400,
                    "Request Timeout" if timed_out else "Bad Request")
                return
            if hdr == "":
                break
            header_count += 1
            header_bytes += len(hdr) + 2  # + CRLF
            if (header_count > _PROXY_HANDSHAKE_MAX_HEADERS
                    or header_bytes > _PROXY_HANDSHAKE_MAX_HEADER_BYTES):
                event.update(result="bad_request",
                             reason=(f"header budget exceeded "
                                     f"({header_count} headers, "
                                     f"{header_bytes} bytes)"),
                             duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 400, "Bad Request")
                return

        # The air gap mode comes first: no allowlist and no audit setting
        # opens it, and the name of a refused host is not looked up.
        _closed = air_gap.source()
        if _closed and not air_gap.is_this_computer(host):
            logger.warning("egress proxy: DENY %s:%s — air gap mode", host, port)
            event.update(result="denied_host", reason="air gap mode", duration=time.monotonic() - t_start)
            self._record(event)
            await self._write_error(writer, 403, "Forbidden")
            return

        # Policy gate 1: hostname allowlist. A lane carrying its own
        # allowlist additionally scopes the connection to the hosts
        # ITS sandbox registered: the process-global set is a UNION
        # across concurrent runs (get_proxy semantics), so without
        # the lane check any sandbox could ride hosts a sibling run
        # allowlisted (cross-run confused-deputy egress).
        _lane_blocked = (
            lane is not None
            and lane.allowed_hosts is not None
            and not _host_matches_allowlist(
                host.lower(), lane.allowed_hosts,
            )
        )
        if not self.is_host_allowed(host) or _lane_blocked:
            _reason = ("host not in lane allowlist" if _lane_blocked
                       else "host not in allowlist")
            # Snapshot the audit-log flag under the audit lock at the
            # decision point. The flag is mutated by acquire/release
            # ref-counting from other threads; an unlocked read here
            # (CPython-atomic for bools, but no happens-before edge
            # against the increment in acquire_audit_log_only) could
            # in principle read a stale True after a concurrent
            # release dropped the count to zero. The snapshot pattern
            # makes the race window explicit and the outcome
            # consistent with the count value at the snapshot moment.
            # Lane-scoped decision: an attributed connection is
            # judged by ITS sandbox's audit bit; only the un-laned
            # main listener consults the legacy global flag (which
            # production no longer sets — direct-construction tests
            # do). Enforce stays a global operator knob.
            with self._audit_lock:
                _audit_now = (lane.audit_log_only if lane is not None
                              else self._audit_log_only)
                _enforce_now = self._audit_enforce
            if _audit_now:
                # Audit mode: record the would-deny event. When
                # audit_enforce=False (default), fall through to allow —
                # the allowlist is advisory while operators build it.
                # When audit_enforce=True (RAPTOR_PROXY_AUDIT_ENFORCE=1),
                # deny even in audit mode: log-AND-deny semantics.
                _action = "denying" if _enforce_now else "allowing"
                logger.warning(
                    "egress proxy: AUDIT would-deny %s:%s — %s (audit mode: %s)", host, port, _reason, _action
                )
                audit_event = {**event, "result": "would_deny_host",
                               "reason": f"{_reason} (audit mode)",
                               "duration": time.monotonic() - t_start,
                               "audit_enforce": _enforce_now}
                self._record(audit_event)
                _record_proxy_denial(host, port, None,
                                     "host_not_in_allowlist")
                if _enforce_now:
                    await self._write_error(writer, 403, "Forbidden")
                    return
                # Fall through to the connect path (audit_enforce=False).
            else:
                logger.warning(
                    "egress proxy: DENY %s:%s — %s", host, port, _reason)
                event.update(result="denied_host", reason=_reason,
                             duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 403, "Forbidden")
                return

        # Policy gate 1b: lane destination-port contract. A lane
        # created for the networked-untrusted helper declares the
        # ports its docstring promises ({443}); hostname authorisation
        # alone would let the child reach ANY 1-65535 service on the
        # allowlisted hosts. Always enforcing (gate-2 semantics): the
        # port set is caller-declared, not something audit mode needs
        # leniency to learn.
        if (lane is not None
                and lane.allowed_ports is not None
                and port not in lane.allowed_ports):
            _preason = (f"destination port {port} not in lane port "
                        f"allowlist {sorted(lane.allowed_ports)}")
            logger.warning(
                f"egress proxy: DENY {host}:{port} — {_preason}"
            )
            event.update(result="denied_port", reason=_preason,
                         duration=time.monotonic() - t_start)
            self._record(event)
            _record_proxy_denial(host, port, None,
                                 "port_not_in_lane_allowlist")
            await self._write_error(writer, 403, "Forbidden")
            return

        # Decide path: direct or via upstream proxy.
        use_upstream = (self._upstream is not None and not _closed
                        and not _host_in_no_proxy(host, self._no_proxy_patterns))

        if use_upstream:
            # Tunnel through the user's upstream HTTPS_PROXY. The
            # upstream PROXY itself is trusted to live on a private IP
            # (corporate proxies legitimately do), but the TARGET is
            # not: gate 2 vets it here before any bytes reach the
            # upstream — literal non-global IPs are denied outright,
            # hostnames are locally resolved and every returned
            # address checked. See _vet_upstream_target for the
            # documented residual vs the upstream's own resolver.
            # Blocking (not log-only) in audit mode as well, matching
            # the direct-path gate 2.
            blocked_ip, vet_status = await self._vet_upstream_target(
                host, port,
                exact_allowlisted=self._is_host_exactly_allowlisted(
                    host, lane))
            # Telemetry honesty: an upstream-path event records whether
            # gate 2 actually screened the target or forwarded it on
            # the documented local-DNS-failure fail-open. The field
            # rides the shared event dict, so every later update
            # (allowed / denied / upstream_failed) and the wholesale
            # unregister copies carry it into the event sink and the
            # persisted mirror.
            event["vet"] = vet_status
            if vet_status == "denied_unvetted_dns":
                # Local DNS failure on a host admitted only via a
                # wildcard allowlist entry: gate 2 could not screen
                # the target and the fail-open is reserved for
                # exact-pinned hosts — refuse the tunnel. Enforcing in
                # audit mode too (gate-2 semantics), but the attack
                # signal still lands in sandbox-summary.json there.
                event.update(
                    result="denied_unvetted_dns",
                    reason=("local DNS failure on a wildcard-admitted "
                            "host (upstream path, unvetted)"),
                    duration=time.monotonic() - t_start,
                )
                self._record(event)
                with self._audit_lock:
                    _audit_now = (lane.audit_log_only
                                  if lane is not None
                                  else self._audit_log_only)
                if _audit_now:
                    _record_proxy_denial(host, port, None,
                                         "unvetted_dns_wildcard_host")
                await self._write_error(writer, 403, "Forbidden")
                return
            if blocked_ip is not None:
                logger.warning(
                    "egress proxy: DENY %s:%s — upstream path, target "
                    "vets to blocked IP %s",
                    host, port, blocked_ip,
                )
                event["resolved_ip"] = blocked_ip
                event.update(
                    result="denied_resolved_ip",
                    reason=(f"resolved to blocked range: {blocked_ip} "
                            f"(upstream path)"),
                    duration=time.monotonic() - t_start,
                )
                self._record(event)
                # Same audit-mode summary routing as the direct-path
                # gate 2: the deny stays enforcing, but the attack
                # signal also lands in sandbox-summary.json.
                with self._audit_lock:
                    _audit_now = (lane.audit_log_only
                                  if lane is not None
                                  else self._audit_log_only)
                if _audit_now:
                    _record_proxy_denial(host, port, blocked_ip,
                                         "resolved_ip_blocked")
                await self._write_error(writer, 403, "Forbidden")
                return
            up_host, up_port = self._upstream  # type: ignore[misc]
            event["resolved_ip"] = f"{up_host}:{up_port} (upstream)"
            async def connect():
                return await self._open_owned_connection(
                    owner, self._upstream_handshake_timeout,
                    host=up_host, port=up_port)

            try:
                up_reader, up_writer = await negotiate_connect(
                    connect, host, port, self._upstream_handshake_timeout,
                    login=self._upstream_login)
            except (OSError, asyncio.TimeoutError) as exc:
                # Stable failure classes/reasons; raw upstream response
                # text never reaches the terminal or the event payload.
                reason = str(exc) if isinstance(exc, UpstreamConnectError) else type(exc).__name__
                logger.warning(
                    "egress proxy: upstream CONNECT negotiation failed (%s)", reason)
                if getattr(exc, "status", None) == 407:
                    logger.warning(
                        "egress proxy: your network's proxy did not accept the login in "
                        "the proxy URL. Check HTTPS_PROXY/ALL_PROXY/HTTP_PROXY." if self._upstream_login else
                        "egress proxy: your network's proxy asks for a login. Add it to "
                        "HTTPS_PROXY as http://user:password@host:port.")
                event.update(
                    result="upstream_failed",
                    reason=f"upstream CONNECT handshake: {reason}",
                    duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 502, "Bad Gateway")
                return
        else:
            # Direct path — resolve target, reject private/loopback IPs,
            # open connection via happy-eyeballs.
            try:
                addrinfo = await self._cached_getaddrinfo(host, port)
            except asyncio.TimeoutError:
                logger.warning("egress proxy: DNS timeout for %s:%s",
                                host, port)
                event.update(result="dns_failed", reason="DNS timeout",
                             duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 504, "Gateway Timeout")
                return
            except (OSError, UnicodeError) as e:
                # Resolver-failure shapes vary by platform and input:
                # socket.gaierror (an OSError subclass) is the common
                # case, but a hostname that fails IDNA encoding raises
                # UnicodeError from inside getaddrinfo, and resolver
                # backends can surface plain OSError. Every shape must
                # produce the 502 response line — falling through to
                # the generic handler-error path closes the client
                # socket without any status line, so the child sees an
                # opaque hang/EOF instead of the documented failure.
                logger.warning("egress proxy: DNS failure for %s:%s: %s",
                                host, port, e)
                event.update(result="dns_failed", reason=f"DNS: {e}",
                             duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 502, "Bad Gateway")
                return

            if not addrinfo:
                event.update(result="dns_failed", reason="no addresses returned",
                             duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 502, "Bad Gateway")
                return

            # Policy gate 2: reject resolved IPs that point to loopback /
            # private / link-local. EVERY returned record is vetted, not
            # just the first — fail-closed on mixed public/private
            # answers, matching _vet_upstream_target: a hostname whose
            # answer mixes a public and a private record is a rebinding /
            # split-horizon signal, and happy-eyeballs may dial ANY of
            # the records, so vetting only addrinfo[0] would let a
            # blocked non-first record surface as an opaque connect
            # failure instead of a recorded denial. The per-attempt
            # re-check inside _happy_eyeballs_connect remains as
            # belt-and-braces.
            _family, _socktype, _proto, _, sockaddr = addrinfo[0]
            resolved_ip = sockaddr[0]
            event["resolved_ip"] = resolved_ip
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(
                    "egress proxy: DNS %s -> %s",
                    host,
                    ", ".join(sorted({e[4][0] for e in addrinfo})),
                )
            for _entry in addrinfo:
                _candidate = _entry[4][0]
                if _ip_is_blocked(_candidate):
                    resolved_ip = _candidate
                    event["resolved_ip"] = resolved_ip
                    break
            if _ip_is_blocked(resolved_ip):
                # Gate 2 is the proxy's DNS-rebinding / IP-poisoning
                # defense — always on whenever the proxy is in the loop,
                # regardless of audit_log_only. Resolving an allowlisted
                # hostname to a private/loopback/metadata IP has no
                # legitimate workflow rationale; only DNS attacks land
                # here. Blocking is unconditional.
                #
                # In audit mode we ALSO route the deny into the per-run
                # summary via record_denial — operators reading
                # sandbox-summary.json see the attack signal there, not
                # only in proxy-events.jsonl. (Under full enforcement
                # the child sees a 502 and observe.py picks it up via
                # stderr pattern-matching; under audit the child also
                # sees the deny but we surface it directly because the
                # audit promise is "every policy/safety event lands in
                # the summary".)
                logger.warning(
                    "egress proxy: DENY %s:%s — resolved to blocked IP %s",
                    host, port, resolved_ip,
                )
                event.update(result="denied_resolved_ip",
                             reason=f"resolved to blocked range: {resolved_ip}",
                             duration=time.monotonic() - t_start)
                self._record(event)
                # Snapshot under the audit lock — same reasoning as
                # gate 1 above: ref-counted mutations from other
                # threads need a happens-before edge to make the
                # snapshot consistent with the count.
                with self._audit_lock:
                    _audit_now = (lane.audit_log_only
                                  if lane is not None
                                  else self._audit_log_only)
                if _audit_now:
                    _record_proxy_denial(host, port, resolved_ip,
                                         "resolved_ip_blocked")
                await self._write_error(writer, 403, "Forbidden")
                return

            try:
                up_reader, up_writer, dialed_ip = (
                    await self._happy_eyeballs_connect(addrinfo, port, owner=owner)
                )
            except _Gate2BlockedError as e:
                # Belt-and-braces per-attempt gate-2 hit (the pre-vet
                # loop above should already have denied): surface it as
                # the policy denial it is — banner + denied_resolved_ip
                # event + audit-mode summary record + 403 — never as an
                # upstream_failed connect error that hides the signal.
                logger.warning(
                    "egress proxy: DENY %s:%s — resolved to blocked IP %s",
                    host, port, e.blocked_ip,
                )
                event["resolved_ip"] = e.blocked_ip
                event.update(
                    result="denied_resolved_ip",
                    reason=f"resolved to blocked range: {e.blocked_ip}",
                    duration=time.monotonic() - t_start,
                )
                self._record(event)
                with self._audit_lock:
                    _audit_now = (lane.audit_log_only
                                  if lane is not None
                                  else self._audit_log_only)
                if _audit_now:
                    _record_proxy_denial(host, port, e.blocked_ip,
                                         "resolved_ip_blocked")
                await self._write_error(writer, 403, "Forbidden")
                return
            except (OSError, asyncio.TimeoutError) as e:
                logger.warning(
                    "egress proxy: upstream connect failed %s:%s (%s): %s",
                    host, port, resolved_ip, e,
                )
                event.update(result="upstream_failed",
                             reason=f"{e.__class__.__name__}: {e}",
                             duration=time.monotonic() - t_start)
                self._record(event)
                await self._write_error(writer, 502, "Bad Gateway")
                return
            # Update event with the IP we actually dialled (may differ
            # from `resolved_ip` if happy-eyeballs preferred a v4
            # address while the addrinfo's first record was v6).
            if dialed_ip != resolved_ip:
                event["resolved_ip"] = dialed_ip

        # Acknowledge tunnel established, then relay bytes both ways.
        # Between here and the relay pair taking ownership (its
        # try/finally below closes up_writer on every exit), any
        # escaping exception — client gone at the 200 ack, an
        # unexpected error out of the TLS peek — used to strand the
        # freshly-dialed upstream leg until proxy stop. No status
        # line is possible on these paths (the 200 is already
        # committed / the client is gone), so cleanup + re-raise is
        # the whole contract; the handler-error catch upstream keeps
        # the event accounting. Sync close only: awaiting
        # wait_closed() during a CancelledError unwind could swallow
        # the cancellation.
        try:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            # Both legs get TCP keepalive so middlebox/NAT state survives
            # long silent stretches (thinking models). The client leg is
            # a no-op when the child rides a unix-socket lane.
            _enable_tcp_keepalive(writer)
            _enable_tcp_keepalive(up_writer)
            # Pull resolved_ip from the event dict — the direct path sets it
            # as a local variable, but the upstream-proxy branch only populates
            # event["resolved_ip"]. Referencing a bare `resolved_ip` here would
            # NameError on every upstream-proxy CONNECT, crashing the tunnel
            # handler mid-request. Read through the event dict so both paths
            # produce a valid log line.
            # Lazy %-style format so the string isn't built when INFO is
            # below the logger threshold — every CONNECT used to pay the
            # f-string formatting cost regardless of whether anything
            # consumed the line.
            logger.debug(
                "egress proxy: OPEN %s:%s -> %s",
                host, port, event.get("resolved_ip", "?"),
            )

            # CONNECT TLS-identity check. Everything up to here authorised
            # the PLAINTEXT CONNECT authority and dialled its vetted IP —
            # nothing ties the TLS session INSIDE the tunnel to that
            # authorised name, so a child could CONNECT to an allowlisted
            # host and send a ClientHello bearing a different SNI to reach
            # another tenant behind the same shared front end (domain
            # fronting). Peek the client's first TLS record: iff it parses
            # as a complete ClientHello carrying an SNI, require the SNI
            # to equal the authorised CONNECT hostname (case-insensitive).
            # This is HONESTLY a best-effort hardening layer, not a
            # guarantee: non-TLS first bytes, SNI-less hellos, records
            # fragmented across TLS records, malformed structure, and a
            # peek deadline expiry all pass through unchanged, and
            # Encrypted ClientHello hides the name entirely — the layer
            # only removes the cheapest fronting path. Peeked bytes are
            # forwarded upstream below, so passing tunnels stay
            # byte-identical to a non-peeking proxy.
            peeked, client_sni = await self._peek_tls_identity(reader)
            if client_sni is not None and client_sni.lower() != host.lower():
                # The SNI is attacker-controlled — sanitise before it can
                # reach a live terminal (same rationale as the CONNECT
                # target check above).
                _safe_sni = sanitise_for_terminal(client_sni)
                logger.warning(
                    "egress proxy: DENY %s:%s — TLS ClientHello SNI %r "
                    "does not match the authorised CONNECT host "
                    "(domain-fronting attempt); tunnel closed",
                    host, port, _safe_sni,
                )
                event.update(result="denied_sni",
                             reason=f"TLS SNI {_safe_sni!r} != CONNECT host",
                             duration=time.monotonic() - t_start)
                self._record(event)
                # 200 already went out — the deny is the close itself.
                # The peeked bytes are dropped: nothing reaches upstream.
                with contextlib.suppress(OSError, RuntimeError):
                    up_writer.close()
                    await up_writer.wait_closed()
                return

            # Record the event NOW (not at close) so short tunnels that
            # complete right around when the caller's subprocess.run returns
            # still show up in events_since(). The event dict is mutable and
            # shared with the ring buffer — we update bytes_c2u/bytes_u2c/
            # duration in place when the tunnel closes.
            event.update(result="allowed", reason=None)
            self._record(event)

            total = {"c2u": 0, "u2c": 0}  # byte counters
            result = "allowed"
            reason: str | None = None
            # Forward the peeked first bytes so the upstream sees the
            # byte stream a non-peeking proxy would have relayed. A dead
            # upstream here surfaces immediately in the relay loop below,
            # so the failure is only suppressed, never lost.
            if peeked:
                with contextlib.suppress(ConnectionResetError,
                                         BrokenPipeError):
                    up_writer.write(peeked)
                    await up_writer.drain()
                    total["c2u"] += len(peeked)
        except BaseException:
            with contextlib.suppress(OSError, RuntimeError):
                up_writer.close()
            raise
        # The relay pair runs under `_supervise_relay` rather than a
        # bare `asyncio.wait_for(..., timeout=self._total_timeout)`.
        # The historical wait_for severed EVERY tunnel at the absolute
        # cap regardless of activity — pooled LLM connections (healthy,
        # tens of MB relayed) died mid-request hourly during long audit
        # runs. The supervisor keeps the cap as a DoS bound but makes
        # it progress-aware: sever only when the cap has elapsed AND
        # the byte counters show no progress within the last idle
        # window. Timeout-accounting note carried over from the
        # wait_for era: the supervisor CANCELS the relay pair itself
        # and returns a reason string (it never lets a CancelledError
        # escape as the timeout signal), so the timed-out outcome is
        # recorded in the proxy event ring buffer on every code path —
        # the pre-wait_for `_TunnelGuard(loop.call_later(t,
        # task.cancel))` design raised CancelledError, escaped `except
        # Exception` on Python 3.11+, and left timeouts unaccounted.
        relay = asyncio.gather(
            self._relay(reader, up_writer, "c2u", total,
                        src_writer=writer),
            self._relay(up_reader, writer, "u2c", total,
                        src_writer=up_writer),
        )
        try:
            sever_reason = await self._supervise_relay(relay, total)
            if sever_reason is not None:
                result = "timed_out"
                reason = sever_reason
                logger.warning(
                    "egress proxy: TIMEOUT %s:%s (%s; c2u=%s u2c=%s)", host, port, sever_reason, total['c2u'], total['u2c']
                )
        except Exception as e:  # noqa: BLE001
            reason = f"relay ended: {e.__class__.__name__}"
            logger.debug(
                "egress proxy: relay ended %s:%s: %s", host, port, e.__class__.__name__
            )
        finally:
            # Upstream may already be gone (OSError); transport may be
            # detached during loop shutdown (RuntimeError).
            with contextlib.suppress(OSError, RuntimeError):
                up_writer.close()
                await up_writer.wait_closed()
            # Update the already-recorded event with final byte counts
            # and outcome. Ring buffer holds a reference; consumers who
            # called events_since() between establishment and close will
            # see the in-progress state (result="allowed", bytes=0) and
            # those calling after close see the final state. Serialised
            # against unregister_sandbox's copy via _buffer_lock — see
            # _finalize_tunnel_event.
            self._finalize_tunnel_event(
                event, result=result, reason=reason,
                bytes_c2u=total["c2u"], bytes_u2c=total["u2c"],
                duration=time.monotonic() - t_start)
            # Global byte/close fold: once per tunnel at close (never
            # per relayed chunk), on the event-loop thread.
            self._stats["tunnels_closed"] += 1
            if result == "timed_out":
                self._stats["tunnels_timed_out"] += 1
            self._stats["bytes_c2u"] += total["c2u"]
            self._stats["bytes_u2c"] += total["u2c"]
            if not self._stopping:
                logger.debug(
                    "egress proxy: CLOSE %s:%s (c2u=%s u2c=%s)",
                    host, port, total["c2u"], total["u2c"],
                )

    async def _peek_tls_identity(
        self, reader: asyncio.StreamReader,
    ) -> "tuple[bytes, str | None]":
        """Bounded peek at the client's first bytes after the 200.

        Returns ``(peeked_bytes, sni)`` where *sni* is the hostname
        from a complete first-record ClientHello, or None when the
        bytes are non-TLS / SNI-less / fragmented / malformed or the
        client sent nothing within the peek deadline. The peeked
        bytes are the caller's to forward upstream — they have been
        consumed from *reader* and must not be dropped on the pass
        path, or working tunnels would lose their first bytes.
        """
        buf = b""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _TLS_PEEK_TIMEOUT_S
        while len(buf) < _TLS_PEEK_MAX_BYTES:
            status, sni = _parse_tls_client_hello_sni(buf)
            if status != "incomplete":
                return buf, sni
            remaining = deadline - loop.time()
            if remaining <= 0:
                return buf, None
            try:
                chunk = await asyncio.wait_for(
                    reader.read(_TLS_PEEK_MAX_BYTES - len(buf)),
                    timeout=remaining,
                )
            except (asyncio.TimeoutError, OSError, ConnectionError):
                return buf, None
            if not chunk:                        # client EOF mid-peek
                return buf, None
            buf += chunk
        return buf, None

    @staticmethod
    def _close_tunnel_pair(a: asyncio.StreamWriter,
                           b: asyncio.StreamWriter) -> None:
        """Close both legs of a tunnel, idempotently.

        Called from either relay direction when its connection is
        unusable (reset, or a failed half-close): closing both
        transports makes the sibling relay's pending ``read()``
        complete immediately (EOF / connection error) instead of
        waiting out its own idle timeout. ``StreamWriter.close()`` on
        an already-closing transport is a no-op, so every EOF/RST
        interleaving — including both directions tearing down
        concurrently — may call this without double-close effects.
        The tunnel SLOT is untouched here: it is released exactly once
        in ``_handle_client``'s ``finally`` after both relay
        directions have returned.
        """
        for w in (a, b):
            # Peer may already be gone (OSError); transport may be
            # detached during loop shutdown (RuntimeError).
            with contextlib.suppress(OSError, RuntimeError):
                w.close()

    async def _relay(self, src: asyncio.StreamReader,
                     dst: asyncio.StreamWriter,
                     counter_key: str, counters: dict,
                     src_writer: asyncio.StreamWriter) -> None:
        """One direction of an established tunnel.

        *src_writer* is the writer paired with *src* (the same
        connection), needed so a dead source connection can tear down
        BOTH legs promptly (see termination contract below).

        Termination contract — the guarantee is that a closed client
        (or backend) propagates across the relay instead of parking
        the tunnel until an idle timeout reaps it:

        * src EOF → half-close *dst* (``write_eof``): the far side
          sees FIN and can finish/close, while the opposite direction
          keeps relaying — protocols that signal end-of-request by
          ``shutdown(SHUT_WR)`` still receive their response. A peer
          that fully closed converges the same way: the far side
          answers/closes, the sibling direction sees EOF or a write
          error, and the tunnel completes.
        * src reset (RST) → nothing can flow in either direction
          through that connection; close both legs so the sibling
          relay unblocks now.
        * dst write failure (reset/broken pipe on drain) → same full
          teardown: the destination is gone, and bytes the sibling
          would relay back have nowhere to land.
        * src idle (no bytes within the idle window) → return WITHOUT
          touching *dst*: one-direction silence is legitimate (a
          client is silent for the whole server-push phase of a
          pooled LLM stream), so idling out one direction must not
          half-close a healthy tunnel. Idle-parked tunnels are still
          bounded by the sibling's own idle window and the
          progress-aware total cap (``_supervise_relay``).
        """
        while True:
            try:
                chunk = await asyncio.wait_for(
                    src.read(self._buffer_size),
                    timeout=self._idle_timeout,
                )
            except asyncio.TimeoutError:
                # Idle → let the other direction notice and close.
                return
            except (ConnectionResetError, BrokenPipeError):
                self._stats["relay_pair_teardowns"] += 1
                self._close_tunnel_pair(src_writer, dst)
                return
            if not chunk:
                # src EOF — relay the half-close. ``write_eof`` can
                # legitimately fail or be unsupported (transport
                # already closing after a concurrent sibling teardown;
                # TLS-wrapping transports report can_write_eof() ==
                # False); the fallback is full teardown, never a
                # silent park.
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                        self._stats["relay_eof_propagated"] += 1
                    else:
                        self._stats["relay_pair_teardowns"] += 1
                        self._close_tunnel_pair(src_writer, dst)
                except (OSError, RuntimeError, NotImplementedError):
                    self._stats["relay_pair_teardowns"] += 1
                    self._close_tunnel_pair(src_writer, dst)
                return
            # Pre-fix the counter was bumped BEFORE `dst.drain()`. If
            # drain raised (peer reset, broken pipe), the counter
            # had already recorded the chunk as "delivered" even
            # though the write never completed end-to-end. Audit
            # logs over-reported bytes-relayed; capacity-planning
            # off the bytes_c2u/bytes_u2c counters drifted up by
            # the size of every aborted final chunk.
            #
            # Move the increment AFTER successful drain. The
            # ConnectionResetError / BrokenPipeError branch returns
            # early without bumping so the count reflects "bytes
            # actually pushed through" rather than "bytes attempted".
            dst.write(chunk)
            try:
                await dst.drain()
            except (ConnectionResetError, BrokenPipeError):
                self._stats["relay_pair_teardowns"] += 1
                self._close_tunnel_pair(src_writer, dst)
                return
            counters[counter_key] += len(chunk)

    async def _supervise_relay(self, relay: asyncio.Future,
                               counters: dict) -> str | None:
        """Progress-aware absolute cap on an established tunnel.

        Waits for *relay* (the gathered ``_relay`` pair) to finish on
        its own (EOF, peer reset, per-direction idle) and returns
        ``None``; a relay exception propagates to the caller unchanged.
        When the cap condition fires — ``total_timeout`` elapsed AND no
        relay progress within the last idle window — the relay pair is
        cancelled and the reason string is returned.

        Security posture — why the cap exists and why progress-aware
        is consistent with it:

        * The absolute cap is a DoS bound on hostile tunnels, not a
          lifetime policy for healthy ones. The per-direction idle
          timeout in :meth:`_relay` already reaps tunnels that go
          silent, but its read-side timer cannot see a stuck
          ``dst.drain()`` — a peer that accepts a chunk into the
          kernel buffer and then never reads parks the writing
          direction forever with zero progress and no idle read to
          trip. Without the cap such a tunnel holds two sockets plus
          relay state indefinitely. That hard ceiling remains: a
          no-progress tunnel dies once the cap elapses, and a tunnel
          that stalls after the cap dies within about two idle windows
          of its last progress (sampling granularity below).
        * A tunnel still making progress past the cap is, by
          definition, live traffic to a gate-1/gate-2-vetted upstream
          (allowlisted hostname, resolved-IP checked at CONNECT).
          Severing it buys no containment — the client simply
          reconnects and the transferred-bytes budget resets — while
          it reliably breaks the legitimate long-lived case: pooled
          LLM connections carry multi-hour request streams (observed
          35-48MB per tunnel over a 12h audit) and a mid-request sever
          forces a full retry at wall-clock and token cost. Operators
          tune client-side stream timeouts on the assumption the
          proxy is not the binding constraint on active transfers.
        * The resource-exhaustion bound is therefore unchanged in
          shape: to survive past the cap a tunnel must keep relaying
          bytes at least once per idle window, i.e. keep behaving like
          traffic. Idle-parked and drain-stuck tunnels cannot.

        Progress is sampled from the shared byte-counter dict at least
        once per idle window, so "no progress within the last idle
        window" is judged conservatively in the tunnel's favour — a
        byte relayed at any point between two samples credits the
        later sample's time. The idle width is re-read under
        ``_idle_timeout_lock`` each wake so ``update_idle_timeout``'s
        max-semantics widening applies to tunnels already in flight.
        """
        loop = asyncio.get_running_loop()
        started = loop.time()
        deadline = started + self._total_timeout
        last_seen = -1          # forces the first sample to set the baseline
        last_progress = started
        try:
            while True:
                now = loop.time()
                seen = counters["c2u"] + counters["u2c"]
                if seen != last_seen:
                    last_seen = seen
                    last_progress = now
                with self._idle_timeout_lock:
                    idle = self._idle_timeout
                if now >= deadline and now - last_progress >= idle:
                    relay.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await relay
                    return (
                        f"exceeded total_timeout={self._total_timeout:g}s "
                        f"with no relay progress in the last {idle:g}s"
                    )
                # Sleep to the next decision point: sample at least
                # once per idle window, and never oversleep the cap
                # deadline while it is still ahead.
                wait = idle if now >= deadline else min(idle, deadline - now)
                done, _ = await asyncio.wait({relay}, timeout=wait)
                if done:
                    relay.result()   # propagate relay exceptions
                    return None
        except BaseException:
            # Supervisor torn down (loop shutdown / handler cancelled)
            # or a relay exception propagating via result() — take the
            # relay pair down with us so no orphan task lingers.
            relay.cancel()
            # The gather's outcome must still be RETRIEVED: a
            # cancel-requested _GatheringFuture completes with
            # CancelledError set as its *exception* (not the cancelled
            # state), which arms the future's log-on-del flag. We are
            # unwinding on our own CancelledError here, so we cannot
            # await it — consume the outcome via done-callback instead.
            # Pre-fix, every tunnel alive at proxy stop() left one such
            # future behind, and its finalizer logged "_GatheringFuture
            # exception was never retrieved" through a logging stream
            # that was already closed ("I/O operation on closed file").
            relay.add_done_callback(_consume_abandoned_relay)
            raise

    async def _write_error(self, writer: asyncio.StreamWriter,
                           code: int, reason: str) -> None:
        body = f"HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        # Client may have hung up before the error line (OSError);
        # transport may be detached during loop shutdown (RuntimeError).
        with contextlib.suppress(OSError, RuntimeError):
            writer.write(body.encode("ascii"))
            await writer.drain()


def _consume_abandoned_relay(fut: asyncio.Future) -> None:
    """Retrieve a torn-down relay gather's outcome so nothing is left
    for the event-loop finalizer to log after the loop (and, under
    pytest, the capture stream) is gone. Runs as a done-callback:
    ``exception()`` is the retrieval; the value is deliberately
    dropped — the tunnel is already being dismantled."""
    if not fut.cancelled():
        fut.exception()


async def _read_raw_line(reader: asyncio.StreamReader, max_len: int,
                         timeout: float | None = None) -> bytes | None:
    """Read one CRLF-terminated line, max_len bytes (counting the
    CRLF); return the raw bytes WITHOUT the CRLF. None on
    error/EOF/overlong.

    The request-line caller ships these bytes to the confined parser
    worker UNDECODED — this process's handling of them is the CRLF
    delimiter and the length cap, nothing more.

    *timeout* is the read budget for THIS line; handshake callers pass
    the remaining slice of their absolute deadline so successive lines
    share one budget instead of each resetting a fresh window. Default
    (None) keeps the legacy per-call budget.
    """
    if timeout is None:
        timeout = _PROXY_CONNECT_TIMEOUT_S
    try:
        data = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout=timeout)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError,
            asyncio.TimeoutError):
        return None
    if len(data) > max_len:
        return None
    return data[:-2]


async def _read_line(reader: asyncio.StreamReader, max_len: int,
                     timeout: float | None = None) -> str | None:
    """Read one CRLF-terminated line, decoded. None on error/EOF.

    Header-drain variant of _read_raw_line: the drain loop only counts
    ``len(line)`` and checks for the empty terminator line — the
    decoded content is never otherwise interpreted (latin-1 is a
    byte-length-preserving bijection, so the count is the byte count).
    """
    raw = await _read_raw_line(reader, max_len, timeout)
    if raw is None:
        return None
    return raw.decode("latin-1")  # latin-1 never fails on bytes


# ----- module-level singleton API -----

def enforce_own_unix_lane(path: str) -> bool:
    """Enforce the lane at *path* if this process's running proxy owns it."""
    with _lock:
        return _instance is not None and _instance.enforce_unix_lane(path)


def get_proxy(
    allowed_hosts: Iterable[str],
    *,
    idle_timeout: float | None = None,
) -> EgressProxy:
    """Return the process-wide proxy singleton, creating it on first call.

    Additional calls mutate the allowlist in place (UNION semantics) and
    return the same serving instance. Thread-safe. Invalid caller inputs
    are rejected before changing existing configuration. A stopped proxy
    is retired before replacement; incomplete cleanup remains owned and
    raises RuntimeError so callers can retry rather than share a dying loop.
    New activation failures roll back the loop and its exact exit callback.

    *idle_timeout* widens the per-tunnel idle timeout via max semantics:
    on first call it overrides the default (300s); on subsequent calls
    it raises the singleton's timeout if the new value is higher.
    Callers that need longer tunnels (e.g. LLM thinking models) pass
    their own timeout; callers that don't care omit it and get the
    default or whatever a previous caller already raised it to.

    Upstream proxy autodetect: reads HTTPS_PROXY / https_proxy and
    NO_PROXY / no_proxy from the parent process env at FIRST-CALL time.
    If set, the singleton tunnels through that upstream for every
    outbound connection (except hosts matching NO_PROXY, which connect
    directly). This lets RAPTOR work inside corporate networks where
    direct egress is blocked but an outbound HTTPS proxy is mandatory.
    The upstream and no_proxy are captured once — subsequent env
    mutation doesn't reconfigure the running proxy.
    """
    global _instance
    # Consume and validate caller iterables before changing shared state.
    hosts = frozenset(host.lower() for host in allowed_hosts)
    if idle_timeout is not None:
        _positive_proxy_timeout(idle_timeout, "idle_timeout")
    with _lock:
        if _instance is not None and (_instance._stopping or not _instance.is_alive()):
            with contextlib.suppress(OSError, ValueError):
                logger.warning(
                    "egress proxy: retiring a stopped or stopping singleton before replacement")
            _retire_proxy_locked()

        if _instance is None:
            import os as _os
            # Fall back through the whole conventional family: an
            # HTTP_PROXY-only or ALL_PROXY-only host is still a
            # mandatory-proxy host, and every value here is an HTTP
            # CONNECT-capable proxy URL usable for our tunnels.
            upstream = _operator_proxy_url()
            no_proxy = (_os.environ.get("NO_PROXY")
                        or _os.environ.get("no_proxy"))
            # bool(env_var) treats any non-empty string as truthy,
            # so RAPTOR_PROXY_AUDIT_ENFORCE=0 / false / no / off all
            # accidentally enabled strict mode. That's the fail-SAFE
            # direction (the operator gets MORE security than they
            # asked for), but it contradicts the standard env-var
            # convention and confuses anyone scripting against the
            # documented "=1" example. Allowlist the truthy spellings
            # explicitly; everything else (including "0" / "false" /
            # the absent var) leaves audit-mode in its default log-
            # only behaviour.
            _enforce_raw = _os.environ.get(
                "RAPTOR_PROXY_AUDIT_ENFORCE", "",
            ).strip().lower()
            audit_enforce = _enforce_raw in ("1", "true", "yes", "on")
            kwargs: _ProxyIdleOptions = (
                {"idle_timeout": idle_timeout} if idle_timeout is not None else {})
            candidate = EgressProxy(hosts, upstream_proxy=upstream,
                                    no_proxy=no_proxy, audit_enforce=audit_enforce,
                                    **kwargs)
            try:
                # Keep the exact callable, even if stop is later wrapped.
                # Set it before registration so partial registration failures
                # can also be undone without touching another owner's hook.
                candidate._exit_callback = candidate.stop
                atexit.register(candidate._exit_callback)
                _instance = candidate
                _install_sigterm_cleanup()
                if upstream:
                    with contextlib.suppress(OSError, ValueError):
                        logger.info(
                            "egress proxy: tunnelling via upstream %s:%s%s (no_proxy=%s)",
                            *(candidate._upstream or ("?", "?")),
                            " with a login" if candidate._upstream_login else "",
                            no_proxy or 'none')
                if candidate._stopping or not candidate.is_alive():
                    raise RuntimeError(
                        'egress proxy stopped during activation; retry acquisition')
            except BaseException as failure:
                # Failed startup stays owned until its loop is confirmed
                # closed. Retained candidates are marked non-serving before
                # cleanup, and a later acquisition retries their retirement.
                _instance = candidate
                candidate._stopping = True
                try:
                    _retire_proxy_locked()
                except BaseException as cleanup_failure:
                    failure.add_note(
                        "proxy cleanup retained for retry: " + type(cleanup_failure).__name__)
                raise
        else:
            # A worker-thread first call cannot install a native signal
            # handler. Retry when a later main-thread caller reuses it.
            _install_sigterm_cleanup()
            _instance.add_hosts(hosts)
            if idle_timeout is not None:
                _instance.update_idle_timeout(idle_timeout)
            if _instance._stopping or not _instance.is_alive():
                raise RuntimeError(
                    "egress proxy stopped during acquisition; retry after cleanup")
        return _instance


def _retire_proxy_locked() -> None:
    """Release only a fully stopped singleton; caller holds _lock.

    Explicit stop and the bound atexit callback do not alter the callback
    registry. Detach here, during normal acquisition/reset, avoiding changes
    to atexit registrations from inside an exit callback.
    """
    global _instance
    instance = _instance
    if instance is None:
        return
    instance._stopping = True
    cleanup_error = None
    try:
        instance.stop(drain_timeout=0)
    except Exception as exc:  # a dead instance may have damaged teardown state
        cleanup_error = exc
    loop = instance._loop
    if instance.is_alive() or loop is not None and not loop.is_closed():
        raise RuntimeError(
            "previous egress proxy cleanup is incomplete; retry after it stops") from cleanup_error
    callback = instance._exit_callback
    if callback is not None:
        atexit.unregister(callback)
        instance._exit_callback = None
    _instance = None


def _reset_for_tests() -> None:
    """Tear down the singleton and join its thread. Test-only."""
    with _lock:
        _retire_proxy_locked()
