"""End-of-run egress summary derived from proxy-events.jsonl.

Aggregates proxy connection events by host and result, writes a
machine-readable ``egress-summary.json`` alongside the run output, and
emits a one-line INFO log so operators get immediate egress visibility
without reading the raw event log.

Best-effort: any failure is swallowed — the summary is a convenience
artefact, not a trust boundary (triage owns that).
"""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path
import sys
from typing import Any

from core.sandbox import own_connections
from core.startup import air_gap
from core.sandbox.proxy import PROXY_EVENTS_FILENAME
from core.sandbox.evidence import _unique_evidence_object
from core.security.capped_read import read_capped
from core.security.log_sanitisation import sanitise_exception_message, sanitise_for_terminal

EGRESS_SUMMARY_FILE = "egress-summary.json"

_MAX_LINES = 200_000
_MAX_INPUT_BYTES = 64 * 1024 * 1024
_MAX_LINE_CHARS = 1 * 1024 * 1024

_CONTROL_PLANE_RESULTS = frozenset({"buffer_overflow", "parser_jail_degraded"})

# `denied` is strictly "the tunnel was refused". Audit-mode
# `would_deny_*` signals are counted separately: in log-and-allow
# audit mode the same tunnel ALSO records an `allowed` event with live
# byte counters, so rolling the signal into `denied` both misstated
# what the proxy did and double-counted the connection. A would-deny
# event whose `audit_enforce` flag is set (log-AND-deny audit mode)
# WAS refused, so it joins `denied`.
_DENIED_PREFIX = "denied_"
_WOULD_DENY_PREFIX = "would_deny_"

_FAILED_RESULTS = frozenset({
    "dns_failed", "upstream_failed", "timed_out",
    "bad_request", "handler_error", "refused_capacity", "parser_unavailable",
})

log = logging.getLogger(__name__)


def _read_proxy_events(
    run_dir: Path, *, issues: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Read bounded JSONL and retain loss reasons; does not verify MACs."""
    if issues is None:
        issues = set()
    data = read_capped(run_dir / PROXY_EVENTS_FILENAME, _MAX_INPUT_BYTES)
    if data is None:
        return []
    events: list[dict[str, Any]] = []
    # Preserve universal newlines while deferring UTF-8 validation to each
    # record. Strict decoding in TextIOWrapper can discard valid neighbors
    # in the same buffer; replacement decoding would invent event content.
    # The input cap bounds even a single long line; the character cap keeps
    # oversized records out of the JSON decoder.
    with io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="surrogateescape") as fh:
        for i, line in enumerate(fh):
            if i >= _MAX_LINES:
                issues.add("line_limit")
                break
            if len(line) > _MAX_LINE_CHARS:
                issues.add("oversized_record")
                continue
            line = line.strip()
            if not line:
                continue
            try:
                # Invalid source bytes survived only as surrogate escapes.
                # Reject them before parsing, without altering valid Unicode.
                line.encode("utf-8")
                obj = json.loads(line, object_pairs_hook=_unique_evidence_object)
                if isinstance(obj, dict):
                    events.append(obj)
                else:
                    issues.add("nonobject_record")
            except (ValueError, RecursionError):
                issues.add("malformed_record")
                continue
    return events


def _valid_proxy_event(event: dict[str, Any]) -> bool:
    """Keep malformed fields from invalidating the rest of the summary."""
    result = event.get("result")
    if not isinstance(result, str) or not result:
        return False
    host = event.get("host")
    if host is not None and not isinstance(host, str):
        return False
    port = event.get("port")
    # Refused requests may report an out-of-range integer port; retain
    # that diagnostic rather than enforcing CONNECT policy here.
    if port is not None and type(port) is not int:
        return False
    for field in ("bytes_u2c", "bytes_c2u"):
        count = event.get(field)
        if count is not None and (type(count) is not int or count < 0):
            return False
    return True


def summarise_egress(run_dir: Path) -> dict[str, Any] | None:
    """Aggregate usable events, with optional known-input-loss metadata.

    Returns None when no connection events are usable. Partial results add
    input_incomplete/input_issues; absence of these fields is not provenance
    verification or proof that the producer captured every connection.
    """
    issues: set[str] = set()
    raw_events = _read_proxy_events(run_dir, issues=issues)
    if not raw_events:
        return None

    events = []
    for event in raw_events:
        if not _valid_proxy_event(event):
            issues.add("malformed_fields")
            continue
        if event["result"] == "buffer_overflow":
            issues.add("producer_overflow")
        if event["result"] not in _CONTROL_PLANE_RESULTS:
            events.append(event)
    if not events:
        return None

    by_host: dict[tuple[str | None, int | None], dict[str, Any]] = {}
    # Keep display order in reasons while avoiding repeated linear scans.
    reasons_seen: dict[tuple[str | None, int | None], set[str]] = {}
    total_allowed = 0
    total_denied = 0
    total_failed = 0
    total_bytes_in = 0
    total_bytes_out = 0
    # Upstream-path tunnels gate 2 never screened: local DNS failure
    # on an exact-pinned host took the documented fail-open forward.
    # Overlaps `allowed` (an unvetted tunnel that egressed counts in
    # both) — a vetting-coverage dimension, not a verdict.
    total_unvetted = 0
    total_would_deny = 0

    for ev in events:
        result = ev.get("result")
        # Establish identity before formatting an absent host for display.
        raw_host = ev.get("host") or None
        host = raw_host if raw_host is not None else "<unknown>"
        port = ev.get("port")
        key = (raw_host, port)

        if key not in by_host:
            reasons_seen[key] = set()
            by_host[key] = {
                "host": host,
                "port": port,
                "allowed": 0,
                "denied": 0,
                "would_deny": 0,
                "failed": 0,
                "bytes_in": 0,
                "bytes_out": 0,
                "reasons": [],
            }

        entry = by_host[key]
        b_in = ev.get("bytes_u2c", 0) or 0
        b_out = ev.get("bytes_c2u", 0) or 0

        if result == "allowed":
            entry["allowed"] += 1
            total_allowed += 1
        elif result and result.startswith(_DENIED_PREFIX):
            entry["denied"] += 1
            total_denied += 1
            if result not in reasons_seen[key]:
                reasons_seen[key].add(result)
                entry["reasons"].append(result)
        elif result and result.startswith(_WOULD_DENY_PREFIX):
            # audit_enforce=True is log-AND-deny: that tunnel WAS
            # refused. Absent/false means log-and-allow — the signal
            # overlays a connection that also records its real
            # outcome (usually `allowed`), so it must not join
            # `denied` or the connection total.
            if ev.get("audit_enforce"):
                entry["denied"] += 1
                total_denied += 1
            else:
                entry["would_deny"] += 1
                total_would_deny += 1
            if result not in reasons_seen[key]:
                reasons_seen[key].add(result)
                entry["reasons"].append(result)
        elif result in _FAILED_RESULTS:
            entry["failed"] += 1
            total_failed += 1
            if result not in reasons_seen[key]:
                reasons_seen[key].add(result)
                entry["reasons"].append(result)
        else:
            entry["failed"] += 1
            total_failed += 1

        entry["bytes_in"] += b_in
        entry["bytes_out"] += b_out
        total_bytes_in += b_in
        total_bytes_out += b_out
        if ev.get("vet") == "skipped_local_dns_failure":
            total_unvetted += 1

    unique_hosts = {host for host, _port in by_host if host is not None}

    # would_deny is excluded from the connection total: a log-and-allow
    # audit signal rides a connection whose real outcome is already
    # counted (the companion `allowed` event), so including it would
    # count one tunnel twice.
    total = total_allowed + total_denied + total_failed
    summary = {
        "total_connections": total,
        "allowed": total_allowed,
        "denied": total_denied,
        "would_deny": total_would_deny,
        "failed": total_failed,
        "unvetted": total_unvetted,
        "unique_hosts": len(unique_hosts),
        "total_bytes_in": total_bytes_in,
        "total_bytes_out": total_bytes_out,
        "hosts": sorted(by_host.values(), key=lambda e: e["host"]),
    }
    if issues:
        summary["input_incomplete"] = True
        summary["input_issues"] = sorted(issues)
    return summary


def _format_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    unit, suffix = (1024, "KiB") if n < 1024 * 1024 else (1024 * 1024, "MiB")
    # Round to one decimal with ties to even, without converting counts
    # to float: valid JSON integers may exceed the float range.
    tenths, remainder = divmod(n * 10, unit)
    if remainder * 2 > unit or (remainder * 2 == unit and tenths % 2):
        tenths += 1
    return f"{tenths // 10}.{tenths % 10} {suffix}"


#: What a run without connections of sandboxed programs records.
_NONE = {**dict.fromkeys((
    "total_connections", "allowed", "denied", "would_deny", "failed", "unvetted", "unique_hosts",
    "total_bytes_in", "total_bytes_out"), 0), "hosts": []}


def _damaged(run_dir: Path) -> bool:
    """Whether the record holds something that cannot be read."""
    issues: set[str] = set()
    events = _read_proxy_events(run_dir, issues=issues)
    return bool(issues) or not all(map(_valid_proxy_event, events))


def _in_subfolders(run_dir: Path) -> dict[str, dict[str, Any]]:
    """What sandboxed programs did whose records are in a folder of their own in the run."""
    found = {}
    for folder in sorted(run_dir.iterdir()):
        if folder.is_symlink() or not (folder / PROXY_EVENTS_FILENAME).is_file():
            continue
        part = summarise_egress(folder)
        if part is None and _damaged(folder):
            part = {**_NONE, "input_incomplete": True}
        if part is not None:
            found[folder.name] = part
    return found


def _air_gap(summary: dict[str, Any]) -> dict[str, Any]:
    """What the run may say about the air gap mode. Never more than was recorded."""
    own = summary["raptor"]
    parts = [summary, *summary.get("subfolders", {}).values()]
    elsewhere = [row for part in (*parts, own) for row in part["hosts"]
                 if (row.get("connected") or row.get("allowed"))
                 and not air_gap.is_this_computer(str(row.get("host")))]
    refused = sum(part["denied"] for part in parts) + own["refused"]
    if elsewhere:
        names = ", ".join(sorted({str(row.get("host")) for row in elsewhere}))
        statement = f"Air gap mode did not hold: there were connections to {names}."
    elif any(part.get("input_incomplete") for part in parts) or own["unreadable_records"] or own["not_listed"]:
        statement = "Air gap mode: not proven for this run, because the record of connections has gaps."
    else:
        statement = (f"Air gap mode: RAPTOR recorded no connection to another computer, and {refused} refused "
                     f"attempt{'' if refused == 1 else 's'}. Not covered: containers, compiled "
                     "libraries, and what your model server does.")
    if summary.get("includes_earlier_runs"):
        statement += " This also counts earlier runs in the same output folder."
    return {"set_by": air_gap.source(), "refused": refused, "other_computers_reached": bool(elsewhere),
            "statement": sanitise_for_terminal(statement, max_len=1000)}


def _had_earlier_run(output_dir: Path) -> bool:
    from core.run.metadata import HAD_EARLIER_RUN, load_run_metadata
    return (load_run_metadata(output_dir) or {}).get(HAD_EARLIER_RUN) is True


def _log_own(own: dict[str, Any]) -> None:
    if own["hosts"]:
        names = list(dict.fromkeys(row["host"] for row in own["hosts"]))
        log.info("egress of RAPTOR itself: %d connection(s), %s in / %s out, to %s",
                 own["connected"], _format_bytes(own["bytes_in"]), _format_bytes(own["bytes_out"]),
                 sanitise_for_terminal(", ".join(names), max_len=500))
    if own["unreadable_records"] or own["not_listed"]:
        log.warning("egress of RAPTOR itself: the record is not complete (%d unreadable file(s), "
                    "%d connection(s) not listed)", own["unreadable_records"], own["not_listed"])


def finalize_egress_summary(output_dir: Path) -> dict[str, Any] | None:
    """Summarise, persist, and log egress activity for a completed run.

    Called from ``complete_run`` (and the fail/cancel paths) in
    ``core.run.metadata``.  Best-effort: never raises.
    """
    output_dir = Path(output_dir)
    try:
        own_connections.write(output_dir)
        own = own_connections.collect(output_dir)
        sandboxed = summarise_egress(output_dir)
        summary = {**(sandboxed or _NONE), "raptor": own}

        if sandboxed is None and _damaged(output_dir):
            summary["input_incomplete"] = True  # A record without one usable connection is not a zero.

        if subfolders := _in_subfolders(output_dir):
            summary["subfolders"] = subfolders

        if _had_earlier_run(output_dir):
            summary["includes_earlier_runs"] = True
            log.info("egress: the numbers also count earlier runs in this output folder. "
                     "Use a new folder for a record of one run.")

        if air_gap.is_on():
            summary["air_gap"] = _air_gap(summary)
            print(f"RAPTOR: {summary['air_gap']['statement']}", file=sys.stderr)

        from core.json import save_json
        out_path = output_dir / EGRESS_SUMMARY_FILE
        # save_json's encoder stringifies non-JSON types, matching the
        # previous explicit default=str.
        save_json(out_path, summary)
        _log_own(own)
        if sandboxed is None:
            return summary

        if summary.get("input_incomplete"):
            log.warning(
                "egress summary uses partial input (%s); "
                "counts cover accepted records only",
                ", ".join(summary["input_issues"]),
            )

        denied = summary["denied"]
        failed = summary["failed"]
        would_deny = summary.get("would_deny", 0)
        unvetted = summary.get("unvetted", 0)
        hosts = summary["unique_hosts"]
        bytes_in = _format_bytes(summary["total_bytes_in"])
        bytes_out = _format_bytes(summary["total_bytes_out"])
        total = summary["total_connections"]

        parts = []
        if denied:
            parts.append(f"{denied} denied")
        if failed:
            parts.append(f"{failed} failed")
        if would_deny:
            # Audit-mode signals on connections that actually
            # egressed — distinct from `denied` (refused tunnels).
            parts.append(f"{would_deny} audit would-deny")
        if unvetted:
            # Gate 2 never screened these tunnels (exact-pinned host,
            # local DNS failure): operators should see the coverage
            # gap without opening the JSON.
            parts.append(f"{unvetted} unvetted")
        if not parts:
            log.info(
                "egress: %d connection(s) to %d host(s), %s in / %s out"
                " → %s",
                total, hosts, bytes_in, bytes_out, sanitise_for_terminal(str(out_path)),
            )
        else:
            log.info(
                "egress: %d connection(s) to %d host(s) (%s),"
                " %s in / %s out → %s",
                total, hosts, ", ".join(parts),
                bytes_in, bytes_out, sanitise_for_terminal(str(out_path)),
            )
        return summary
    except Exception as exc:  # noqa: BLE001 — never fail lifecycle
        # A raw traceback can reintroduce path/error control bytes after
        # sanitizing the message. Retain bounded exception context instead.
        log.debug(
            "finalize_egress_summary failed for %s: %s: %s",
            sanitise_for_terminal(str(output_dir)), type(exc).__name__,
            sanitise_exception_message(exc),
        )
        return None
