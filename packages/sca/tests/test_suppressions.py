"""Tests for ``packages.sca.suppressions``."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any, Dict, List

from core.testing.processes import run_in_process_group as _run_memory_process

from packages.sca.suppressions import (
    SUPPRESS_FILENAME,
    SuppressionEntry,
    apply,
    load,
)


def _row(
    finding_id: str = "sca:vuln:npm:lodash@4.17.4:GHSA-jf85-cpcp-j695",
    ecosystem: str = "npm",
    name: str = "lodash",
    version: str = "4.17.4",
    advisory_id: str = "GHSA-jf85-cpcp-j695",
    aliases: List[str] | None = None,
) -> Dict[str, Any]:
    return {
        "id": finding_id,
        "finding_id": finding_id,
        "vuln_type": "sca:vulnerable_dependency",
        "severity": "critical",
        "sca": {
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "advisory": {
                "id": advisory_id,
                "aliases": aliases or [],
            },
        },
    }


def _write(tmp_path: Path, body: str) -> Path:
    p = tmp_path / SUPPRESS_FILENAME
    p.write_text(body, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def test_load_returns_empty_for_missing_file(tmp_path: Path) -> None:
    assert load(tmp_path / SUPPRESS_FILENAME) == []


def test_load_well_formed_entry(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 1
suppressions:
  - finding_id: sca:vuln:npm:lodash@4.17.4:GHSA-jf85-cpcp-j695
    reason: isolated to tests
""")
    entries = load(p)
    assert len(entries) == 1
    assert entries[0].finding_id == "sca:vuln:npm:lodash@4.17.4:GHSA-jf85-cpcp-j695"
    assert entries[0].reason == "isolated to tests"


def test_load_rejects_unsupported_version(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 99
suppressions:
  - finding_id: x
    reason: y
""")
    assert load(p) == []


def test_load_rejects_entry_without_reason(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 1
suppressions:
  - finding_id: x
""")
    assert load(p) == []


def test_load_rejects_entry_without_match_keys(tmp_path: Path) -> None:
    """An entry with only `reason` would suppress everything — refuse."""
    p = _write(tmp_path, """
version: 1
suppressions:
  - reason: catch-all
""")
    assert load(p) == []


def test_load_parses_expires_iso_date(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 1
suppressions:
  - advisory_id: GHSA-x
    reason: temporary
    expires: 2026-12-31
""")
    entries = load(p)
    assert entries[0].expires == date(2026, 12, 31)


def test_load_parses_expires_iso_datetime_string(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 1
suppressions:
  - advisory_id: GHSA-x
    reason: t
    expires: "2026-12-31T00:00:00Z"
""")
    entries = load(p)
    assert entries[0].expires == date(2026, 12, 31)


def test_load_rejects_unparseable_expires(tmp_path: Path) -> None:
    """Fail safe: the operator wrote a time-boxed waiver. Loading it
    with ``expires=None`` would make the suppression PERMANENT —
    reject the entry so the finding stays visible."""
    p = _write(tmp_path, """
version: 1
suppressions:
  - advisory_id: GHSA-x
    reason: t
    expires: not-a-date
""")
    assert load(p) == []


def test_load_rejects_non_iso_expires(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 1
suppressions:
  - advisory_id: GHSA-x
    reason: time-boxed waiver
    expires: "12/31/2026"
""")
    assert load(p) == []


def test_load_rejects_iso_shaped_invalid_expires(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 1
suppressions:
  - advisory_id: GHSA-x
    reason: t
    expires: "2026-13-45"
""")
    assert load(p) == []


def test_load_bad_expires_entry_does_not_poison_siblings(tmp_path: Path) -> None:
    p = _write(tmp_path, """
version: 1
suppressions:
  - advisory_id: GHSA-bad
    reason: bad date
    expires: "12/31/2026"
  - advisory_id: GHSA-good
    reason: fine
    expires: 2026-12-31
""")
    entries = load(p)
    assert [e.advisory_id for e in entries] == ["GHSA-good"]
    assert entries[0].expires == date(2026, 12, 31)


def test_load_handles_malformed_yaml(tmp_path: Path) -> None:
    p = _write(tmp_path, "[: malformed :")
    assert load(p) == []


def test_load_handles_top_level_list(tmp_path: Path) -> None:
    p = _write(tmp_path, "- just\n- a list\n")
    assert load(p) == []


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def test_finding_id_match() -> None:
    e = SuppressionEntry(
        reason="t",
        finding_id="sca:vuln:npm:lodash@4.17.4:GHSA-jf85-cpcp-j695",
    )
    assert e.matches(_row()) is True
    assert e.matches(_row(finding_id="other")) is False


def test_advisory_id_matches_primary_or_alias() -> None:
    e = SuppressionEntry(reason="t", advisory_id="CVE-2019-10744")
    # Primary id miss but alias hit.
    assert e.matches(_row(aliases=["CVE-2019-10744"])) is True
    # Total miss.
    assert e.matches(_row(advisory_id="GHSA-other", aliases=[])) is False


def _merged_row(members: List[Dict[str, Any]]) -> Dict[str, Any]:
    row = _row(advisory_id=members[0]["id"], aliases=members[0]["aliases"])
    row["sca"]["all_advisories"] = members
    return row


def test_advisory_id_must_identify_every_merged_member() -> None:
    """On an alias-merged row the suppressed id must appear in every
    member's own id/alias set; a member that does not carry it keeps
    the finding visible. A crafted record aliasing both a suppressed id
    and a genuine new advisory therefore cannot drag the genuine one
    under the existing suppression."""
    e = SuppressionEntry(reason="t", advisory_id="RUSTSEC-2020-0001")
    bridge = _merged_row([
        {"id": "RUSTSEC-2020-0001", "aliases": []},
        {"id": "GHSA-bridge", "aliases": ["RUSTSEC-2020-0001", "GHSA-new"]},
        {"id": "GHSA-new", "aliases": []},
    ])
    assert e.matches(bridge) is False


def test_advisory_id_covers_mutual_alias_pair() -> None:
    pair = _merged_row([
        {"id": "GHSA-x", "aliases": ["RUSTSEC-2025-0023"]},
        {"id": "RUSTSEC-2025-0023", "aliases": ["GHSA-x"]},
    ])
    for suppressed_id in ("GHSA-x", "RUSTSEC-2025-0023"):
        e = SuppressionEntry(reason="t", advisory_id=suppressed_id)
        assert e.matches(pair) is True


def test_advisory_id_matching_is_case_insensitive() -> None:
    pair = _merged_row([
        {"id": "GHSA-case", "aliases": ["rustsec-2025-0099"]},
        {"id": "RUSTSEC-2025-0099", "aliases": ["GHSA-case"]},
    ])
    e = SuppressionEntry(reason="t", advisory_id="RUSTSEC-2025-0099")
    assert e.matches(pair) is True


def test_finding_id_must_identify_every_merged_member() -> None:
    """A finding_id entry embeds the representative advisory's id; on a
    merged row every member must carry that id, or a crafted bridge
    could hide a newcomer inside a previously suppressed finding_id."""
    row = _merged_row([
        {"id": "GHSA-jf85-cpcp-j695", "aliases": []},
        {"id": "GHSA-bridge",
         "aliases": ["GHSA-jf85-cpcp-j695", "RUSTSEC-2026-0777"]},
        {"id": "RUSTSEC-2026-0777", "aliases": []},
    ])
    e = SuppressionEntry(
        reason="t",
        finding_id="sca:vuln:npm:lodash@4.17.4:GHSA-jf85-cpcp-j695",
    )
    assert e.matches(row) is False
    covered = _merged_row([
        {"id": "GHSA-jf85-cpcp-j695", "aliases": ["RUSTSEC-2026-0778"]},
        {"id": "RUSTSEC-2026-0778", "aliases": ["GHSA-jf85-cpcp-j695"]},
    ])
    assert e.matches(covered) is True


def test_finding_id_matches_advisory_less_rows() -> None:
    """Hygiene-style rows carry no advisory block; a finding_id entry
    matches them on the id alone."""
    e = SuppressionEntry(
        reason="t", finding_id="sca:hygiene:loose_pin:npm:lodash:/x",
    )
    row = {
        "id": "sca:hygiene:loose_pin:npm:lodash:/x",
        "finding_id": "sca:hygiene:loose_pin:npm:lodash:/x",
        "vuln_type": "sca:hygiene:loose_pin",
        "severity": "low",
        "sca": {"ecosystem": "npm", "name": "lodash"},
    }
    assert e.matches(row) is True


def test_ecosystem_name_match_ignores_version_when_unset() -> None:
    e = SuppressionEntry(reason="t", ecosystem="npm", name="lodash")
    assert e.matches(_row(version="4.17.4")) is True
    assert e.matches(_row(version="4.17.21")) is True
    assert e.matches(_row(name="other")) is False


def test_ecosystem_name_version_all_three_required() -> None:
    e = SuppressionEntry(
        reason="t", ecosystem="npm", name="lodash", version="4.17.4",
    )
    assert e.matches(_row(version="4.17.4")) is True
    assert e.matches(_row(version="4.17.21")) is False


def test_empty_match_keys_never_match() -> None:
    """Defensive — load() rejects this shape, but if it ever sneaks
    through (programmatically constructed), the entry must not match."""
    e = SuppressionEntry(reason="bare")
    assert e.matches(_row()) is False


# ---------------------------------------------------------------------------
# apply() overlay
# ---------------------------------------------------------------------------

def test_apply_marks_matching_row_suppressed() -> None:
    rows = [_row()]
    n = apply(rows, [SuppressionEntry(reason="ok",
                                       advisory_id="GHSA-jf85-cpcp-j695")])
    assert n == 1
    assert rows[0]["suppressed"] is True
    assert rows[0]["suppression_reason"] == "ok"
    assert rows[0]["sca"]["suppressed"] is True


def test_apply_skips_already_suppressed() -> None:
    rows = [{**_row(), "suppressed": True, "suppression_reason": "earlier"}]
    n = apply(rows, [SuppressionEntry(reason="later",
                                       advisory_id="GHSA-jf85-cpcp-j695")])
    assert n == 0
    assert rows[0]["suppression_reason"] == "earlier"


def test_apply_first_match_wins() -> None:
    """Two matching entries — the first one in the list takes effect."""
    rows = [_row()]
    apply(rows, [
        SuppressionEntry(reason="first", advisory_id="GHSA-jf85-cpcp-j695"),
        SuppressionEntry(reason="second", ecosystem="npm", name="lodash"),
    ])
    assert rows[0]["suppression_reason"] == "first"


def test_apply_skips_expired_entries() -> None:
    """An entry that's expired before today's date is silently ignored."""
    rows = [_row()]
    n = apply(
        rows,
        [SuppressionEntry(reason="t", advisory_id="GHSA-jf85-cpcp-j695",
                          expires=date(2024, 1, 1))],
        today=date(2026, 6, 1),
    )
    assert n == 0
    assert "suppressed" not in rows[0]


def test_apply_includes_entries_expiring_today() -> None:
    """Boundary: today == expires is still in-window."""
    rows = [_row()]
    apply(
        rows,
        [SuppressionEntry(reason="t", advisory_id="GHSA-jf85-cpcp-j695",
                          expires=date(2026, 6, 1))],
        today=date(2026, 6, 1),
    )
    assert rows[0]["suppressed"] is True


def test_apply_returns_count_and_does_not_mutate_input_entries() -> None:
    rows = [_row(), _row(advisory_id="GHSA-other"), _row()]
    entries = [SuppressionEntry(reason="r",
                                 advisory_id="GHSA-jf85-cpcp-j695")]
    n = apply(rows, entries)
    assert n == 2  # rows 0 and 2 match, row 1 doesn't


def test_apply_no_entries_no_changes() -> None:
    rows = [_row()]
    assert apply(rows, []) == 0
    assert "suppressed" not in rows[0]


# ---------------------------------------------------------------------------
# Hostile-overlay read substrate: bounded, never symlink-following
# ---------------------------------------------------------------------------

def _run_suppression_memory_proof(tmp_path):
    """Measure the real overlay refusal without consuming a caller trace."""
    import subprocess
    import sys

    from core.testing.standalone_cli import standalone_cli_env

    root = Path(__file__).resolve().parents[3]
    script = """\
import sys
import tracemalloc
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from pytest import MonkeyPatch
from core.testing.state_isolation import pin_user_state_dirs
from core.testing.module_views import module_function_view
from packages.sca import suppressions as producer
from packages.sca.tests import test_suppressions as native
assert not tracemalloc.is_tracing()
assert producer._HAS_YAML and producer._yaml is not None
owned = Path(sys.argv[2])
read_calls = []
real_read = producer.read_bounded
def observe_read(path, **kwargs):
    result = real_read(path, **kwargs)
    read_calls.append((path, kwargs, result, path.stat().st_size))
    return result
load_view = module_function_view(producer, bindings={"read_bounded": observe_read})
test_view = module_function_view(native, bindings={"load": load_view.load})
assert load_view.load.__code__ is producer.load.__code__
assert test_view.test_load_refuses_oversized_overlay_without_reading_it.__code__ is native.test_load_refuses_oversized_overlay_without_reading_it.__code__
with MonkeyPatch.context() as patch:
    pin_user_state_dirs(patch, owned / "memory-child-state")
    test_view.test_load_refuses_oversized_overlay_without_reading_it(owned)
assert read_calls == [(owned / ".raptor-sca-suppress.yml", {"follow_symlinks": False}, None, 60 * 1024 * 1024)]
print("suppression-memory-proof-ok")
"""
    with standalone_cli_env() as env:
        result = _run_memory_process(
            [sys.executable, "-I", "-c", script, str(root), str(tmp_path)],
            timeout=30, env=env, cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "suppression-memory-proof-ok", result.stdout


def test_load_refuses_oversized_overlay_without_reading_it(
    tmp_path: Path,
) -> None:
    """The overlay ships in the scanned tree: a multi-GB committed
    file (packfile-cheap) must be refused by stat, not slurped —
    pre-fix a 122 MB overlay allocated ~246 MB before returning."""
    import tracemalloc

    if tracemalloc.is_tracing():
        _run_suppression_memory_proof(tmp_path)
        return

    p = tmp_path / ".raptor-sca-suppress.yml"
    with p.open("wb") as fh:
        fh.truncate(60 * 1024 * 1024)       # sparse: cheap to create
    try:
        tracemalloc.start()
        entries = load(p)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert entries == []
    assert peak < 10 * 1024 * 1024


def test_load_refuses_symlinked_overlay(tmp_path: Path) -> None:
    """A committed symlink (``.raptor-sca-suppress.yml -> <operator
    file>``) must not be followed — pre-fix the target's bytes were
    read, parsed, and quoted into warnings."""
    outside = tmp_path / "outside"
    outside.mkdir()
    real = outside / "operator.yml"
    real.write_text(
        "version: 1\n"
        "suppressions:\n"
        "  - advisory_id: GHSA-x\n"
        "    reason: operator file reached through the symlink\n",
        encoding="utf-8",
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    link = repo / ".raptor-sca-suppress.yml"
    link.symlink_to(real)
    assert load(link) == []


def test_load_missing_file_is_quiet_empty(tmp_path: Path, caplog) -> None:
    """No overlay is the common case — no warning noise."""
    import logging as _logging

    with caplog.at_level(_logging.WARNING, logger="packages.sca.suppressions"):
        assert load(tmp_path / ".raptor-sca-suppress.yml") == []
    assert not caplog.records
