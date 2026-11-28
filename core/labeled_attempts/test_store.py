"""LabeledAttempt store tests — write/read across the three-tier pool."""

from __future__ import annotations

from core.testing.threads import retiring_threads

import sys
from pathlib import Path

import pytest

# parents[3] = repo root

import core.labeled_attempts.store as _os_fault_consumer
from core.testing.module_bindings import patch_module_attribute


REPO = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(REPO))

from core.labeled_attempts import (
    LabeledAttempt,
    Outcome,
    SandboxEvidence,
    bundled_corpus_path,
    find_by_cwe,
    find_by_finding_signature,
    global_pool_path,
    project_pool_path,
    read_all,
    write,
)
from core.labeled_attempts.store import (
    find_by_failure_mode,
)
from core.labeled_attempts.types import FailureMode

# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------


def _make_attempt(
    finding_id: str = "FND-001",
    finding_signature: str = "deadbeef" * 4,
    cwe: str = "CWE-787",
    outcome: Outcome = "success",
    timestamp: str = "2026-06-03T14:05:32+00:00",
    failure_mode: FailureMode | None = None,
) -> LabeledAttempt:
    return LabeledAttempt(
        finding_id=finding_id,
        finding_signature=finding_signature,
        cwe=cwe,
        outcome=outcome,
        sandbox_evidence=SandboxEvidence(
            bytes_hash="a" * 64,
            bytes_len=128,
            observed_outcome="flag_captured",
        ),
        producing_model="claude-haiku-4-5",
        prompt_version="v3",
        tools_used=("find_symbol",),
        iterations=8,
        cost_usd=0.12,
        timestamp=timestamp,
        failure_mode=failure_mode,
    )


@pytest.fixture
def project_dir(tmp_path):
    """A throwaway project directory."""
    d = tmp_path / "proj"
    d.mkdir()
    return d


@pytest.fixture
def isolated_global(monkeypatch, tmp_path):
    """Redirect ~/.raptor/labeled_attempts to a tmp path so tests don't
    pollute the real global pool. We monkeypatch HOME for the duration
    of the test."""
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    return fake_home / ".raptor" / "labeled_attempts"


# --------------------------------------------------------------------------
# Path helpers
# --------------------------------------------------------------------------


def test_bundled_corpus_path_uses_raptor_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
    expected = (
        tmp_path
        / "packages" / "llm_analysis" / "exploit_engine"
        / "eval" / "bundled_corpus"
    )
    assert bundled_corpus_path() == expected


def test_project_pool_path_under_project_dir(tmp_path):
    proj = tmp_path / "proj"
    assert project_pool_path(proj) == proj / "labeled_attempts"


def test_global_pool_path_under_home(isolated_global):
    assert global_pool_path() == isolated_global


# --------------------------------------------------------------------------
# Write
# --------------------------------------------------------------------------


def test_write_creates_finding_signature_directory(project_dir):
    a = _make_attempt(finding_signature="aaaa" * 8)
    paths = write(a, project_dir=project_dir)
    assert len(paths) == 1
    p = paths[0]
    assert "aaaaaaaa" in str(p)
    assert p.parent.name == "aaaa" * 8
    assert p.exists()


def test_write_filename_carries_oracle_and_timestamp(project_dir):
    a = _make_attempt(timestamp="2026-06-03T14:05:32+00:00")
    paths = write(a, project_dir=project_dir)
    assert paths[0].name.startswith("sandbox-2026")
    assert paths[0].name.endswith(".json")


def test_write_round_trips(project_dir):
    a = _make_attempt()
    write(a, project_dir=project_dir)
    [restored] = list(read_all(project_dir=project_dir, include_bundled=False))
    assert restored == a


def test_write_also_global_writes_two_paths(project_dir, isolated_global):
    a = _make_attempt()
    paths = write(a, project_dir=project_dir, also_global=True)
    assert len(paths) == 2
    # One in project, one in global
    assert any(project_dir in p.parents for p in paths)
    assert any(isolated_global in p.parents for p in paths)


def test_write_fsyncs_staging_file_before_publish(project_dir, monkeypatch):
    # The record becomes visible under its final name at os.link time;
    # without an fsync first, a crash after publish could surface a
    # truncated record at the final name — the exact failure
    # stage-then-link exists to prevent.
    import os as os_mod
    calls: list[str] = []
    real_fsync = os_mod.fsync
    real_link = os_mod.link

    def _rec_fsync(fd: int) -> None:
        calls.append("fsync")
        real_fsync(fd)

    def _rec_link(src, dst, **kw) -> None:
        calls.append("link")
        real_link(src, dst, **kw)

    monkeypatch.setattr(os_mod, "fsync", _rec_fsync)
    monkeypatch.setattr(os_mod, "link", _rec_link)
    write(_make_attempt(), project_dir=project_dir)
    assert "fsync" in calls and "link" in calls
    assert calls.index("fsync") < calls.index("link")


def test_stale_tmp_orphans_reaped_on_next_write(project_dir):
    # A writer killed between staging-file creation and its cleanup
    # leaves .<name>.<pid>.<hex>.tmp orphans; the next write to the
    # same signature dir reaps stale ones but leaves fresh ones (a
    # live concurrent writer's in-flight staging file) alone.
    import os as os_mod
    import time as time_mod

    a = _make_attempt()
    sig_dir = project_pool_path(project_dir) / a.finding_signature
    sig_dir.mkdir(parents=True)
    stale = sig_dir / ".rec.json.12345.deadbeef.tmp"
    stale.write_text("{ torn")
    old = time_mod.time() - 3600
    os_mod.utime(stale, (old, old))
    fresh = sig_dir / ".rec.json.12346.cafecafe.tmp"
    fresh.write_text("{ in-flight")

    write(a, project_dir=project_dir)
    assert not stale.exists(), "stale orphan must be reaped"
    assert fresh.exists(), "fresh staging file must survive"
    # Real records are untouched.
    assert any(p.suffix == ".json" for p in sig_dir.iterdir())


# --------------------------------------------------------------------------
# Read — pool resolution
# --------------------------------------------------------------------------


def test_read_all_project_only(project_dir):
    a = _make_attempt(finding_id="A")
    b = _make_attempt(finding_id="B", finding_signature="cccc" * 8)
    write(a, project_dir=project_dir)
    write(b, project_dir=project_dir)
    records = list(read_all(project_dir=project_dir, include_bundled=False))
    ids = {r.finding_id for r in records}
    assert ids == {"A", "B"}


def test_read_all_includes_bundled_by_default(
    monkeypatch, tmp_path, project_dir
):
    """If RAPTOR_DIR points at a tmp tree with a bundled corpus, reads
    include it by default."""
    monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
    bundled = bundled_corpus_path()
    bundled.mkdir(parents=True)

    # Plant a record in the bundled tree (would normally be done by
    # the build step that materialises the demo corpus)
    bundled_record = _make_attempt(finding_id="BUNDLED")
    sig_dir = bundled / bundled_record.finding_signature
    sig_dir.mkdir()
    record_path = sig_dir / "sandbox-20260101T000000.000Z.json"
    import json
    record_path.write_text(json.dumps(bundled_record.to_dict()))

    # And one in project
    a = _make_attempt(finding_id="PROJECT", finding_signature="cccc" * 8)
    write(a, project_dir=project_dir)

    records = list(read_all(project_dir=project_dir, include_bundled=True))
    ids = {r.finding_id for r in records}
    assert ids == {"BUNDLED", "PROJECT"}


def test_read_all_excludes_bundled_when_flag_off(
    monkeypatch, tmp_path, project_dir
):
    monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
    bundled = bundled_corpus_path()
    bundled.mkdir(parents=True)

    bundled_record = _make_attempt(finding_id="BUNDLED")
    sig_dir = bundled / bundled_record.finding_signature
    sig_dir.mkdir()
    import json
    (sig_dir / "sandbox-20260101T000000.000Z.json").write_text(
        json.dumps(bundled_record.to_dict()),
    )

    records = list(read_all(project_dir=project_dir, include_bundled=False))
    assert records == []  # No bundled, no project records yet


def test_read_all_global_pool_opt_in(project_dir, isolated_global):
    """include_global=True pulls in the cross-project pool."""
    a = _make_attempt(finding_id="LOCAL")
    write(a, project_dir=project_dir)

    b = _make_attempt(finding_id="GLOBAL", finding_signature="cccc" * 8)
    write(b, project_dir=project_dir, also_global=True)

    # include_global=False — only project records (LOCAL + GLOBAL,
    # since GLOBAL wrote to both)
    project_only = list(read_all(
        project_dir=project_dir,
        include_bundled=False,
        include_global=False,
    ))
    assert {r.finding_id for r in project_only} == {"LOCAL", "GLOBAL"}

    # include_global=True — GLOBAL appears once more from the global pool
    with_global = list(read_all(
        project_dir=project_dir,
        include_bundled=False,
        include_global=True,
    ))
    # GLOBAL is duplicated — it's in both pools. That's by design; the
    # caller dedupes (matching.py will collapse by exploit_code hash etc.)
    assert sum(1 for r in with_global if r.finding_id == "GLOBAL") == 2


# --------------------------------------------------------------------------
# Read — filtering
# --------------------------------------------------------------------------


def test_find_by_cwe(project_dir):
    write(_make_attempt(finding_id="A", cwe="CWE-787",
                        finding_signature="aa" * 16),
          project_dir=project_dir)
    write(_make_attempt(finding_id="B", cwe="CWE-416",
                        finding_signature="bb" * 16),
          project_dir=project_dir)
    write(_make_attempt(finding_id="C", cwe="CWE-787",
                        finding_signature="cc" * 16),
          project_dir=project_dir)

    cwe_787 = list(find_by_cwe("CWE-787", project_dir=project_dir,
                                include_bundled=False))
    assert {r.finding_id for r in cwe_787} == {"A", "C"}


def test_find_by_cwe_case_insensitive(project_dir):
    write(_make_attempt(cwe="CWE-787"), project_dir=project_dir)
    assert list(find_by_cwe("cwe-787", project_dir=project_dir,
                            include_bundled=False))


def test_find_by_failure_mode_returns_matching_records(project_dir):
    """Basic pin: records with the requested failure_mode surface;
    records with a different failure_mode drop."""
    fm_a = FailureMode.MODEL_REASONING_CEILING
    fm_b = FailureMode.SIZE_MISMATCH
    write(
        _make_attempt(
            finding_id="A", finding_signature="a" * 32,
            outcome="reasoned_failure", failure_mode=fm_a,
        ),
        project_dir=project_dir,
    )
    write(
        _make_attempt(
            finding_id="B", finding_signature="b" * 32,
            outcome="reasoned_failure", failure_mode=fm_b,
        ),
        project_dir=project_dir,
    )
    got = list(find_by_failure_mode(
        fm_a.value, project_dir=project_dir, include_bundled=False,
    ))
    assert {r.finding_id for r in got} == {"A"}


def test_find_by_failure_mode_skips_none(project_dir):
    """A record with failure_mode=None is skipped even when its
    outcome would match a downstream consumer's expectation."""
    write(
        _make_attempt(
            finding_id="A", finding_signature="a" * 32,
            outcome="success", failure_mode=None,
        ),
        project_dir=project_dir,
    )
    got = list(find_by_failure_mode(
        FailureMode.MODEL_REASONING_CEILING.value,
        project_dir=project_dir, include_bundled=False,
    ))
    assert got == []


def test_find_by_failure_mode_exclude_cwe(project_dir):
    """``exclude_cwe`` drops records tagged with that CWE — the
    cross-CWE fallback in extract_lesson relies on this filter."""
    fm = FailureMode.MODEL_REASONING_CEILING
    write(
        _make_attempt(
            finding_id="A", finding_signature="a" * 32,
            cwe="CWE-121", outcome="reasoned_failure",
            failure_mode=fm,
        ),
        project_dir=project_dir,
    )
    write(
        _make_attempt(
            finding_id="B", finding_signature="b" * 32,
            cwe="CWE-122", outcome="reasoned_failure",
            failure_mode=fm,
        ),
        project_dir=project_dir,
    )
    got = list(find_by_failure_mode(
        fm.value,
        project_dir=project_dir,
        include_bundled=False,
        exclude_cwe="CWE-121",
    ))
    assert {r.finding_id for r in got} == {"B"}


def test_find_by_failure_mode_exclude_cwe_canonicalises(project_dir):
    """Regression pin: exclude_cwe should filter via the canonical
    CWE form, so ``"cwe121"`` and ``"CWE-121"`` produce the same
    exclusion."""
    fm = FailureMode.MODEL_REASONING_CEILING
    write(
        _make_attempt(
            finding_id="A", finding_signature="a" * 32,
            cwe="CWE-121", outcome="reasoned_failure",
            failure_mode=fm,
        ),
        project_dir=project_dir,
    )
    got_canonical = set(find_by_failure_mode(
        fm.value, project_dir=project_dir,
        include_bundled=False, exclude_cwe="CWE-121",
    ))
    got_loose = set(find_by_failure_mode(
        fm.value, project_dir=project_dir,
        include_bundled=False, exclude_cwe="cwe121",
    ))
    # Both spellings resolve to the same canonical form via
    # core.cwe.canonicalize_cwe, so both drop the CWE-121 record.
    assert got_canonical == got_loose


def test_find_by_finding_signature(project_dir):
    SIG = "fafa" * 8
    write(_make_attempt(finding_id="A", finding_signature=SIG),
          project_dir=project_dir)
    write(_make_attempt(finding_id="B", finding_signature=SIG,
                        timestamp="2026-06-04T10:00:00+00:00"),
          project_dir=project_dir)
    write(_make_attempt(finding_id="C", finding_signature="eeee" * 8),
          project_dir=project_dir)

    by_sig = list(find_by_finding_signature(
        SIG, project_dir=project_dir, include_bundled=False,
    ))
    assert {r.finding_id for r in by_sig} == {"A", "B"}


def test_find_by_finding_signature_reads_only_that_directory(
        project_dir, monkeypatch):
    # The layout keys records by <pool>/<signature>/, so the lookup
    # must be a direct directory read — never a full-pool scan that
    # re-parses every record of every finding.
    from core.labeled_attempts import store as store_mod

    SIG = "fafa" * 8
    write(_make_attempt(finding_id="A", finding_signature=SIG),
          project_dir=project_dir)
    write(_make_attempt(finding_id="C", finding_signature="eeee" * 8),
          project_dir=project_dir)

    read: list[Path] = []
    orig = store_mod._read_record

    def _spy(record_file):
        read.append(record_file)
        return orig(record_file)
    monkeypatch.setattr(store_mod, "_read_record", _spy)

    by_sig = list(find_by_finding_signature(
        SIG, project_dir=project_dir, include_bundled=False,
    ))
    assert {r.finding_id for r in by_sig} == {"A"}
    assert read, "lookup read no files at all"
    assert all(p.parent.name == SIG for p in read), (
        "lookup touched records outside the signature directory"
    )


def test_find_by_finding_signature_refuses_non_signature_shapes(project_dir):
    SIG = "fafa" * 8
    write(_make_attempt(finding_id="A", finding_signature=SIG),
          project_dir=project_dir)
    # Not legal signatures (and unsafe as path segments): yield nothing.
    for bogus in ("../" + SIG, "not-hex!", "", "zz" * 8):
        assert list(find_by_finding_signature(
            bogus, project_dir=project_dir, include_bundled=False,
        )) == []


# --------------------------------------------------------------------------
# Resilience — corrupt records skipped, not fatal
# --------------------------------------------------------------------------


def test_corrupt_record_is_skipped(project_dir):
    # Good record
    a = _make_attempt(finding_id="GOOD")
    write(a, project_dir=project_dir)

    # Corrupt one (write invalid JSON in the right directory layout)
    bad_dir = project_pool_path(project_dir) / ("bad" * 6 + "ad")
    bad_dir.mkdir(parents=True)
    (bad_dir / "sandbox-20260101T000000.000Z-aaaaaa.json").write_text("{not-json")

    # Read should yield only the good one, not raise
    records = list(read_all(project_dir=project_dir, include_bundled=False))
    assert [r.finding_id for r in records] == ["GOOD"]


def test_unreadable_record_is_skipped(project_dir):
    """A record file the process can't open (e.g. another user's 0000-
    mode file in a shared pool) must be skipped like a corrupt one —
    OSError killing the whole pool read would blank retrieval and
    operator views over one bad file."""
    import os
    if os.geteuid() == 0:
        pytest.skip("root bypasses file permission bits")
    a = _make_attempt(finding_id="GOOD")
    write(a, project_dir=project_dir)

    locked_dir = project_pool_path(project_dir) / ("cd" * 12)
    locked_dir.mkdir(parents=True)
    locked = locked_dir / "sandbox-20260101T000000.000Z-bbbbbb.json"
    locked.write_text("{}")
    locked.chmod(0o000)
    try:
        records = list(
            read_all(project_dir=project_dir, include_bundled=False),
        )
        assert [r.finding_id for r in records] == ["GOOD"]
    finally:
        locked.chmod(0o600)


def test_wrong_shape_json_record_is_skipped(project_dir):
    """Valid JSON of the wrong shape (top-level array) raises
    AttributeError inside from_dict — must be skipped, not abort the
    pool read."""
    a = _make_attempt(finding_id="GOOD")
    write(a, project_dir=project_dir)

    bad_dir = project_pool_path(project_dir) / ("ef" * 12)
    bad_dir.mkdir(parents=True)
    (bad_dir / "sandbox-20260101T000000.000Z-cccccc.json").write_text(
        '["not", "an", "object"]',
    )
    records = list(read_all(project_dir=project_dir, include_bundled=False))
    assert [r.finding_id for r in records] == ["GOOD"]


# --------------------------------------------------------------------------
# Adversarial: concurrent writes (from session adversarial review 2026-06-03)
# --------------------------------------------------------------------------


def test_concurrent_writes_do_not_overwrite(project_dir):
    """20 threads writing records with the same timestamp must all land
    on disk — the random-suffix + O_EXCL retry loop prevents
    overwrites that lose data."""
    import threading

    SAME_TS = "2026-06-03T14:00:00+00:00"
    SAME_SIG = "f" * 32

    barrier = threading.Barrier(20)
    errors: list[str] = []

    def writer(i: int) -> None:
        try:
            a = _make_attempt(
                finding_id=f"X{i}",
                finding_signature=SAME_SIG,
                timestamp=SAME_TS,
            )
            try:
                barrier.wait()  # release all 20 simultaneously
            except threading.BrokenBarrierError:
                return
            write(a, project_dir=project_dir)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{i}: {e}")

    threads = [
        threading.Thread(target=writer, args=(i,)) for i in range(20)
    ]
    with retiring_threads(threads, release=barrier.abort, timeout=5):
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    assert errors == [], f"some writers failed: {errors}"
    records = list(read_all(project_dir=project_dir, include_bundled=False))
    assert len(records) == 20, (
        f"expected 20 records, got {len(records)} — "
        f"concurrent writes lost data"
    )
    # All carry distinct finding_ids
    assert {r.finding_id for r in records} == {f"X{i}" for i in range(20)}


# --------------------------------------------------------------------------
# E2E: simulate a real engine producer flow
# --------------------------------------------------------------------------


def test_e2e_engine_producer_flow(project_dir, isolated_global):
    """End-to-end simulation of how /exploit will write+read records.

    Models the producer side as if three runs of the engine had landed:
      1. Haiku, CWE-787, success on Finding A
      2. Haiku, CWE-787, reasoned_failure on Finding B
      3. Opus, CWE-416, success on Finding C (also persisted globally)

    Then exercises the consumer side: an L3-retrieval query for
    CWE-787 exemplars should pull the two CWE-787 records and skip the
    CWE-416 one.
    """
    from core.labeled_attempts import compute_finding_signature

    # --- Producer: three "engine runs" land records ---------------------
    sig_a = compute_finding_signature(
        cwe="CWE-787", file_path="src/parse.c",
        function="parse_header", line=42,
    )
    sig_b = compute_finding_signature(
        cwe="CWE-787", file_path="src/copy.c",
        function="copy_block", line=99,
    )
    sig_c = compute_finding_signature(
        cwe="CWE-416", file_path="src/free.c",
        function="free_node", line=17,
    )

    # Distinct signatures (sanity — caught a real schema bug earlier)
    assert len({sig_a, sig_b, sig_c}) == 3

    rec_a = LabeledAttempt(
        finding_id="FND-A", finding_signature=sig_a, cwe="CWE-787",
        outcome="success",
        sandbox_evidence=SandboxEvidence(
            bytes_hash="a" * 64, bytes_len=64,
            observed_outcome="sanitizer_report",
            target_binary_hash="b" * 64, commit_sha="deadbe1",
            mitigations_active=["canary", "NX", "ASLR"],
            arch="x86_64",
            exploit_code='int main(){char buf[8];gets(buf);}',
            exploit_language="c",
        ),
        producing_model="claude-haiku-4-5",
        prompt_version="v3",
        tools_used=("find_symbol", "disassemble"),
        iterations=12, cost_usd=0.18,
        timestamp="2026-06-03T14:05:32+00:00",
    )
    rec_b = LabeledAttempt(
        finding_id="FND-B", finding_signature=sig_b, cwe="CWE-787",
        outcome="reasoned_failure",
        sandbox_evidence=SandboxEvidence(
            bytes_hash="c" * 64, bytes_len=16,
            observed_outcome="no_obvious_effect",
        ),
        producing_model="claude-haiku-4-5",
        prompt_version="v3",
        iterations=20, cost_usd=0.41,
        timestamp="2026-06-03T14:08:11+00:00",
    )
    rec_c = LabeledAttempt(
        finding_id="FND-C", finding_signature=sig_c, cwe="CWE-416",
        outcome="success",
        sandbox_evidence=SandboxEvidence(
            bytes_hash="d" * 64, bytes_len=32,
            observed_outcome="sanitizer_report",
        ),
        producing_model="claude-opus-4-7",
        prompt_version="v3",
        iterations=4, cost_usd=0.62,
        timestamp="2026-06-03T14:12:00+00:00",
    )

    paths_a = write(rec_a, project_dir=project_dir)
    paths_b = write(rec_b, project_dir=project_dir)
    paths_c = write(rec_c, project_dir=project_dir, also_global=True)

    assert len(paths_a) == 1
    assert len(paths_b) == 1
    assert len(paths_c) == 2  # project + global

    # --- Consumer: L3-retrieval query for "give me CWE-787 exemplars" ---
    cwe_787 = list(find_by_cwe(
        "CWE-787", project_dir=project_dir, include_bundled=False,
    ))
    assert {r.finding_id for r in cwe_787} == {"FND-A", "FND-B"}

    # The CWE-787 success exemplar is the one the prompt builder
    # would lean on as the few-shot positive
    successes = [r for r in cwe_787 if r.outcome == "success"]
    assert len(successes) == 1
    assert successes[0].finding_id == "FND-A"
    # ...and the exploit code is preserved verbatim for the few-shot slot
    assert successes[0].sandbox_evidence.exploit_code.startswith("int main")

    # --- Cross-project: global pool surfaces FND-C ---------------------
    global_records = list(read_all(
        project_dir=None, include_bundled=False, include_global=True,
    ))
    assert {r.finding_id for r in global_records} == {"FND-C"}

    # --- Provenance preserved across round-trip ---
    [restored_c] = list(find_by_finding_signature(
        sig_c, project_dir=project_dir, include_bundled=False,
    ))
    assert restored_c.producing_model == "claude-opus-4-7"
    assert restored_c.cost_usd == 0.62
    assert restored_c.tools_used == ()  # default tuple round-trips


# --------------------------------------------------------------------------
# Adversarial: symlink-follow on write (deferred item from review)
# --------------------------------------------------------------------------


def test_write_does_not_follow_planted_symlink(project_dir, tmp_path):
    """If an attacker plants a symlink at the exact filename the writer
    *would* pick, the writer must not write through it. The security
    property: the symlink's target is never modified. The write itself
    still succeeds — under a different filename — because the retry
    loop re-rolls the random suffix on EEXIST."""
    import os

    from core.labeled_attempts.store import _record_filename

    pool = project_pool_path(project_dir)
    pool.mkdir(parents=True)

    victim = tmp_path / "victim.txt"
    original = "original content — must not be overwritten"
    victim.write_text(original)

    # Build the per-signature dir + plant a symlink at the EXACT
    # filename the writer is about to pick (we know what filename
    # _record_filename will produce because we control the timestamp
    # and random suffix is the only variable).
    a = _make_attempt(
        finding_signature="aaaa" * 8,
        timestamp="2026-06-03T14:00:00+00:00",
    )
    sig_dir = pool / a.finding_signature
    sig_dir.mkdir()

    # Plant a symlink at SOME predicted name. The writer will pick a
    # different random suffix, so this won't directly collide — but
    # we don't need a direct collision; we need to assert that whatever
    # filename the writer picks, the victim file is never touched.
    decoy_filename = _record_filename(a)
    decoy_path = sig_dir / decoy_filename
    os.symlink(victim, decoy_path)

    # Perform the write — picks a different random suffix → succeeds
    # at a different filename → never opens through the planted
    # symlink.
    paths = write(a, project_dir=project_dir)
    assert len(paths) == 1

    # SECURITY ASSERTION: victim never modified.
    assert victim.read_text() == original

    # And the symlink itself wasn't replaced.
    assert decoy_path.is_symlink()


def test_write_atomic_with_existing_symlink_refuses_open(tmp_path):
    """Direct-path probe: feeding _write_atomic a path that IS a
    symlink to a real victim file results in either EEXIST (because
    the symlink exists) or ELOOP (because O_NOFOLLOW catches it).
    Either way: the victim is not modified."""
    import os

    from core.labeled_attempts.store import _write_atomic

    victim = tmp_path / "victim.txt"
    victim.write_text("untouched")

    link = tmp_path / "sandbox-x-aaaaaa.json"
    os.symlink(victim, link)

    # _write_atomic will catch FileExistsError and retry with a new
    # suffix — pointing at a different (non-existent) path → success.
    # The security property is that the *victim* file is never modified.
    _write_atomic(link, "{}")
    assert victim.read_text() == "untouched"


# --------------------------------------------------------------------------
# Adversarial: short kernel writes must not truncate records
# --------------------------------------------------------------------------


def test_short_kernel_writes_do_not_truncate_record(
    tmp_path, monkeypatch,
):
    """os.write may return a short count (signal interruption, quota
    edge). The writer must loop until the whole payload is on disk —
    a single unchecked write would silently persist a truncated JSON
    document that readers then skip as corrupt, losing the record."""
    import os

    from core.labeled_attempts.store import _write_atomic

    real_open = os.open
    real_write = os.write
    tracked: set[int] = set()

    def tracking_open(path, flags, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        fd = real_open(path, flags, *args, **kwargs)
        if str(tmp_path) in str(path):
            tracked.add(fd)
        return fd

    def short_write(fd, data):  # noqa: ANN001, ANN202
        if fd in tracked:
            # Kernel accepts at most 7 bytes per call.
            return real_write(fd, bytes(memoryview(data)[:7]))
        return real_write(fd, data)

    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "open", tracking_open)
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "write", short_write)

    payload = '{"k": "' + "x" * 100 + '"}'
    out = _write_atomic(tmp_path / "sandbox-x-aaaaaa.json", payload)

    monkeypatch.undo()
    assert out.read_text(encoding="utf-8") == payload
    # No stage-file debris survives a successful publish.
    assert [p.name for p in tmp_path.iterdir()] == [out.name]


def test_failed_write_leaves_no_partial_at_final_name(
    tmp_path, monkeypatch,
):
    """A write that dies midway (short write, then ENOSPC) must raise
    AND leave nothing at the final name — readers scanning the pool
    must never observe a partially-written record under a
    publishable filename."""
    import os

    from core.labeled_attempts.store import _write_atomic

    real_open = os.open
    real_write = os.write
    tracked: set[int] = set()
    calls = {"n": 0}

    def tracking_open(path, flags, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        fd = real_open(path, flags, *args, **kwargs)
        if str(tmp_path) in str(path):
            tracked.add(fd)
        return fd

    def dying_write(fd, data):  # noqa: ANN001, ANN202
        if fd in tracked:
            if calls["n"] == 0:
                calls["n"] += 1
                return real_write(fd, bytes(memoryview(data)[:7]))
            raise OSError(28, "No space left on device")
        return real_write(fd, data)

    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "open", tracking_open)
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "write", dying_write)

    final = tmp_path / "sandbox-x-aaaaaa.json"
    with pytest.raises(OSError):
        _write_atomic(final, '{"k": "' + "x" * 100 + '"}')

    monkeypatch.undo()
    assert not final.exists()
    # No partial record under ANY name — the failed stage file is
    # cleaned up too.
    assert list(tmp_path.iterdir()) == []


def test_missing_oracle_record_is_skipped(project_dir):
    """A record with no oracle evidence violates the constraint and
    should be skipped on read, not raise."""
    import json
    bad_dir = project_pool_path(project_dir) / "ababab12"
    bad_dir.mkdir(parents=True)
    bad_blob = {
        "finding_id": "BAD",
        "finding_signature": "ababab12",
        "cwe": "CWE-787",
        "outcome": "success",
        # No oracle evidence — fails __post_init__
        "producing_model": "x",
        "prompt_version": "v3",
        "tools_used": [],
        "iterations": 0,
        "cost_usd": 0.0,
        "reproducible": True,
        "timestamp": "2026-06-03T14:05:32+00:00",
    }
    (bad_dir / "sandbox-20260101T000000.000Z.json").write_text(json.dumps(bad_blob))

    # Read should silently skip the bad record
    records = list(read_all(project_dir=project_dir, include_bundled=False))
    assert records == []


# --------------------------------------------------------------------------
# Permissions — records and pool directories are owner-only
# --------------------------------------------------------------------------


def test_write_creates_owner_only_record(project_dir):
    import stat

    [p] = write(_make_attempt(), project_dir=project_dir)
    mode = stat.S_IMODE(p.stat().st_mode)
    assert mode == 0o600, f"record mode {oct(mode)}, expected 0o600"


def test_write_creates_owner_only_directories(project_dir, isolated_global):
    import os
    import stat

    old_umask = os.umask(0o022)  # a permissive umask must not widen dirs
    try:
        paths = write(_make_attempt(), project_dir=project_dir, also_global=True)
    finally:
        os.umask(old_umask)
    for p in paths:
        # The finding-signature dir and the pool root above it were
        # both created by this write — both must be 0o700.
        for d in (p.parent, p.parent.parent):
            mode = stat.S_IMODE(d.stat().st_mode)
            assert mode == 0o700, f"{d} mode {oct(mode)}, expected 0o700"


def test_write_leaves_existing_directory_modes_alone(project_dir):
    import stat

    from core.labeled_attempts.store import project_pool_path

    root = project_pool_path(project_dir)
    root.mkdir(parents=True)
    root.chmod(0o755)
    write(_make_attempt(), project_dir=project_dir)
    mode = stat.S_IMODE(root.stat().st_mode)
    assert mode == 0o755, "pre-existing dir was migrated; only new creations change"
