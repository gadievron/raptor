import json
import time
from pathlib import Path

from packages.autonomous.memory import FuzzingKnowledge, FuzzingMemory


def test_fuzzing_memory_adapter_round_trip(tmp_path: Path):
    adapter = FuzzingMemory(memory_file=tmp_path / "fuzzing_memory.json")
    knowledge = FuzzingKnowledge(
        knowledge_type="strategy",
        key="strategy_a",
        value={"name": "strategy_a"},
        confidence=0.9,
    )
    adapter.remember(knowledge)
    recalled = adapter.recall("strategy", "strategy_a")
    assert recalled is not None
    assert recalled.value["name"] == "strategy_a"
    assert (tmp_path / "fuzzing_memory.json").exists()


def test_fuzzing_memory_loads_existing_json(tmp_path: Path):
    memory_file = tmp_path / "fuzzing_memory.json"
    adapter = FuzzingMemory(memory_file=memory_file)
    adapter.remember(
        FuzzingKnowledge(
            knowledge_type="strategy",
            key="legacy",
            value={"name": "legacy_strategy"},
            confidence=0.7,
            success_count=2,
            failure_count=1,
            binary_hash="abc123",
            campaign_id="camp-1",
        )
    )
    adapter_reloaded = FuzzingMemory(memory_file=memory_file)
    recalled = adapter_reloaded.recall("strategy", "legacy")
    assert recalled is not None
    assert recalled.value["name"] == "legacy_strategy"
    assert recalled.success_count == 2
    assert recalled.failure_count == 1
    assert recalled.binary_hash == "abc123"


def test_fuzzing_memory_persists_knowledge_in_json_store(tmp_path: Path):
    memory_file = tmp_path / "fuzzing_memory.json"
    adapter = FuzzingMemory(memory_file=memory_file)
    adapter.remember(
        FuzzingKnowledge(
            knowledge_type="strategy",
            key="persisted_strategy",
            value={"name": "persisted_strategy"},
            confidence=0.85,
            success_count=3,
        )
    )
    adapter_reloaded = FuzzingMemory(memory_file=memory_file)
    recalled = adapter_reloaded.recall("strategy", "persisted_strategy")
    assert recalled is not None
    assert recalled.value["name"] == "persisted_strategy"
    assert recalled.success_count == 3


# ``record_campaign`` and ``prune_low_confidence`` reset the save-batching
# counters (``_dirty_count`` / ``_last_save_time``) after their full-state
# ``save()``, exactly like ``flush()`` and the ``remember()`` batch trigger
# do — so a subsequent ``flush()`` no longer redundantly rewrites data that
# was just persisted.


def _memory_with_dirty_state(tmp_path: Path) -> FuzzingMemory:
    mem = FuzzingMemory(memory_file=tmp_path / "fuzzing_memory.json")
    mem.knowledge["strategy:s1"] = FuzzingKnowledge(
        knowledge_type="strategy", key="s1", value={"name": "s1"}, confidence=0.9,
    )
    mem._dirty_count = 5
    mem._last_save_time = time.time() - 10.0
    return mem


def test_record_campaign_resets_batch_counters(tmp_path: Path):
    mem = _memory_with_dirty_state(tmp_path)
    before = mem._last_save_time

    mem.record_campaign({"binary_name": "target"})

    assert mem._dirty_count == 0
    assert mem._last_save_time > before


def test_prune_low_confidence_resets_batch_counters(tmp_path: Path):
    mem = _memory_with_dirty_state(tmp_path)
    mem.knowledge["strategy:junk"] = FuzzingKnowledge(
        knowledge_type="strategy", key="junk", value={}, confidence=0.05,
    )
    before = mem._last_save_time

    mem.prune_low_confidence(threshold=0.2)

    assert "strategy:junk" not in mem.knowledge
    assert mem._dirty_count == 0
    assert mem._last_save_time > before


def test_prune_without_removals_leaves_counters_alone(tmp_path: Path):
    """No prune → no save → counters untouched (still dirty)."""
    mem = _memory_with_dirty_state(tmp_path)
    before_dirty = mem._dirty_count
    before_time = mem._last_save_time

    mem.prune_low_confidence(threshold=0.2)

    assert mem._dirty_count == before_dirty
    assert mem._last_save_time == before_time


def test_flush_is_noop_after_record_campaign(tmp_path: Path):
    """A save that just happened must not be redundantly repeated."""
    mem = _memory_with_dirty_state(tmp_path)
    mem.record_campaign({"binary_name": "target"})

    saves = []
    original_save = mem.save

    def counting_save():
        saves.append(1)
        original_save()

    mem.save = counting_save
    mem.flush()
    assert saves == []


# ---------------------------------------------------------------------------
# Concurrent writers — shared store must merge, not last-writer-wins
# ---------------------------------------------------------------------------


def _k(key: str, value: str = "v", confidence: float = 0.9) -> FuzzingKnowledge:
    return FuzzingKnowledge(
        knowledge_type="strategy", key=key, value={"name": value},
        confidence=confidence,
    )


def test_concurrent_instances_do_not_lose_each_others_knowledge(
    tmp_path: Path,
):
    """Two campaigns share the default store. Each loads before the
    other saves (the classic RMW race); the save-side merge must keep
    the union instead of the last writer discarding the first's
    learning."""
    memory_file = tmp_path / "fuzzing_memory.json"
    mem1 = FuzzingMemory(memory_file=memory_file)
    mem2 = FuzzingMemory(memory_file=memory_file)  # loads pre-k1 state

    mem1.remember(_k("from_campaign_1"))
    mem1.flush()
    mem2.remember(_k("from_campaign_2"))
    mem2.flush()  # without merge this would drop from_campaign_1

    reloaded = FuzzingMemory(memory_file=memory_file)
    assert reloaded.recall("strategy", "from_campaign_1") is not None
    assert reloaded.recall("strategy", "from_campaign_2") is not None


def test_concurrent_campaign_records_are_united(tmp_path: Path):
    memory_file = tmp_path / "fuzzing_memory.json"
    mem1 = FuzzingMemory(memory_file=memory_file)
    mem2 = FuzzingMemory(memory_file=memory_file)
    mem1.record_campaign({"binary_name": "target-a"})
    mem2.record_campaign({"binary_name": "target-b"})
    reloaded = FuzzingMemory(memory_file=memory_file)
    names = {c.get("binary_name") for c in reloaded.campaigns}
    assert {"target-a", "target-b"} <= names


def test_merge_keeps_newest_entry_per_key(tmp_path: Path):
    """Same key updated by both writers: last_updated decides, so a
    stale in-memory copy never clobbers a fresher on-disk one."""
    memory_file = tmp_path / "fuzzing_memory.json"
    mem1 = FuzzingMemory(memory_file=memory_file)
    mem2 = FuzzingMemory(memory_file=memory_file)

    old = _k("shared", value="old")
    old.last_updated = time.time() - 100
    mem1.knowledge["strategy:shared"] = old

    fresh = _k("shared", value="fresh")
    fresh.last_updated = time.time()
    mem2.knowledge["strategy:shared"] = fresh
    mem2.save()

    mem1.save()  # stale copy must not win
    reloaded = FuzzingMemory(memory_file=memory_file)
    recalled = reloaded.recall("strategy", "shared")
    assert recalled is not None
    assert recalled.value["name"] == "fresh"


def test_prune_is_not_resurrected_by_merge(tmp_path: Path):
    """prune_low_confidence removes an on-disk entry; the merge-on-save
    must honour the removal rather than re-adopting the disk copy."""
    memory_file = tmp_path / "fuzzing_memory.json"
    mem = FuzzingMemory(memory_file=memory_file)
    mem.remember(_k("weak", confidence=0.05))
    mem.flush()

    mem.prune_low_confidence(threshold=0.2)
    reloaded = FuzzingMemory(memory_file=memory_file)
    assert reloaded.recall("strategy", "weak") is None


def test_parallel_flush_threads_keep_all_entries(tmp_path: Path):
    """Interleaved writers under real lock contention: every entry
    from both writers survives."""
    import threading

    memory_file = tmp_path / "fuzzing_memory.json"

    def writer(tag: str) -> None:
        mem = FuzzingMemory(memory_file=memory_file)
        for i in range(10):
            mem.remember(_k(f"{tag}_{i}"))
            mem.flush()

    threads = [threading.Thread(target=writer, args=(t,))
               for t in ("a", "b")]
    from core.testing.threads import retiring_threads

    with retiring_threads(threads, release=lambda: None, timeout=60):
        for t in threads:
            t.start()
        # Deadline, not a bare join: a wedged writer must FAIL the test,
        # not hang the whole suite.
        for t in threads:
            t.join(timeout=60)
        assert not any(t.is_alive() for t in threads), "writer thread hung"

    reloaded = FuzzingMemory(memory_file=memory_file)
    for tag in ("a", "b"):
        for i in range(10):
            assert reloaded.recall("strategy", f"{tag}_{i}") is not None, (
                f"lost {tag}_{i}"
            )


def test_save_survives_wedged_lock_holder(tmp_path: Path, monkeypatch):
    """A wedged flock holder must not stall the campaign: acquisition
    is deadline-bounded and save() degrades to a logged skip (the
    store is additive best-effort — the next flush retries)."""
    import fcntl

    memory_file = tmp_path / "fuzzing_memory.json"
    mem = FuzzingMemory(memory_file=memory_file)
    mem.remember(_k("held"))

    monkeypatch.setattr(FuzzingMemory, "_LOCK_TIMEOUT_S", 0.2)
    lock_path = memory_file.with_name(memory_file.name + ".lock")
    with open(lock_path, "w", encoding="utf-8") as holder:
        fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
        start = time.monotonic()
        mem.save()  # must return, not hang
        assert time.monotonic() - start < 5.0


def test_malformed_shared_crash_pattern_reads_as_no_data(tmp_path: Path):
    """Shared-file entries are other processes' writes: a non-dict
    value or non-int counters must read as no-data, never raise into
    the crash-analysis path."""
    mem = FuzzingMemory(memory_file=tmp_path / "m.json")
    mem.remember(FuzzingKnowledge(
        knowledge_type="crash_pattern",
        key="SIGSEGV_f",
        value="junk-not-a-dict",
        # Intentionally ill-typed: a non-numeric confidence is exactly
        # the hostile shared-file shape under test.
        confidence="high",  # type: ignore[arg-type]
    ))
    prob = mem.is_crash_likely_exploitable("SIGSEGV", "f")
    assert isinstance(prob, float)
    assert 0.0 <= prob <= 1.0

    mem.remember(FuzzingKnowledge(
        knowledge_type="crash_pattern",
        key="SIGSEGV_g",
        value={"total_count": "NaN", "exploitable_count": None},
    ))
    # Both directions: recording over the malformed entry repairs it…
    mem.record_crash_pattern("SIGSEGV", "g", "hash", exploitable=True)
    prob = mem.is_crash_likely_exploitable("SIGSEGV", "g")
    assert 0.0 <= prob <= 1.0
    # …and recording over the non-dict entry does not raise either.
    mem.record_crash_pattern("SIGSEGV", "f", "hash", exploitable=False)


# ---------------------------------------------------------------------------
# Malformed shared-store rows — rehydration coerces at the boundary.
# The default store (~/.raptor/fuzzing_memory.json) is writable by any
# concurrent or prior run: one malformed row must degrade to neutral
# learning state, never raise out of a post-fuzz record/read call
# (which destroyed the finished campaign's fuzzing_report.json).
# ---------------------------------------------------------------------------


def _write_store(memory_file: Path, knowledge: dict) -> None:
    memory_file.write_text(
        json.dumps({"knowledge": knowledge, "campaigns": []}),
        encoding="utf-8",
    )


def _strategy_row(binary_hash: str, **overrides: object) -> dict:
    row: dict = {
        "knowledge_type": "strategy",
        "key": f"strategy_default_{binary_hash}",
        "value": {"name": "default", "crashes_found": 1,
                  "exploitable_crashes": 0},
        "confidence": 0.7,
        "success_count": 3,
        "failure_count": 1,
        "last_updated": time.time(),
        "binary_hash": binary_hash,
        "campaign_id": None,
    }
    row.update(overrides)
    return row


def test_string_success_count_survives_record_strategy_success(
    tmp_path: Path,
):
    """Another process left success_count as the STRING "3": the
    post-fuzz record call must not raise (pre-fix: `"3" + 1` →
    TypeError propagated out of main() after the campaign finished,
    losing the whole report)."""
    memory_file = tmp_path / "m.json"
    key = "strategy:strategy_default_bh1"
    _write_store(memory_file, {
        key: _strategy_row("bh1", success_count="3", failure_count=None),
    })
    mem = FuzzingMemory(memory_file=memory_file)

    mem.record_strategy_success(
        "default", "bh1", crashes_found=2, exploitable_crashes=1,
    )

    recalled = mem.recall("strategy", "strategy_default_bh1")
    assert recalled is not None
    # Malformed counters reset to 0, then the success is recorded.
    assert recalled.success_count == 1
    assert recalled.failure_count == 0


def test_non_dict_value_reads_as_no_strategy(tmp_path: Path):
    """A non-dict strategy value is not usable learning — skip it
    (pre-fix: get_best_strategy raised TypeError on value["name"])."""
    memory_file = tmp_path / "m.json"
    _write_store(memory_file, {
        "strategy:strategy_default_bh2":
            _strategy_row("bh2", value="junk-not-a-dict"),
    })
    mem = FuzzingMemory(memory_file=memory_file)
    assert mem.get_best_strategy("bh2") is None


def test_string_counters_do_not_break_best_strategy_ranking(
    tmp_path: Path,
):
    """String counters coerce to 0 at rehydration, so the
    confidence/success-rate sort works (pre-fix: success_rate()
    divided a str)."""
    memory_file = tmp_path / "m.json"
    _write_store(memory_file, {
        "strategy:strategy_default_bh3":
            _strategy_row("bh3", success_count="99",
                          failure_count="nope"),
    })
    mem = FuzzingMemory(memory_file=memory_file)
    assert mem.get_best_strategy("bh3") == "default"


def test_crash_pattern_with_junk_counters_records_cleanly(
    tmp_path: Path,
):
    """crash_pattern rows carry counters both in the entry AND inside
    value: both are repaired, so recording over a malformed row never
    raises into the crash-analysis path."""
    memory_file = tmp_path / "m.json"
    _write_store(memory_file, {
        "crash_pattern:SIGSEGV_parse": {
            "knowledge_type": "crash_pattern",
            "key": "SIGSEGV_parse",
            "value": {"signal": "SIGSEGV", "function": "parse",
                      "exploitable_count": "NaN", "total_count": None},
            "confidence": "high",
            "success_count": "many",
            "failure_count": [],
            "last_updated": "yesterday",
            "binary_hash": "bh4",
            "campaign_id": None,
        },
    })
    mem = FuzzingMemory(memory_file=memory_file)

    mem.record_crash_pattern("SIGSEGV", "parse", "bh4", exploitable=True)

    prob = mem.is_crash_likely_exploitable("SIGSEGV", "parse")
    assert isinstance(prob, float)
    assert 0.0 <= prob <= 1.0


def test_well_formed_rows_rehydrate_unchanged(tmp_path: Path):
    """Two-direction: coercion only fires on malformed shapes —
    genuine values pass through exactly."""
    memory_file = tmp_path / "m.json"
    stamp = time.time() - 50.0
    _write_store(memory_file, {
        "strategy:strategy_default_bh5":
            _strategy_row("bh5", confidence=0.85, success_count=4,
                          failure_count=2, last_updated=stamp),
    })
    mem = FuzzingMemory(memory_file=memory_file)
    recalled = mem.recall("strategy", "strategy_default_bh5")
    assert recalled is not None
    assert recalled.confidence == 0.85
    assert recalled.success_count == 4
    assert recalled.failure_count == 2
    assert recalled.last_updated == stamp


def test_coerce_count_rules():
    """Boundary rules: bools are NOT counts (bool is an int subclass),
    negatives clamp to 0, junk resets to 0, real ints pass through."""
    assert FuzzingMemory._coerce_count(True) == 0
    assert FuzzingMemory._coerce_count(False) == 0
    assert FuzzingMemory._coerce_count(-5) == 0
    assert FuzzingMemory._coerce_count("3") == 0
    assert FuzzingMemory._coerce_count(None) == 0
    assert FuzzingMemory._coerce_count(7) == 7
    assert FuzzingMemory._coerce_count(0) == 0


def test_junk_confidence_and_timestamp_reset_to_neutral(tmp_path: Path):
    memory_file = tmp_path / "m.json"
    before = time.time()
    _write_store(memory_file, {
        "strategy:strategy_default_bh6":
            _strategy_row("bh6", confidence=True, last_updated=False),
    })
    mem = FuzzingMemory(memory_file=memory_file)
    recalled = mem.recall("strategy", "strategy_default_bh6")
    assert recalled is not None
    # bool is an int/float subclass but not a real confidence/stamp.
    assert recalled.confidence == 0.5
    assert recalled.last_updated >= before


def test_campaign_merge_dedupes_identical_records(tmp_path: Path):
    """Pin the union semantics across the canonical-key rewrite:
    identical campaign dicts collapse, distinct ones survive."""
    memory_file = tmp_path / "m.json"
    first = FuzzingMemory(memory_file=memory_file)
    first.record_campaign({"binary": "a", "runs": 1})
    second = FuzzingMemory(memory_file=memory_file)
    second.campaigns = list(first.campaigns)  # identical records
    second.campaigns.append({"binary": "b", "runs": 2})
    second.save()
    reloaded = FuzzingMemory(memory_file=memory_file)
    binaries = sorted(str(c.get("binary")) for c in reloaded.campaigns)
    assert binaries == ["a", "b"]


def _failing_save(*_args, **_kwargs):
    raise OSError("simulated disk failure")


def test_save_reports_success_and_failure(tmp_path: Path, monkeypatch):
    import packages.autonomous.memory as mem_mod

    adapter = FuzzingMemory(memory_file=tmp_path / "fuzzing_memory.json")
    assert adapter.save() is True

    monkeypatch.setattr(mem_mod, "save_json", _failing_save)
    assert adapter.save() is False


def test_flush_retries_after_failed_save(tmp_path: Path, monkeypatch):
    """The docstring promise: a failed save logs and RETRIES on the
    next flush. Pre-fix, remember()/flush() reset the dirty counters
    even when save() failed, so the retry never happened and the
    unsaved entries were silently dropped at process exit."""
    import packages.autonomous.memory as mem_mod

    memory_file = tmp_path / "fuzzing_memory.json"
    adapter = FuzzingMemory(memory_file=memory_file)
    real_save_json = mem_mod.save_json

    monkeypatch.setattr(mem_mod, "save_json", _failing_save)
    adapter.remember(
        FuzzingKnowledge(
            knowledge_type="strategy", key="k1", value={"name": "k1"},
        )
    )
    # The auto-save attempt failed: the state must still be dirty.
    assert adapter._dirty_count == 1
    assert not memory_file.exists()

    monkeypatch.setattr(mem_mod, "save_json", real_save_json)
    adapter.flush()

    reloaded = FuzzingMemory(memory_file=memory_file)
    assert reloaded.recall("strategy", "k1") is not None


def test_remember_backs_off_after_failed_save_but_flush_retries(
    tmp_path: Path, monkeypatch,
):
    """Keeping the dirty state must not turn every remember() into a
    save attempt (each one can stall for the full lock deadline when
    the failure is a wedged holder): auto-saves back off for one save
    interval, while an explicit flush() always retries."""
    import packages.autonomous.memory as mem_mod

    memory_file = tmp_path / "fuzzing_memory.json"
    adapter = FuzzingMemory(memory_file=memory_file)
    calls = {"n": 0}

    def counting_failing_save(*_args, **_kwargs):
        calls["n"] += 1
        raise OSError("simulated disk failure")

    real_save_json = mem_mod.save_json
    monkeypatch.setattr(mem_mod, "save_json", counting_failing_save)

    adapter.remember(
        FuzzingKnowledge(
            knowledge_type="strategy", key="k1", value={"name": "k1"},
        )
    )
    assert calls["n"] == 1  # the failed attempt

    adapter.remember(
        FuzzingKnowledge(
            knowledge_type="strategy", key="k2", value={"name": "k2"},
        )
    )
    # Backoff: no immediate re-attempt from the implicit remember path.
    assert calls["n"] == 1
    assert adapter._dirty_count == 2

    # Explicit flush is an explicit request — it retries regardless.
    adapter.flush()
    assert calls["n"] == 2
    assert adapter._dirty_count == 2  # still failed, still dirty

    monkeypatch.setattr(mem_mod, "save_json", real_save_json)
    adapter.flush()
    assert adapter._dirty_count == 0

    reloaded = FuzzingMemory(memory_file=memory_file)
    assert reloaded.recall("strategy", "k1") is not None
    assert reloaded.recall("strategy", "k2") is not None


def test_record_campaign_failure_keeps_dirty_state_for_next_flush(
    tmp_path: Path, monkeypatch,
):
    import packages.autonomous.memory as mem_mod

    memory_file = tmp_path / "fuzzing_memory.json"
    adapter = FuzzingMemory(memory_file=memory_file)
    real_save_json = mem_mod.save_json
    monkeypatch.setattr(mem_mod, "save_json", _failing_save)

    adapter.remember(
        FuzzingKnowledge(
            knowledge_type="strategy", key="k1", value={"name": "k1"},
        )
    )
    adapter.record_campaign({"binary_name": "demo"})
    # Pre-fix this reset _dirty_count unconditionally after the failed
    # save, so the pending knowledge entry lost its retry.
    assert adapter._dirty_count == 1

    monkeypatch.setattr(mem_mod, "save_json", real_save_json)
    adapter.flush()

    reloaded = FuzzingMemory(memory_file=memory_file)
    assert reloaded.recall("strategy", "k1") is not None
    assert len(reloaded.campaigns) == 1
