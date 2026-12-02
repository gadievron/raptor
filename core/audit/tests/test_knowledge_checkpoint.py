"""Data-only checkpoint boundaries; these controls do not exercise audit resume."""
import copy
import json

import pytest

from core.audit import knowledge_checkpoint as checkpoint


def _dependencies(**changes):
    return {**dict.fromkeys(("source", "reference_pack", "resolver", "policy"), "a" * 64), **changes}


def _request(**changes):
    row = {
        "historical_request_id": "request-before-restart", "historical_pass_id": "pass-before-restart",
        "file": "src/decoder.c", "function": "decode", "line_start": 10, "line_end": 20,
        "kind": "target_study", "subject": "decode_header", "context": "owned parser input",
        "priority": "normal", "resolution": "identifier", "entry_id": None, "source_line": None,
        "dependencies": _dependencies(), "status": "deferred_budget", "reason": "budget_stop",
        "retry_policy": "no_automatic_retry", "attempt_count": 0, "attempts": [],
        "answer": None, "delivered_answer_digests": [], **changes,
    }
    row["intent_id"] = checkpoint.request_identity(row)
    return row


def _payload(**changes):
    return checkpoint._prepare_advisory_payload({
        "schema_version": 1, "role": "advisory_knowledge_intent", "authentication": "unverified",
        "authority": False, "source_verified": False, "rebind": checkpoint.REBIND,
        "run_id": "owned-run", "target_fingerprint": "b" * 64, "generation": 1,
        "previous_digest": None, "requests": [_request()], "unit_counters": [
            {"unit_id": "decode-unit", "source": "a" * 64, "model_attempts": 4, "continuations": 2}],
        "accounting_unknown": False, "processing_limitations": ["budget_stop"], **changes,
    })


def _load(raw):
    return checkpoint._decode_checkpoint(raw, run_id="owned-run", target_fingerprint="b" * 64)


def _dispositions(saved, dependencies):
    data = saved.advisory_data()
    by_intent = {} if data is None else {r["intent_id"]: dependencies for r in data["requests"]}
    return checkpoint._resume_dispositions(saved, by_intent)


def _unsealed_bytes(payload):
    return json.dumps(payload, ensure_ascii=True).encode("ascii")


def test_owned_file_roundtrip_retains_history_but_no_authority(tmp_path):
    payload = _payload()
    saved = checkpoint._write_checkpoint(tmp_path, payload)
    loaded = checkpoint._load_checkpoint(tmp_path, run_id="owned-run", target_fingerprint="b" * 64)
    assert saved == loaded
    assert loaded.advisory_data() == payload
    assert loaded.authority is False and loaded.source_verified is False
    assert loaded.authentication == "unverified" and loaded.rebind == checkpoint.REBIND
    assert loaded.issues == ("unverified_checkpoint_requires_fresh_rebind",)
    assert loaded.advisory_data()["unit_counters"][0]["model_attempts"] == 4
    assert loaded.advisory_data()["unit_counters"][0]["continuations"] == 2
    data = loaded.advisory_data()
    data["unit_counters"][0]["model_attempts"] = 0
    assert loaded.advisory_data()["unit_counters"][0]["model_attempts"] == 4
    disposition, = _dispositions(loaded, _dependencies())
    assert disposition.state == checkpoint.REBIND and disposition.auto_retry is False


def test_consistency_digest_is_not_authentication():
    payload = _payload()
    payload["unit_counters"][0]["model_attempts"] = 0
    edited = checkpoint._prepare_advisory_payload(payload)
    loaded = _load(checkpoint._encode_checkpoint(edited))
    assert loaded.advisory_data() is not None
    assert loaded.authentication == "unverified" and loaded.authority is False
    assert loaded.rebind == checkpoint.REBIND


@pytest.mark.parametrize("field,value", [
    ("schema_version", 0), ("schema_version", True), ("schema_version", 2),
    ("authority", True), ("source_verified", True), ("authentication", "verified"),
    ("rebind", "READY"), ("owner", {"lease": "copied"}),
    ("paid_allowance", 100), ("ClaimRefutation", {"verdict": "safe"}),
    ("generation", False), ("generation", 0), ("generation", -1),
    ("previous_digest", "wrong"), ("target_fingerprint", "B" * 64),
    ("accounting_unknown", "false"), ("processing_limitations", [None]),
])
def test_surplus_or_forged_checkpoint_contract_refused(field, value):
    payload = _payload()
    payload[field] = value
    loaded = _load(_unsealed_bytes(payload))
    assert loaded.encoded is None and loaded.issues
    with pytest.raises(ValueError):
        checkpoint._prepare_advisory_payload(payload)


@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b"null", b'{"schema_version":1,',
    b'{"schema_version":1,"schema_version":1}', b'{"schema_version":NaN}', b'\xff'])
def test_corrupt_or_duplicate_state_is_visible_not_empty_success(raw):
    loaded = _load(raw)
    assert loaded.encoded is None and loaded.advisory_data() is None
    assert loaded.issues
    assert _dispositions(loaded, _dependencies()) == ()


@pytest.mark.parametrize("run_id,target", [("another-run", "b" * 64), ("owned-run", "c" * 64)])
def test_new_run_or_target_cannot_select_saved_checkpoint(run_id, target):
    loaded = checkpoint._decode_checkpoint(checkpoint._encode_checkpoint(_payload()),
                                          run_id=run_id, target_fingerprint=target)
    assert loaded.encoded is None
    assert loaded.issues == ("checkpoint_run_or_target_mismatch",)


@pytest.mark.parametrize("field,value", [
    ("file", "../decoder.c"), ("file", "/src/decoder.c"), ("file", "src/./decoder.c"),
    ("file", "src\\decoder.c"), ("subject", "Does this hold"), ("subject", "decode_header?"),
    ("subject", "decode header"), ("subject", " decode_header"), ("context", " x "),
    ("subject", "x" * 97), ("context", "x" * 1001), ("subject", "\ud800"),
    ("resolution", "question"), ("priority", "urgent"), ("line_start", 0),
    ("line_end", 9), ("source_line", 11), ("status", "verified"),
    ("attempt_count", True), ("attempt_count", -1), ("owner", "copied"),
])
def test_invalid_normalized_intent_refused(field, value):
    row = _request()
    row[field] = value
    with pytest.raises(ValueError):
        _payload(requests=[row])


def test_language_reference_preserves_exact_anchor_and_entry():
    row = _request(kind="language_reference", subject="unsigned integer conversion",
                   resolution="", entry_id="c11-conversion", source_line=15)
    payload = _payload(requests=[row])
    loaded = _load(checkpoint._encode_checkpoint(payload))
    assert loaded.advisory_data()["requests"][0] == row
    row["source_line"] = 21
    with pytest.raises(ValueError):
        _payload(requests=[row])


def test_concept_subject_and_empty_context_remain_accepted():
    row = _request(subject="object lifetime", resolution="concept", context="")
    assert _load(checkpoint._encode_checkpoint(_payload(requests=[row]))).encoded


def test_duplicate_request_and_counter_do_not_silently_coalesce():
    row = _request()
    with pytest.raises(ValueError, match="duplicate_request"):
        _payload(requests=[row, copy.deepcopy(row)])
    counter = {"unit_id": "decode-unit", "source": "a" * 64, "model_attempts": 4, "continuations": 2}
    with pytest.raises(ValueError, match="duplicate_counter"):
        _payload(unit_counters=[counter, counter.copy()])


def test_changed_request_cannot_retain_old_content_identity():
    row = _request()
    row["context"] = "different context"
    with pytest.raises(ValueError, match="request_invalid"):
        _payload(requests=[row])


@pytest.mark.parametrize("dependency", ["source", "reference_pack", "resolver", "policy"])
def test_dependency_change_requires_reevaluation_without_automatic_retry(dependency):
    loaded = _load(checkpoint._encode_checkpoint(_payload(requests=[_request(status="unavailable_terminal")])))
    old_bytes = loaded.encoded
    unchanged, = _dispositions(loaded, _dependencies())
    assert unchanged.state == "unavailable_unchanged" and unchanged.auto_retry is False
    changed, = _dispositions(loaded, _dependencies(**{dependency: "c" * 64}))
    assert changed.state == "dependency_change_requires_reevaluation"
    assert changed.changed_dependencies == (dependency,) and changed.auto_retry is False
    assert loaded.encoded == old_bytes


@pytest.mark.parametrize("state", ["dispatch_intent", "inflight", "outcome_unknown"])
def test_interrupted_dispatch_stays_unknown_even_after_source_change(state):
    row = _request(status=state, attempt_count=1, attempts=[
        {"attempt_id": "owned-attempt", "state": state, "accounting": "unknown"}])
    loaded = _load(checkpoint._encode_checkpoint(_payload(requests=[row], accounting_unknown=True)))
    disposition, = _dispositions(loaded, _dependencies(source="c" * 64))
    assert disposition.state == "outcome_unknown_requires_reconciliation"
    assert disposition.auto_retry is False
    assert loaded.advisory_data()["requests"][0]["attempt_count"] == 1
    with pytest.raises(ValueError, match="accounting_unknown_hidden"):
        _payload(requests=[row], accounting_unknown=False)


def test_settled_retryable_failure_still_requires_policy_and_new_admission():
    row = _request(status="unavailable_retryable", attempt_count=1, attempts=[
        {"attempt_id": "owned-attempt", "state": "failed", "accounting": "externally_settled"}])
    loaded = _load(checkpoint._encode_checkpoint(_payload(requests=[row])))
    disposition, = _dispositions(loaded, _dependencies())
    assert disposition.state == "retry_policy_and_fresh_admission_required"
    assert disposition.auto_retry is False


def test_saved_answer_and_delivery_digest_are_advisory_only():
    answer = {"text": "bounded descriptive context", "dependencies": _dependencies()}
    answer["digest"] = checkpoint._answer_identity(answer)
    row = _request(status="delivered", answer=answer, delivered_answer_digests=[answer["digest"]])
    loaded = _load(checkpoint._encode_checkpoint(_payload(requests=[row])))
    assert loaded.advisory_data()["requests"][0]["delivered_answer_digests"] == [answer["digest"]]
    assert _dispositions(loaded, _dependencies())[0].auto_retry is False
    answer["text"] = "mutated"
    with pytest.raises(ValueError, match="request_invalid"):
        _payload(requests=[row])


def test_budgets_apply_before_parse_and_writer_preserves_existing_bytes(tmp_path, monkeypatch):
    original = _payload()
    checkpoint._write_checkpoint(tmp_path, original)
    before = (tmp_path / checkpoint.FILENAME).read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(checkpoint, "MAX_BYTES", 16)
        assert _load(before).issues == ("checkpoint_byte_budget",)
        with pytest.raises(ValueError, match="byte_budget"):
            checkpoint._write_checkpoint(tmp_path, original)
    assert (tmp_path / checkpoint.FILENAME).read_bytes() == before
    with monkeypatch.context() as patch:
        patch.setattr(checkpoint, "MAX_REQUESTS", 0)
        with pytest.raises(ValueError, match="request_invalid"):
            checkpoint._write_checkpoint(tmp_path, original)
    assert (tmp_path / checkpoint.FILENAME).read_bytes() == before


def test_missing_and_symlink_reader_keep_explicit_issue(tmp_path):
    missing = checkpoint._load_checkpoint(tmp_path, run_id="owned-run", target_fingerprint="b" * 64)
    assert missing.encoded is None and missing.issues == ("checkpoint_missing_or_unreadable",)
    actual = tmp_path / "actual.json"
    actual.write_bytes(checkpoint._encode_checkpoint(_payload()))
    (tmp_path / checkpoint.FILENAME).symlink_to(actual)
    refused = checkpoint._load_checkpoint(tmp_path, run_id="owned-run", target_fingerprint="b" * 64)
    assert refused.encoded is None and refused.issues
    assert actual.read_bytes() == checkpoint._encode_checkpoint(_payload())


def test_write_failure_retains_previous_file(tmp_path, monkeypatch):
    payload = _payload()
    checkpoint._write_checkpoint(tmp_path, payload)
    before = (tmp_path / checkpoint.FILENAME).read_bytes()

    def fail(*args, **kwargs):
        raise OSError("owned write refusal")

    monkeypatch.setattr(checkpoint, "write_bytes_atomically", fail)
    result = checkpoint._write_checkpoint(tmp_path, _payload(generation=2))
    assert result.encoded is None and result.issues == ("checkpoint_write_failed",)
    assert (tmp_path / checkpoint.FILENAME).read_bytes() == before


def test_readback_failure_never_claims_commit_or_rollback(tmp_path, monkeypatch):
    def unreadable(*args, **kwargs):
        return checkpoint.CheckpointRead(None, ("checkpoint_read_failed",))

    monkeypatch.setattr(checkpoint, "_load_checkpoint", unreadable)
    result = checkpoint._write_checkpoint(tmp_path, _payload())
    assert result.encoded is None and result.issues == ("checkpoint_readback_failed",)
    assert (tmp_path / checkpoint.FILENAME).is_file()


def test_cancellation_after_publication_propagates_without_dispatch_claim(tmp_path, monkeypatch):
    real_write = checkpoint.write_bytes_atomically

    def cancel(*args, **kwargs):
        real_write(*args, **kwargs)
        raise KeyboardInterrupt("owned cancellation after atomic publication")

    monkeypatch.setattr(checkpoint, "write_bytes_atomically", cancel)
    with pytest.raises(KeyboardInterrupt):
        checkpoint._write_checkpoint(tmp_path, _payload())
    loaded = checkpoint._load_checkpoint(tmp_path, run_id="owned-run", target_fingerprint="b" * 64)
    assert loaded.encoded and loaded.authority is False
    assert _dispositions(loaded, _dependencies())[0].auto_retry is False


def test_public_result_constructors_cannot_set_authority_or_retry():
    with pytest.raises(TypeError):
        checkpoint.CheckpointRead(None, (), authority=True)
    with pytest.raises(TypeError):
        checkpoint.ResumeDisposition("a" * 64, "ready", (), auto_retry=True)
    forged = checkpoint.CheckpointRead(b'{"authority":true}', ())
    assert forged.advisory_data() is None and forged.authority is False


def test_current_dependencies_are_bound_per_request_not_whole_checkpoint():
    first = _request()
    second = _request(subject="decode_payload", historical_request_id="another-request")
    loaded = _load(checkpoint._encode_checkpoint(_payload(requests=[first, second])))
    dispositions = checkpoint._resume_dispositions(loaded, {
        first["intent_id"]: _dependencies(),
        second["intent_id"]: _dependencies(reference_pack="c" * 64),
    })
    assert dispositions[0].state == checkpoint.REBIND
    assert dispositions[1].changed_dependencies == ("reference_pack",)
    missing = checkpoint._resume_dispositions(loaded, {})
    assert all(item.state == "current_dependencies_unavailable" and not item.auto_retry for item in missing)


def test_history_and_counter_limits_refuse_before_serialization(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(checkpoint, "MAX_COUNTERS", 0)
        with pytest.raises(ValueError, match="counters_invalid"):
            _payload()
    attempts = [{"attempt_id": str(n), "state": "completed", "accounting": "externally_settled"}
                for n in range(checkpoint.MAX_HISTORY + 1)]
    with pytest.raises(ValueError, match="request_invalid"):
        _payload(requests=[_request(attempt_count=len(attempts), attempts=attempts)])


def test_missing_or_mismatched_answer_cannot_look_delivered():
    with pytest.raises(ValueError, match="request_invalid"):
        _payload(requests=[_request(status="answer_saved")])
    answer = {"text": "stale source context", "dependencies": _dependencies(source="c" * 64)}
    answer["digest"] = checkpoint._answer_identity(answer)
    with pytest.raises(ValueError, match="request_invalid"):
        _payload(requests=[_request(status="delivered", answer=answer)])


@pytest.mark.parametrize("row_status", ["registered", "deferred_budget", "answer_saved"])
@pytest.mark.parametrize("attempt_state", ["dispatch_intent", "inflight", "outcome_unknown"])
@pytest.mark.parametrize("accounting", ["externally_settled", "not_dispatched"])
@pytest.mark.parametrize("changed", [False, True])
def test_attempt_outcome_survives_settled_accounting_and_stale_row_status(
        row_status, attempt_state, accounting, changed):
    answer = None
    if row_status == "answer_saved":
        answer = {"text": "earlier advisory answer", "dependencies": _dependencies()}
        answer["digest"] = checkpoint._answer_identity(answer)
    row = _request(status=row_status, answer=answer, attempt_count=1, attempts=[
        {"attempt_id": "unresolved-result", "state": attempt_state, "accounting": accounting}])
    payload = _payload(requests=[row], accounting_unknown=False)
    loaded = _load(checkpoint._encode_checkpoint(payload))
    before = loaded.encoded
    current = _dependencies(resolver="c" * 64) if changed else _dependencies()
    disposition, = _dispositions(loaded, current)
    assert disposition.state == "outcome_unknown_requires_reconciliation"
    assert disposition.changed_dependencies == (("resolver",) if changed else ())
    assert disposition.auto_retry is False and disposition.rebind == checkpoint.REBIND
    retained = loaded.advisory_data()
    assert retained["accounting_unknown"] is False
    assert retained["requests"][0]["attempts"][0]["accounting"] == accounting
    assert retained["requests"][0]["attempt_count"] == 1
    assert loaded.encoded == before


@pytest.mark.parametrize("attempt_state", ["completed", "failed"])
def test_settled_terminal_attempt_does_not_invent_outcome_or_cost_uncertainty(attempt_state):
    row = _request(status="registered", attempt_count=1, attempts=[
        {"attempt_id": "terminal-result", "state": attempt_state, "accounting": "externally_settled"}])
    loaded = _load(checkpoint._encode_checkpoint(_payload(requests=[row], accounting_unknown=False)))
    disposition, = _dispositions(loaded, _dependencies())
    assert disposition.state == checkpoint.REBIND and disposition.auto_retry is False
    assert loaded.advisory_data()["accounting_unknown"] is False


def test_known_result_with_unknown_billing_retains_accounting_issue_separately():
    row = _request(status="registered", attempt_count=1, attempts=[
        {"attempt_id": "terminal-result", "state": "completed", "accounting": "unknown"}])
    loaded = _load(checkpoint._encode_checkpoint(_payload(requests=[row], accounting_unknown=True)))
    disposition, = _dispositions(loaded, _dependencies())
    assert disposition.state == "accounting_unknown_requires_reconciliation"
    assert disposition.auto_retry is False
    assert loaded.advisory_data()["accounting_unknown"] is True


@pytest.mark.parametrize("context", ["ascii text", "é" * 60, "😀" * 30])
@pytest.mark.parametrize("canonical_offset", [-1, 0, 1])
def test_decoder_canonical_output_budget_below_equal_above_boundary(
        monkeypatch, context, canonical_offset):
    payload = _payload(requests=[_request(context=context)])
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    canonical = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    limit = len(canonical) + canonical_offset
    monkeypatch.setattr(checkpoint, "MAX_BYTES", limit)
    loaded = _load(raw)
    if canonical_offset < 0:
        assert loaded.encoded is None and loaded.advisory_data() is None
        expected = "checkpoint_byte_budget" if len(raw) > limit else "checkpoint_canonical_byte_budget"
        assert loaded.issues == (expected,)
    else:
        assert loaded.encoded == canonical and len(loaded.encoded) <= limit
        assert loaded.advisory_data() == payload
        assert loaded.authentication == "unverified" and loaded.authority is False
        assert _dispositions(loaded, _dependencies())[0].auto_retry is False


def _committed_case(tmp_path, monkeypatch, *, accounting_anchor=True):
    """Use the real existing lifecycle identity and run-bound accounting signer."""
    import time

    from core.audit.attempt_reservations import AttemptReservations
    from core.json import save_json
    from core.run.report_identity import fresh_identity
    from core.testing.state_isolation import pin_user_state_dirs

    pin_user_state_dirs(monkeypatch, tmp_path / "owned-state")
    target, out = tmp_path / "target", tmp_path / "run"
    target.mkdir()
    out.mkdir()
    identity = fresh_identity()
    save_json(out / ".raptor-run.json", {"version": 2, "command": "audit", "status": "running",
        "target_path": str(target.resolve()), "reporting_identity": identity, "extra": {}})
    if accounting_anchor:
        store = AttemptReservations(out, resume=False)
        assert store.gap is None
    context = {"lifecycle_identity": identity, "target_root": target,
        "target_fingerprint": "b" * 64, "source_fingerprint": "c" * 64,
        "configuration_fingerprint": "d" * 64, "deadline_monotonic": time.monotonic() + 30}
    return out, context, _payload(run_id=identity["run_id"])


def test_real_authenticated_commit_selects_bytes_without_restoring_grants(tmp_path, monkeypatch):
    from core.audit.attempt_reservations import AttemptReservations

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is not None and result.commit_digest is not None, result.issues
    assert result.saved.advisory_data() == payload
    assert result.saved.authentication == "unverified"
    assert not result.authority and not result.source_verified and not result.auto_retry
    assert result.accounting_revalidation_required and result.counter_floor_revalidation_required
    loaded = checkpoint._load_committed_checkpoint(out, **context)
    assert loaded == result
    store = AttemptReservations(out, resume=True)
    assert store.gap is None and store.known_spend_usd == 0 and store.pending() == []
    again = checkpoint._commit_checkpoint(out, payload, **context)
    assert again.commit_digest == result.commit_digest
    assert len(list(out.glob("knowledge-checkpoint-*.json"))) == 1


def test_second_generation_keeps_original_immutable_bytes_and_chain(tmp_path, monkeypatch):
    out, context, first = _committed_case(tmp_path, monkeypatch)
    before = checkpoint._commit_checkpoint(out, first, **context)
    assert before.saved is not None, before.issues
    original_bytes = {path.name: path.read_bytes() for path in out.glob("knowledge-checkpoint-*.json")}
    second = _payload(run_id=context["lifecycle_identity"]["run_id"], generation=2,
        previous_digest=first["payload_digest"], processing_limitations=["deadline_stop"])
    after = checkpoint._commit_checkpoint(out, second, **context)
    assert after.saved.advisory_data() == second, after.issues
    assert after.commit_digest != before.commit_digest
    for name, raw in original_bytes.items():
        assert (out / name).read_bytes() == raw
    assert len(list(out.glob("knowledge-checkpoint-*.json"))) == 2


@pytest.mark.parametrize("field", ["target_fingerprint", "source_fingerprint", "configuration_fingerprint"])
def test_live_context_mismatch_declines_authenticated_saved_bytes(tmp_path, monkeypatch, field):
    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    changed = {**context, field: "e" * 64}
    result = checkpoint._load_committed_checkpoint(out, **changed)
    assert result.saved is None and result.issues == ("checkpoint_current_context_mismatch",)
    assert not result.auto_retry


def test_copied_commit_and_bytes_do_not_authenticate_another_run_directory(tmp_path, monkeypatch):
    import shutil

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    copied = tmp_path / "copied-run"
    shutil.copytree(out, copied)
    result = checkpoint._load_committed_checkpoint(copied, **context)
    assert result.saved is None and result.issues
    assert not result.authority and not result.auto_retry


def test_missing_genuine_accounting_anchor_is_not_replaced_by_metadata_json(tmp_path, monkeypatch):
    out, context, payload = _committed_case(tmp_path, monkeypatch, accounting_anchor=False)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is None and result.issues
    assert not list(out.glob("knowledge-checkpoint-*.json"))


def test_existing_unstamped_checkpoint_row_declines_not_silently_skips(tmp_path, monkeypatch):
    from core.audit import record
    from core.json.jsonl import _append_jsonl_bytes

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    _append_jsonl_bytes(record.audit_log_append_path(out), b'{"action":"knowledge_checkpoint_commit"}\n')
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is None and result.issues == ("checkpoint_commit_unverified_or_invalid",)


def test_missing_signature_at_commit_never_publishes_resumable_bytes(tmp_path, monkeypatch):
    from core.audit import record

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    real_stamp = record.stamp_audit_log_row

    def unsigned(row, root):
        stamped = real_stamp(row, root)
        stamped.pop("integrity", None)
        return stamped

    monkeypatch.setattr(record, "stamp_audit_log_row", unsigned)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is None and result.issues == ("checkpoint_commit_signature_unavailable",)
    assert not list(out.glob("knowledge-checkpoint-*.json"))


@pytest.mark.parametrize("suffix", [b'{"action":', b'{"action":"other"}', b'[]\n',
    b'{"action":"x","action":"y"}\n'])
def test_truncated_or_ambiguous_physical_audit_line_blocks_selection(tmp_path, monkeypatch, suffix):
    from core.audit import record
    from core.json.jsonl import _append_jsonl_bytes

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    _append_jsonl_bytes(record.audit_log_append_path(out), suffix)
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is None and result.issues
    assert not result.auto_retry


def test_changed_immutable_bytes_cannot_match_genuine_journal_digest(tmp_path, monkeypatch):
    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    path, = out.glob("knowledge-checkpoint-*.json")
    path.write_bytes(b"{}")
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is None and result.issues == ("checkpoint_committed_bytes_mismatch",)


def test_payload_write_then_append_failure_leaves_visible_uncommitted_state(tmp_path, monkeypatch):
    from core.json import jsonl

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    real_append = jsonl._append_jsonl_bytes

    def fail(path, line, **kwargs):
        raise OSError("owned audit append refusal")

    monkeypatch.setattr(jsonl, "_append_jsonl_bytes", fail)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is None and list(out.glob("knowledge-checkpoint-*.json"))
    refused = checkpoint._load_committed_checkpoint(out, **context)
    assert refused.saved is None and refused.issues
    # Retrying persistence of the SAME bytes is not dispatching an old model call.
    monkeypatch.setattr(jsonl, "_append_jsonl_bytes", real_append)
    restored = checkpoint._commit_checkpoint(out, payload, **context)
    assert restored.saved is not None and restored.auto_retry is False, restored.issues


def test_partial_append_is_never_a_successful_commit(tmp_path, monkeypatch):
    from core.json import jsonl

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    real_append = jsonl._append_jsonl_bytes

    def partial(path, line, **kwargs):
        real_append(path, line[:len(line) // 2], **kwargs)
        raise OSError("owned partial append")

    monkeypatch.setattr(jsonl, "_append_jsonl_bytes", partial)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is None
    readback = checkpoint._load_committed_checkpoint(out, **context)
    assert readback.saved is None and readback.issues
    assert not readback.auto_retry


@pytest.mark.parametrize("boundary", ["after_bytes", "after_commit_row"])
def test_cancellation_has_no_implicit_retry_or_rollback_claim(tmp_path, monkeypatch, boundary):
    from core.json import jsonl

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    if boundary == "after_bytes":
        real_write = checkpoint.write_bytes_atomically

        def cancel(*args, **kwargs):
            real_write(*args, **kwargs)
            raise KeyboardInterrupt("owned cancellation after immutable bytes")

        monkeypatch.setattr(checkpoint, "write_bytes_atomically", cancel)
    else:
        real_append = jsonl._append_jsonl_bytes

        def cancel(*args, **kwargs):
            real_append(*args, **kwargs)
            raise KeyboardInterrupt("owned cancellation after genuine row append")

        monkeypatch.setattr(jsonl, "_append_jsonl_bytes", cancel)
    with pytest.raises(KeyboardInterrupt):
        checkpoint._commit_checkpoint(out, payload, **context)
    readback = checkpoint._load_committed_checkpoint(out, **context)
    if boundary == "after_bytes":
        assert readback.saved is None
    else:
        assert readback.saved is not None, readback.issues
    assert not readback.authority and not readback.auto_retry
    assert readback.accounting_revalidation_required and readback.counter_floor_revalidation_required


def test_later_real_pending_accounting_is_not_reset_by_older_checkpoint(tmp_path, monkeypatch):
    from core.audit.attempt_reservations import AttemptReservations

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    store = AttemptReservations(out, resume=True)
    admitted = {"call_id": "new-call", "attempt_id": "new-attempt", "work_id": "study:new",
        "call_class": "study", "provider": "scripted", "model": "inert",
        "beneficiaries": ["decode-unit"], "reservation_usd": 1.0, "reservation_tokens": 10,
        "reservation_kind": "prepared"}
    assert store.admit(admitted)
    readback = checkpoint._load_committed_checkpoint(out, **context)
    assert readback.saved is not None, readback.issues
    assert readback.accounting_revalidation_required and readback.counter_floor_revalidation_required
    recovered = AttemptReservations(out, resume=True)
    assert recovered.gap is None and len(recovered.pending()) == 1
    assert recovered.pending()[0]["attempt_id"] == "new-attempt"
    assert recovered.known_spend_usd == store.known_spend_usd
    assert readback.saved.advisory_data()["unit_counters"][0]["model_attempts"] == 4
    assert readback.auto_retry is False


def test_future_segment_still_requires_current_lifecycle_identity(tmp_path, monkeypatch):
    from core.json import save_json
    from core.run.metadata import load_run_metadata

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    metadata = load_run_metadata(out)
    metadata["reporting_identity"]["segment"] = 2
    save_json(out / ".raptor-run.json", metadata)
    stale = checkpoint._load_committed_checkpoint(out, **context)
    assert stale.saved is None and stale.issues == ("checkpoint_lifecycle_or_target_mismatch",)
    current = {**context, "lifecycle_identity": {**context["lifecycle_identity"], "segment": 2}}
    readback = checkpoint._load_committed_checkpoint(out, **current)
    assert readback.saved is not None, readback.issues
    assert readback.rebind == checkpoint.REBIND and not readback.auto_retry


def test_missing_key_cannot_authenticate_even_existing_genuine_rows(tmp_path, monkeypatch):
    from core.coverage import journal_mac

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    monkeypatch.setattr(journal_mac, "_load_or_create_key", lambda: None)
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is None and result.issues == ("checkpoint_accounting_row_unverified",)
    assert not result.auto_retry


def test_expired_owner_deadline_never_starts_a_checkpoint_commit(tmp_path, monkeypatch):
    out, context, payload = _committed_case(tmp_path, monkeypatch)
    expired = {**context, "deadline_monotonic": 0.0}
    result = checkpoint._commit_checkpoint(out, payload, **expired)
    assert result.saved is None
    assert result.issues == ("checkpoint_commit_deadline_unavailable_or_expired",)
    assert not list(out.glob("knowledge-checkpoint-*.json"))


def test_journal_scan_byte_budget_is_visible_and_never_claims_no_pending(tmp_path, monkeypatch):
    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    monkeypatch.setattr(checkpoint, "_MAX_TRAIL_BYTES", 1)
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is None and result.issues == ("checkpoint_audit_trail_byte_budget",)


def test_byte_provenance_is_not_current_source_or_counter_floor_admission(tmp_path, monkeypatch):
    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    # A caller that dishonestly reuses an old fingerprint has NOT captured
    # current source. The byte-selection layer makes no freshness claim.
    (context["target_root"] / "changed.c").write_text("changed source outside captured context")
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is not None, result.issues
    assert result.source_verified is False and result.rebind == checkpoint.REBIND
    assert result.accounting_revalidation_required and result.counter_floor_revalidation_required
    assert result.auto_retry is False


def test_new_uncommitted_generation_cannot_silently_fall_back_to_older_commit(tmp_path, monkeypatch):
    from core.json import jsonl

    out, context, first = _committed_case(tmp_path, monkeypatch)
    before = checkpoint._commit_checkpoint(out, first, **context)
    assert before.saved is not None, before.issues
    second = _payload(run_id=context["lifecycle_identity"]["run_id"], generation=2,
        previous_digest=first["payload_digest"], processing_limitations=["new unresolved intent"])

    def fail(*args, **kwargs):
        raise OSError("owned second-generation append refusal")

    monkeypatch.setattr(jsonl, "_append_jsonl_bytes", fail)
    result = checkpoint._commit_checkpoint(out, second, **context)
    assert result.saved is None
    selected = checkpoint._load_committed_checkpoint(out, **context)
    assert selected.saved is None and selected.issues == ("checkpoint_uncommitted_bytes_present",)
    assert not selected.auto_retry


def test_changed_lifecycle_during_readback_prevents_commit(tmp_path, monkeypatch):
    from core.json import save_json
    from core.run.metadata import load_run_metadata

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    real_readback = checkpoint._read_immutable_checkpoint

    def change(*args, **kwargs):
        result = real_readback(*args, **kwargs)
        metadata = load_run_metadata(out)
        metadata["reporting_identity"]["segment"] += 1
        save_json(out / ".raptor-run.json", metadata)
        return result

    monkeypatch.setattr(checkpoint, "_read_immutable_checkpoint", change)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is None and result.issues == ("checkpoint_lifecycle_or_target_mismatch",)
    assert not result.auto_retry


def test_tamper_after_commit_append_is_caught_by_final_readback(tmp_path, monkeypatch):
    from core.json import jsonl

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    real_append = jsonl._append_jsonl_bytes

    def tamper(path, line, **kwargs):
        real_append(path, line, **kwargs)
        data, = out.glob("knowledge-checkpoint-*.json")
        data.write_bytes(b"{}")

    monkeypatch.setattr(jsonl, "_append_jsonl_bytes", tamper)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is None and result.issues == ("checkpoint_committed_bytes_mismatch",)


def test_signed_byte_name_does_not_allow_symlink_replacement(tmp_path, monkeypatch):
    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    path, = out.glob("knowledge-checkpoint-*.json")
    saved = path.read_bytes()
    outside = tmp_path / "outside.json"
    outside.write_bytes(saved)
    path.unlink()
    path.symlink_to(outside)
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is None and result.issues == ("checkpoint_committed_bytes_unreadable",)
    assert outside.read_bytes() == saved


def test_actual_later_reported_spend_survives_reading_older_checkpoint(tmp_path, monkeypatch):
    from core.audit.attempt_reservations import AttemptReservations

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    assert checkpoint._commit_checkpoint(out, payload, **context).saved is not None
    store = AttemptReservations(out, resume=True)
    admission = {"call_id": "reported-call", "attempt_id": "reported-attempt", "work_id": "study:new",
        "call_class": "study", "provider": "scripted", "model": "inert", "beneficiaries": ["decode-unit"],
        "reservation_usd": 1.0, "reservation_tokens": 10, "reservation_kind": "prepared"}
    assert store.admit(admission)
    assert store.finish("reported-attempt", cost_usd=0.5, tokens_in=1, tokens_out=1, outcome_event="call")
    result = checkpoint._load_committed_checkpoint(out, **context)
    assert result.saved is not None and result.counter_floor_revalidation_required
    recovered = AttemptReservations(out, resume=True)
    assert recovered.gap is None and recovered.known_spend_usd == 0.5
    assert recovered.pending() == [] and not result.auto_retry


def test_precommit_immutable_readback_failure_appends_no_checkpoint_row(tmp_path, monkeypatch):
    from core.audit import record

    out, context, payload = _committed_case(tmp_path, monkeypatch)
    real_write = checkpoint.write_bytes_atomically

    def corrupt(path, raw, **kwargs):
        real_write(path, raw, **kwargs)
        path.write_bytes(b"{}")

    monkeypatch.setattr(checkpoint, "write_bytes_atomically", corrupt)
    result = checkpoint._commit_checkpoint(out, payload, **context)
    assert result.saved is None and result.issues == ("checkpoint_committed_bytes_mismatch",)
    rows = record.load_verified_audit_log(out)
    assert not any(row.get("action") == "knowledge_checkpoint_commit" for row in rows)


def test_commit_result_cannot_disable_fresh_admission_requirements():
    with pytest.raises(TypeError):
        checkpoint.CheckpointCommitRead(None, (), accounting_revalidation_required=False)
    with pytest.raises(TypeError):
        checkpoint.CheckpointCommitRead(None, (), counter_floor_revalidation_required=False)
    with pytest.raises(TypeError):
        checkpoint.CheckpointCommitRead(None, (), auto_retry=True)


# Admission and checkpoint restore share spelling rules, not execution authority.
def _registered_identifier(subject):
    from core.audit.knowledge_requests import KnowledgeOrigin, register_requests

    origin = KnowledgeOrigin("owned-pass", "src/decoder.c", "decode", 10, 20, None)
    return register_requests({"reading_list": [{
        "subject": subject, "resolution": "identifier", "context": "owned parser input",
        "priority": "normal",
    }]}, origin)


def _historical_request(request):
    return _request(
        historical_request_id=request.request_id, historical_pass_id=request.origin.pass_id,
        file=request.origin.file, function=request.origin.function,
        line_start=request.origin.line_start, line_end=request.origin.line_end,
        kind=request.kind, subject=request.subject, context=request.context,
        priority=request.priority, resolution=request.resolution,
        entry_id=request.entry_id, source_line=request.source_line,
    )


@pytest.mark.parametrize("subject", [
    "decode_header", "pkg.decode_header", "pkg::decode_header", "Δέλτα", "对象.μέλος", "\u037a",
])
def test_registered_identifier_checkpoint_roundtrip_stays_advisory(tmp_path, subject):
    batch = _registered_identifier(subject)
    assert len(batch.accepted) == 1 and not batch.rejected
    request, = batch.accepted
    payload = _payload(requests=[_historical_request(request)])
    checkpoint._write_checkpoint(tmp_path, payload)
    loaded = checkpoint._load_checkpoint(tmp_path, run_id="owned-run", target_fingerprint="b" * 64)
    row, = loaded.advisory_data()["requests"]
    assert row["subject"] == subject
    assert row["historical_request_id"] == request.request_id
    assert loaded.authority is False and loaded.source_verified is False
    assert loaded.authentication == "unverified" and loaded.rebind == checkpoint.REBIND
    disposition, = _dispositions(loaded, _dependencies())
    assert disposition.state == checkpoint.REBIND and disposition.auto_retry is False


def test_checkpoint_identifier_spelling_is_not_normalized(tmp_path):
    requests = [_registered_identifier(subject).accepted[0] for subject in ("K", "K")]
    rows = [_historical_request(request) for request in requests]
    assert rows[0]["intent_id"] != rows[1]["intent_id"]
    checkpoint._write_checkpoint(tmp_path, _payload(requests=rows))
    loaded = checkpoint._load_checkpoint(tmp_path, run_id="owned-run", target_fingerprint="b" * 64)
    assert [row["subject"] for row in loaded.advisory_data()["requests"]] == ["K", "K"]
    assert loaded.authority is False and loaded.rebind == checkpoint.REBIND


@pytest.mark.parametrize("subject", [
    "obj..field", "obj::", "::name", "obj:field", "obj->field", "name?", "bad\x00name", "bad\tname", "9name",
])
def test_malformed_identifier_refused_by_admission_and_checkpoint(subject):
    batch = _registered_identifier(subject)
    assert not batch.accepted and batch.rejected
    # Recompute the intent identity, so refusal does not rely on a stale digest.
    with pytest.raises(ValueError, match="checkpoint_request_invalid"):
        _payload(requests=[_request(subject=subject)])


def test_checkpoint_subject_utf8_boundary_roundtrip_and_visible_neighbor_refusal(tmp_path):
    from core.audit.knowledge_requests import KnowledgeOrigin, register_requests

    origin = KnowledgeOrigin("owned-pass", "src/decoder.c", "decode", 10, 20, None)
    batch = register_requests({"reading_list": [
        {"subject": "Ω" * 49}, {"subject": "Ω" * 48}, {"subject": "Neighbor"},
    ]}, origin)
    assert [request.subject for request in batch.accepted] == ["Ω" * 48, "Neighbor"]
    assert len(batch.rejected) == 1
    assert batch.rejected[0].index == 0 and batch.rejected[0].reason == "invalid_request_fields"
    checkpoint._write_checkpoint(tmp_path, _payload(
        requests=[_historical_request(request) for request in batch.accepted]))
    loaded = checkpoint._load_checkpoint(tmp_path, run_id="owned-run", target_fingerprint="b" * 64)
    assert [row["subject"] for row in loaded.advisory_data()["requests"]] == ["Ω" * 48, "Neighbor"]
    assert loaded.authority is False and loaded.rebind == checkpoint.REBIND


@pytest.mark.parametrize("field,limit", [
    ("subject", 96), ("context", 1000), ("topic", 512), ("needed_for", 1000), ("entry_id", 96),
])
def test_checkpoint_text_field_byte_caps_match_live_admission(field, limit):
    from core.audit.knowledge_requests import KnowledgeOrigin, register_requests

    origin = KnowledgeOrigin("owned-pass", "src/decoder.c", "decode", 10, 20, None)
    reference = field in {"topic", "needed_for", "entry_id"}
    key = "language_reference_requests" if reference else "reading_list"
    base = {"topic": "Topic"} if reference else {"subject": "Subject"}
    good = {**base, field: "Ω" * (limit // 2)}
    bad = {**base, field: "Ω" * (limit // 2 + 1)}
    batch = register_requests({key: [bad, good]}, origin)
    assert len(batch.accepted) == 1 and len(batch.rejected) == 1
    assert batch.rejected[0].index == 0
    _payload(requests=[_historical_request(batch.accepted[0])])
