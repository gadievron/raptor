"""Interrupted state writers must leave neither scratch files nor open fds."""

import errno
import json
import os
from types import SimpleNamespace

import pytest


import core.atomic_fs as _os_fault_consumer
from core.testing.module_bindings import patch_module_attribute


@pytest.fixture(autouse=True)
def _isolate_delegated_os_faults(monkeypatch):
    """Forward delegated syscalls while preserving each borrowed OS view."""
    import core.atomic_fs as primary0
    import core.source.beneath as delegated0
    patch_module_attribute(monkeypatch, delegated0, "os", "open",
                           lambda *args, **kwargs: primary0.os.open(*args, **kwargs))


WRITERS = ("ledger", "resume", "summaries", "mutation", "labels", "staging")


@pytest.fixture(params=WRITERS)
def writer(request, tmp_path, monkeypatch):
    root = tmp_path / "state"
    root.mkdir()
    target = root / "state.json"
    target.write_text('{"source":{"line_end":1}}\n')
    private = request.param not in ("mutation", "labels")
    if request.param == "ledger":
        from packages.joern.heap_ledger import _write_rows

        save = lambda: _write_rows(target, [{"mb": 128}])
    elif request.param == "resume":
        # The private _atomic_write_json shim was single-homed onto
        # core.json.save_json; exercise the consumer through its own
        # module binding, mirroring the real sidecar call site
        # (mode=0o600). The save_json bypass census owns regression
        # protection against a return to inline dumps+write.
        from packages.openant import resume

        save = lambda: resume.save_json(
            target, {"checkpoint": "ready"}, mode=0o600)
    elif request.param == "summaries":
        from core.taint.summary_cache import SummaryCache

        save = lambda: SummaryCache().save(target)
    elif request.param == "mutation":
        from core.audit.corpus import mutation

        label = SimpleNamespace(
            provenance_kind="synthetic_mutant",
            function_id="state:f",
            source=SimpleNamespace(repo="demo", file=target.name),
            mutation={},
        )
        monkeypatch.setattr(
            mutation, "apply_mutation_to_text", lambda text, label: "changed\n"
        )
        save = lambda: mutation.apply_labels_to_tree([label], {"demo": root})
    elif request.param == "labels":
        from core.audit.corpus.lint import PIN_OK, PinCheck, _stamp_labels

        label = SimpleNamespace(source=SimpleNamespace(span_sha=""))
        check = PinCheck(
            label=label, path=target, outcome=PIN_OK, current_span_sha="123456789abc"
        )
        save = lambda: _stamp_labels([check])
    else:
        from packages.openant import scanner

        target.unlink()
        monkeypatch.setattr(
            scanner, "_operator_config_path", lambda: tmp_path / "absent.json"
        )
        target = root / scanner._XDG_STAGE_DIRNAME / "openant" / "config.json"
        save = lambda: scanner._stage_llm_config(root, "sonnet")
    return SimpleNamespace(
        root=root, target=target, save=save, private=private, kind=request.param
    )


def descriptors(monkeypatch):
    """Track real allocations through the shared state writer."""
    opened = set()
    original_open = os.open

    def tracked_open(*args, **kwargs):
        fd = original_open(*args, **kwargs)
        opened.add(fd)
        return fd

    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "open", tracked_open)
    return opened


def assert_closed(opened):
    for fd in opened:
        with pytest.raises(OSError) as error:
            os.fstat(fd)
        assert error.value.errno == errno.EBADF


def _assert_no_scratch(writer):
    assert [p for p in writer.root.rglob("*") if p.is_file()] in ([], [writer.target])


def test_stream_setup_failure_does_not_leak_descriptor(writer, monkeypatch):
    opened = descriptors(monkeypatch)

    def fail(*args, **kwargs):
        raise OSError("stream setup failed")

    # A writer which avoids fdopen entirely can complete successfully.
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "fdopen", fail)
    try:
        writer.save()
    except OSError:
        pass
    _assert_no_scratch(writer)
    assert_closed(opened)


def test_interrupted_permission_setup_closes_descriptor(writer, monkeypatch):
    opened = descriptors(monkeypatch)

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "fchmod", interrupt)
    try:
        writer.save()
    except KeyboardInterrupt:
        pass
    _assert_no_scratch(writer)
    assert_closed(opened)


@pytest.mark.parametrize("failure", [OSError, KeyboardInterrupt])
def test_failed_commit_preserves_destination_and_removes_scratch(
    writer, monkeypatch, failure
):
    before = writer.target.read_bytes() if writer.target.exists() else None
    opened = descriptors(monkeypatch)

    def fail(*args, **kwargs):
        raise failure("commit failed")

    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "replace", fail)
    try:
        writer.save()
    except (OSError, KeyboardInterrupt):
        pass
    if before is None:
        assert not writer.target.exists()
    else:
        assert writer.target.read_bytes() == before
    _assert_no_scratch(writer)
    assert_closed(opened)


def test_writer_sets_private_or_preserves_existing_permissions(writer):
    if writer.target.exists():
        writer.target.chmod(0o751)
    writer.save()
    expected = 0o600 if writer.private else 0o751
    assert writer.target.stat().st_mode & 0o777 == expected
    _assert_no_scratch(writer)


def test_heap_ledger_serialization_failure_leaves_no_scratch(tmp_path):
    from packages.joern.heap_ledger import _write_rows

    ledger_root = tmp_path / "ledger-data"
    ledger_root.mkdir()
    target = ledger_root / "ledger.json"
    target.write_text("previous ledger")
    # _write_rows now rides save_json, whose default hook stringifies
    # arbitrary objects; its serialization failure mode is the
    # non-finite-float rejection (ValueError on both encoder paths).
    with pytest.raises(ValueError):
        _write_rows(target, [{"mb": float("nan")}])
    assert target.read_text() == "previous ledger"
    assert list(ledger_root.iterdir()) == [target]


def test_short_writes_commit_complete_content(writer, monkeypatch):
    original_write = os.write
    calls = []

    def short(fd, content):
        calls.append(len(content))
        return original_write(fd, content[:3])

    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "write", short)
    writer.save()
    assert len(calls) > 1
    if writer.kind == "mutation":
        assert writer.target.read_text() == "changed\n"
    else:
        data = json.loads(writer.target.read_text())
        if writer.kind == "ledger":
            assert data["rows"] == [{"mb": 128}]
        elif writer.kind == "resume":
            assert data == {"checkpoint": "ready"}
        elif writer.kind == "summaries":
            assert data["entries"] == {}
        elif writer.kind == "labels":
            assert data["source"]["span_sha"] == "123456789abc"
        else:
            assert "raptor-sonnet" in data["llm_configs"]
    _assert_no_scratch(writer)


def test_disk_full_does_not_commit_partial_state(writer, monkeypatch):
    before = writer.target.read_bytes() if writer.target.exists() else None
    opened = descriptors(monkeypatch)
    original_write = os.write
    calls = []

    def full(fd, content):
        if calls:
            raise OSError(errno.ENOSPC, "no space left")
        calls.append(fd)
        return original_write(fd, content[:1])

    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "write", full)
    try:
        writer.save()
    except OSError as error:
        assert error.errno == errno.ENOSPC
    assert len(calls) == 1
    if before is None:
        assert not writer.target.exists()
    else:
        assert writer.target.read_bytes() == before
    _assert_no_scratch(writer)
    assert_closed(opened)
