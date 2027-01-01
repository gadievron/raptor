"""Captured bytes are stable data, without compiler or closure authority."""
from dataclasses import FrozenInstanceError
import hashlib

import pytest

from core.inventory import compiler_inputs as capture


def _bundle(root, inputs=(), **kwargs):
    return capture.capture_compiler_inputs(root, source="main.c", inputs=inputs,
                                           configuration_id=kwargs.pop("configuration_id", "debug"), **kwargs)


def test_actual_capture_retains_exact_bytes_after_host_mutation(tmp_path):
    source = tmp_path / "main.c"
    source.write_bytes(b'#include "header.h"\nint main(void) {return VALUE;}\n')
    (tmp_path / "header.h").write_bytes(b"#define VALUE 0\n")
    first = _bundle(tmp_path, ("header.h",))
    assert first.captured_inputs_complete
    assert first.source_sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
    expected = tuple((item.logical_path, item.sha256, item.data) for item in first.inputs)
    source.write_bytes(b"rewritten")
    (tmp_path / "header.h").unlink()
    assert expected == tuple((item.logical_path, item.sha256, item.data) for item in first.inputs)
    assert not first.coherent_snapshot
    assert not first.compiler_authenticated
    assert not first.dependency_closure_verified
    with pytest.raises(FrozenInstanceError):
        first.inputs = ()
    assert "int main" not in repr(first)


def test_manifest_and_identity_bind_source_bytes_config_and_admitted_set(tmp_path):
    (tmp_path / "main.c").write_bytes(b"main")
    (tmp_path / "header.h").write_bytes(b"header")
    (tmp_path / "other.h").write_bytes(b"other")
    first = _bundle(tmp_path, ("header.h", "main.c"))
    reordered = _bundle(tmp_path, ("main.c", "header.h", "header.h"))
    assert first == reordered
    assert first.manifest() == (("header.h", hashlib.sha256(b"header").hexdigest(), 6),
                                ("main.c", hashlib.sha256(b"main").hexdigest(), 4))
    assert _bundle(tmp_path, ("header.h",), configuration_id="release").bundle_id != first.bundle_id
    assert _bundle(tmp_path, ("other.h",)).bundle_id != first.bundle_id
    (tmp_path / "main.c").write_bytes(b"MAIN")
    assert _bundle(tmp_path, ("header.h",)).bundle_id != first.bundle_id


@pytest.mark.parametrize("path", ["../escape.h", "/etc/passwd", "a/../header.h", "./header.h",
                                  "a//header.h", "a\\header.h", "C:header.h", "header.h\n", "\ud800"])
def test_invalid_logical_input_never_reaches_open(tmp_path, monkeypatch, path):
    (tmp_path / "main.c").write_bytes(b"main")
    real_open = capture.open_regular_beneath
    opened = []
    def recorded(root, relative, mode):
        opened.append(str(relative))
        return real_open(root, relative, mode)
    monkeypatch.setattr(capture, "open_regular_beneath", recorded)
    result = _bundle(tmp_path, (path,))
    assert opened == ["main.c"]
    assert result.source_sha256 is not None
    assert not result.captured_inputs_complete
    assert result.losses == (capture.CompilerInputLoss(None, "input-path-invalid"),)


@pytest.mark.parametrize("kind", ["file-link", "directory-link", "directory", "missing", "root-link"])
def test_actual_anchored_reader_refuses_redirects_and_nonregular_inputs(tmp_path, kind):
    root = tmp_path / "root"
    root.mkdir()
    (root / "main.c").write_bytes(b"main")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_bytes(b"secret")
    if kind == "file-link":
        (root / "input").symlink_to(outside / "secret")
        logical = "input"
    elif kind == "directory-link":
        (root / "input").symlink_to(outside, target_is_directory=True)
        logical = "input/secret"
    elif kind == "directory":
        (root / "input").mkdir()
        logical = "input"
    elif kind == "root-link":
        link = tmp_path / "link"
        link.symlink_to(root, target_is_directory=True)
        root = link
        logical = "input"
    else:
        logical = "missing"
    result = _bundle(root, (logical,))
    assert not result.captured_inputs_complete
    assert any(loss.reason == "input-unavailable" for loss in result.losses)
    assert all(item.data != b"secret" for item in result.inputs)


def test_file_and_total_byte_budgets_keep_valid_siblings(tmp_path):
    (tmp_path / "main.c").write_bytes(b"main")
    (tmp_path / "a.h").write_bytes(b"aaa")
    (tmp_path / "large.h").write_bytes(b"L" * 10)
    limits = capture.CompilerInputLimits(max_file_bytes=5, max_total_bytes=7)
    result = _bundle(tmp_path, ("large.h", "a.h"), limits=limits)
    assert [item.logical_path for item in result.inputs] == ["a.h", "main.c"]
    assert result.losses == (capture.CompilerInputLoss("large.h", "input-byte-limit"),)
    limited = _bundle(tmp_path, ("a.h",), limits=capture.CompilerInputLimits(max_total_bytes=3))
    assert limited.source_sha256 is None
    assert limited.losses == (capture.CompilerInputLoss("main.c", "total-byte-limit"),)


def test_count_budget_prioritises_source_and_records_omission(tmp_path):
    (tmp_path / "main.c").write_bytes(b"main")
    (tmp_path / "a.h").write_bytes(b"a")
    result = _bundle(tmp_path, ("a.h", "never-opened.h"), limits=capture.CompilerInputLimits(max_files=1))
    assert [item.logical_path for item in result.inputs] == ["main.c"]
    assert not result.captured_inputs_complete
    assert {loss.reason for loss in result.losses} == {"input-count-limit"}


def test_read_mutation_is_refused_without_losing_source_sibling(tmp_path, monkeypatch):
    (tmp_path / "main.c").write_bytes(b"main")
    header = tmp_path / "a.h"
    header.write_bytes(b"before")
    real_open = capture.open_regular_beneath
    class MutatingRead:
        def __init__(self, stream):
            self.stream = stream
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.stream.close()
        def fileno(self):
            return self.stream.fileno()
        def read(self, size):
            data = self.stream.read(size)
            header.write_bytes(b"changed contents")
            return data
    def opening(root, relative, mode):
        stream = real_open(root, relative, mode)
        return MutatingRead(stream) if str(relative) == "a.h" else stream
    monkeypatch.setattr(capture, "open_regular_beneath", opening)
    result = _bundle(tmp_path, ("a.h",))
    assert result.source_sha256 is not None
    assert [item.logical_path for item in result.inputs] == ["main.c"]
    assert result.losses == (capture.CompilerInputLoss("a.h", "input-changed-during-capture"),)


def test_invalid_source_and_configuration_cannot_mint_complete_bundle(tmp_path):
    result = capture.capture_compiler_inputs(tmp_path, source="../main.c", inputs=(), configuration_id="debug")
    assert result.source is None and not result.captured_inputs_complete
    assert result.losses == (capture.CompilerInputLoss(None, "source-path-invalid"),)
    with pytest.raises(ValueError):
        _bundle(tmp_path, configuration_id="")
    with pytest.raises(ValueError):
        _bundle(tmp_path, limits=capture.CompilerInputLimits(max_files=True))


def test_unpaired_surrogate_config_is_rejected_before_hashing(tmp_path):
    with pytest.raises(ValueError, match="configuration_id"):
        _bundle(tmp_path, configuration_id="\ud800")
