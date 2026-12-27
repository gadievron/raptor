"""Offline evidence CLI stays usable in the pytest-only CI tier."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_original_sys_path = sys.path
try:
    sys.path = [str(ROOT / ".github/scripts"), *_original_sys_path]
    import capture_container_evidence as mod

    _expected_module = (ROOT / ".github/scripts/capture_container_evidence.py").resolve()
    if mod.__file__ is None or Path(mod.__file__).resolve() != _expected_module:
        raise ImportError("capture_container_evidence resolved outside the repository")
    if (mod.__spec__ is None or mod.__spec__.origin is None
            or Path(mod.__spec__.origin).resolve() != _expected_module):
        raise ImportError("capture_container_evidence has a foreign import origin")
finally:
    sys.path = _original_sys_path


def test_cli_import_and_help_without_http_dependencies():
    with pytest.raises(SystemExit) as error:
        mod.main(['--help'])
    assert error.value.code == 0


def test_offline_layout_refuses_symlink(tmp_path):
    from core.oci.manifest import LayerDescriptor
    layer = LayerDescriptor('sha256:' + 'a' * 64, 5, 'application/vnd.oci.image.layer.v1.tar')
    blobs = tmp_path / 'blobs'
    blobs.mkdir()
    store = tmp_path / 'store'
    store.mkdir()
    (store / ('a' * 64)).write_bytes(b'hello')
    (blobs / 'sha256').symlink_to(store, target_is_directory=True)
    with pytest.raises(OSError):
        list(mod.layout_reader(tmp_path)(layer))


def test_offline_layout_reads_regular_blob(tmp_path):
    from core.oci.manifest import LayerDescriptor
    layer = LayerDescriptor('sha256:' + 'a' * 64, 5, 'application/vnd.oci.image.layer.v1.tar')
    store = tmp_path / 'blobs' / 'sha256'
    store.mkdir(parents=True)
    (store / ('a' * 64)).write_bytes(b'hello')
    assert b''.join(mod.layout_reader(tmp_path)(layer)) == b'hello'


def test_existing_output_refused_before_processing(tmp_path):
    with pytest.raises(SystemExit):
        mod.main(['--syft', str(tmp_path / 'absent'), '--oci-layout', str(tmp_path), '--out', str(tmp_path)])


def test_offline_layout_refuses_fifo_without_blocking(tmp_path):
    import os
    from core.oci.manifest import LayerDescriptor
    layer = LayerDescriptor('sha256:' + 'a' * 64, 5, 'application/vnd.oci.image.layer.v1.tar')
    store = tmp_path / 'blobs' / 'sha256'
    store.mkdir(parents=True)
    os.mkfifo(store / ('a' * 64))
    with pytest.raises(ValueError, match='regular'):
        list(mod.layout_reader(tmp_path)(layer))


def test_registry_reader_rejects_an_unpinned_or_wrong_subject_before_http():
    from core.oci.evidence_source import registry_reader
    for ref in ('example/image:latest', 'example/image@sha256:' + 'b' * 64):
        with pytest.raises(ValueError, match='manifest digest'):
            registry_reader('sha256:' + 'a' * 64, ref)


def test_registry_reader_never_accepts_an_absent_expected_digest():
    from core.oci.evidence_source import registry_reader
    with pytest.raises(ValueError, match='manifest digest'):
        registry_reader(None, 'example/image:latest')
