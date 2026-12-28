"""Real original-backend prerequisite; no native/G qualification claim.

No fake sandbox, public database or injected issuance registry is used. The
backend prerequisite can skip when unavailable, never count as native coverage.
"""
import shutil
import subprocess
import sys

import pytest


@pytest.fixture(scope="module")
def raw_pipeline_fixture(tmp_path_factory):
    backend = shutil.which("analyzeHeadless")
    if backend is None:
        pytest.skip("original Ghidra raw-import backend unavailable")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("compiler for owned binary prerequisite unavailable")
    root = tmp_path_factory.mktemp("original-raw-binary")
    source = root / "owned.c"
    source.write_text(
        "__attribute__((noinline)) int owned_audit_value(int n) { return n + 7; }\n"
        "int main(void) { return owned_audit_value(1); }\n", encoding="utf-8")
    binary = root / "owned-audit"
    subprocess.run([compiler, "-O0", "-g", "-o", str(binary), str(source)],
                   check=True, timeout=30, capture_output=True)
    return binary, root, backend


@pytest.mark.fresh_process  # Really runs Ghidra.
def test_original_raw_import_export_cache_read(raw_pipeline_fixture):
    from packages.ghidra.binary_pipeline import original_raw_binary_cache

    binary, root, backend = raw_pipeline_fixture
    with original_raw_binary_cache(binary, root / "cache", backend_path=backend) as (module, read):
        assert module.path.resolve() == binary.resolve()
        assert module.current() and read.current()
        assert read.database.metadata["binary_sha256"] == module.sha256
        matches = [item for item in read.database.functions
                   if item.name == "owned_audit_value"]
        assert len(matches) == 1
        assert type(matches[0].address) is int and matches[0].address >= 0
        assert type(matches[0].size) is int and matches[0].size > 0
        assert type(matches[0].decompilation) is str and matches[0].decompilation


@pytest.mark.fresh_process  # Really runs Ghidra.
def test_original_read_mutation_ends_pipeline(raw_pipeline_fixture):
    from packages.ghidra.binary_pipeline import original_raw_binary_cache

    binary, root, backend = raw_pipeline_fixture
    with pytest.raises(ValueError, match="changed during consumer callback"):
        with original_raw_binary_cache(binary, root / "changed-cache", backend_path=backend) as (module, read):
            assert module.current() and read.current()
            read.path.write_text("{}", encoding="utf-8")
            assert read.current() is False


_FOREIGN_EXPORT_CALLS = []


def _foreign_export(*args, **kwargs):
    _FOREIGN_EXPORT_CALLS.append(True)
    raise AssertionError("changed exporter must not execute")


@pytest.mark.fresh_process  # Really runs Ghidra.
@pytest.mark.parametrize("change", ["original-bytes", "private-copy", "exporter-code"])
def test_original_import_drift_refuses_before_export(raw_pipeline_fixture, monkeypatch, change):
    from packages.ghidra import binary_pipeline as pipeline

    binary, root, backend = raw_pipeline_fixture
    original_bytes = binary.read_bytes()
    create_code = pipeline._CREATE.__code__
    export_code = pipeline._EXPORT.__code__
    producer_code = pipeline.original_raw_binary_cache.__wrapped__.__code__
    mutations, exports, foreign = [], [], []
    monkeypatch.setattr(sys.modules[__name__], "_FOREIGN_EXPORT_CALLS", foreign)
    monkeypatch.setitem(pipeline._EXPORT.__globals__, "_FOREIGN_EXPORT_CALLS", foreign)
    previous = sys.getprofile()

    def observe(frame, event, value):
        if previous is not None:
            previous(frame, event, value)
        if frame.f_code is export_code and event == "call":
            exports.append(True)
        if (frame.f_code is create_code and event == "return" and value is not None
                and frame.f_back is not None
                and frame.f_back.f_code is producer_code and not mutations):
            # This is the actual successful backend import RETURN. Mutate only
            # owned fixture bytes, the real private copy, or a live definition.
            # No backend, snapshot, sandbox or native-issuer result is faked.
            if change == "exporter-code":
                monkeypatch.setattr(pipeline._EXPORT, "__code__", _foreign_export.__code__)
            else:
                selected = (binary if change == "original-bytes" else
                            frame.f_back.f_locals["copy_module"].path)
                selected.write_bytes(selected.read_bytes() + b"owned provenance mutation")
            mutations.append(True)

    sys.setprofile(observe)
    try:
        with pytest.raises(ValueError, match="changed before export"):
            with pipeline.original_raw_binary_cache(
                    binary, root / ("before-export-" + change), backend_path=backend):
                pytest.fail("changed imported inputs reached the consumer")
    finally:
        sys.setprofile(previous)
        binary.write_bytes(original_bytes)
    assert mutations == [True], "the genuine backend import must precede this refusal"
    assert exports == [] and foreign == []
