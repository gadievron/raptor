"""Linux packaging still works after Windows-only resource removal."""
import ast
import base64
import json
import csv
import hashlib
import importlib
import sys
from unittest.mock import patch as _import_path_patch
import io
from pathlib import Path
import struct
import re
import zipfile

import pytest


from core.testing.module_bindings import patch_module_attribute


ROOT = Path(__file__).resolve().parents[2]
_expected_tool = (ROOT / '.devcontainer/prune-windows-helpers.py').resolve()
with _import_path_patch.object(sys, 'path', [str(_expected_tool.parent), *sys.path]):
    PRUNE = importlib.import_module('prune-windows-helpers')
if PRUNE.__file__ is None or Path(PRUNE.__file__).resolve() != _expected_tool:
    raise ImportError('Windows packaging helper belongs to a different checkout')
if (PRUNE.__spec__ is None or PRUNE.__spec__.origin is None
        or Path(PRUNE.__spec__.origin).resolve() != _expected_tool):
    raise ImportError('Windows packaging helper has a foreign import origin')


@pytest.fixture(autouse=True)
def linux_image_policy(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(PRUNE, "sys", SimpleNamespace(platform="linux"))


def pe(machine=0x8664):
    data = bytearray(128)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<H", data, 68, machine)
    return bytes(data)


def _put(root, path, data=None):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(pe() if data is None else data)
    return target


@pytest.mark.parametrize("relative", [
    "usr/local/lib/python3.14/site-packages/pip/_vendor/distlib/t32.exe",
    "usr/local/py-utils/shared/lib/python3.14/site-packages/pip/_vendor/distlib/w64-arm.exe",
    "usr/local/py-utils/venvs/virtualenv/lib/python3.14/site-packages/distlib/t64.exe",
    "usr/local/py-utils/venvs/pipenv/lib/python3.14/site-packages/pipenv/patched/pip/_vendor/distlib/w32.exe",
    "usr/local/lib/python3.14/site-packages/setuptools/cli-arm64.exe",
    "root/.local/share/uv/tools/example/lib/python3.15/site-packages/setuptools/gui.exe",
    "usr/lib/node_modules/pnpm/dist/vendor/fastlist-0.4.0-x86.exe",
    "usr/local/lib/node_modules/pnpm/dist/vendor/fastlist-1.0.0-beta.1-arm64.exe",
])
def test_known_helpers_are_removed_across_environment_and_version_changes(tmp_path, relative):
    path = _put(tmp_path, relative)
    result = PRUNE.prune(tmp_path)
    assert not path.exists()
    assert result[0]["path"] == "/" + relative
    assert result[0]["sha256"] == hashlib.sha256(pe()).hexdigest()
    assert PRUNE.prune(tmp_path) == []
    assert PRUNE.prune(tmp_path, check=True) == []


def test_other_executables_notices_and_sources_are_preserved(tmp_path):
    files = [_put(tmp_path, path, b"preserved") for path in (
        "usr/local/bin/python3.14", "usr/local/share/target.exe",
        "usr/local/lib/python3.14/site-packages/other/t32.exe",
        "usr/local/lib/python3.14/site-packages/distlib/LICENSE.txt",
        "usr/local/lib/python3.14/site-packages/distlib/scripts.py",
    )]
    assert PRUNE.prune(tmp_path) == []
    assert all(path.read_bytes() == b"preserved" for path in files)


@pytest.mark.parametrize("data", [b"not executable", pe()[:70], pe(0), b"MZ" + b"\0" * 126], ids=[
    "non-executable", "truncated-pe", "wrong-machine",
    "missing-pe-signature",
])
def test_unexpected_resource_content_aborts_without_removing_any_file(tmp_path, data):
    good = _put(tmp_path, "usr/local/lib/python3.14/site-packages/distlib/t32.exe")
    bad = _put(tmp_path, "usr/local/lib/python3.14/site-packages/distlib/w32.exe", data)
    with pytest.raises(ValueError):
        PRUNE.prune(tmp_path)
    assert good.exists() and bad.exists()


def test_new_helper_names_require_review(tmp_path):
    path = _put(tmp_path, "usr/local/lib/python3.14/site-packages/distlib/new-helper.exe")
    with pytest.raises(ValueError, match="unreviewed"):
        PRUNE.prune(tmp_path)
    assert path.exists()


def test_check_does_not_remove_helpers(tmp_path):
    path = _put(tmp_path, "usr/local/lib/python3.14/site-packages/setuptools/cli.exe")
    with pytest.raises(ValueError, match="remain"):
        PRUNE.prune(tmp_path, check=True)
    assert path.exists()


def test_helper_file_and_search_root_symlinks_are_refused(tmp_path):
    target = _put(tmp_path, "outside.exe")
    helper = tmp_path / "usr/local/lib/python3.14/site-packages/distlib/t32.exe"
    helper.parent.mkdir(parents=True)
    helper.symlink_to(target)
    with pytest.raises(OSError):
        PRUNE.prune(tmp_path)
    assert target.exists()
    other = tmp_path / "other-root"
    other.mkdir()
    (other / "usr").symlink_to(tmp_path / "usr", target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        PRUNE.prune(other)


def test_hard_linked_helpers_can_both_be_removed(tmp_path):
    path = _put(tmp_path, "usr/local/lib/python3.14/site-packages/distlib/t32.exe")
    path.with_name("w32.exe").hardlink_to(path)
    assert len(PRUNE.prune(tmp_path)) == 2


def _wheel(root, *, signed=False, duplicate=False):
    path = root / "usr/share/python-wheels/example-2.0-py3-none-any.whl"
    path.parent.mkdir(parents=True, exist_ok=True)
    files = {"pip/_vendor/distlib/t32.exe": pe(), "pip/entry.py": b"print('linux')\n",
             "example-2.0.dist-info/METADATA": b"Name: example\nLicense-Expression: MIT\n",
             "example-2.0.dist-info/LICENSE": b"full license notice",
             "pip/_vendor/other-1.dist-info/RECORD": b"vendored record must remain unchanged"}
    if signed:
        files["example-2.0.dist-info/RECORD.jws"] = b"signature"
    record = "example-2.0.dist-info/RECORD"
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    for name, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        writer.writerow([name, "sha256=" + digest, str(len(data))])
    writer.writerow([record, "", ""])
    files[record] = out.getvalue().encode()
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.comment = b"retain archive notice"
        for name, data in files.items():
            archive.writestr(name, data)
        if duplicate:
            archive.writestr("pip/entry.py", b"duplicate")
    return path, files


def test_bundled_wheel_preserves_linux_files_notices_and_record_hashes(tmp_path):
    path, files = _wheel(tmp_path)
    rows = PRUNE.prune(tmp_path)
    assert rows[0]["archive"].endswith(".whl")
    with zipfile.ZipFile(path) as archive:
        assert archive.comment == b"retain archive notice"
        assert "pip/_vendor/distlib/t32.exe" not in archive.namelist()
        for name, data in files.items():
            if not name.endswith((".exe", "/RECORD")):
                assert archive.read(name) == data
        record = list(csv.reader(io.StringIO(archive.read("example-2.0.dist-info/RECORD").decode())))
        assert {row[0] for row in record} == set(archive.namelist())
        digest = base64.urlsafe_b64encode(hashlib.sha256(files["pip/entry.py"]).digest()).rstrip(b"=").decode()
        assert next(row for row in record if row[0] == "pip/entry.py")[1] == "sha256=" + digest
    assert PRUNE.prune(tmp_path, check=True) == []


@pytest.mark.parametrize("change", ["signed", "duplicate", "missing-record"])
def test_unsafe_wheels_remain_unchanged(tmp_path, change):
    path, _ = _wheel(tmp_path, signed=change == "signed", duplicate=change == "duplicate")
    if change == "missing-record":
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("pip/_vendor/distlib/t32.exe", pe())
    before = path.read_bytes()
    with pytest.raises(ValueError):
        PRUNE.prune(tmp_path)
    assert path.read_bytes() == before


def test_wheel_check_is_read_only(tmp_path):
    path, _ = _wheel(tmp_path)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="remain"):
        PRUNE.prune(tmp_path, check=True)
    assert path.read_bytes() == before


def test_publication_verifies_flattened_candidate_before_tagging_and_push():
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    # Check the literal shell blocks without requiring a YAML runtime dependency.
    blocks = re.findall(r"^        run: \|\n((?:          .*\n|\n)+)", workflow, re.MULTILINE)
    verified = next(i for i, block in enumerate(blocks) if "buildah build" in block)
    published = next(i for i, block in enumerate(blocks) if "docker://${tag}" in block)
    assert verified < published
    block = blocks[verified]
    assert "--squash" in block and "len .OCIv1.RootFS.DiffIDs" in block
    assert "prune-windows-helpers.py --check" in block
    assert "skopeo copy --preserve-digests" in blocks[published]
    dockerfile = (ROOT / ".devcontainer/Dockerfile").read_text()
    assert dockerfile.index("RUN python3 /usr/local/libexec/prune-windows-helpers.py") < dockerfile.index("USER vscode")


def virtualenv_bundle(root, *, bad=False):
    old_path, _ = _wheel(root)
    path = root / "usr/local/lib/python3.14/site-packages/virtualenv/seed/wheels/embed" / old_path.name
    path.parent.mkdir(parents=True)
    old_path.rename(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = path.parent / "__init__.py"
    source = "BUNDLE_SHA256 = " + json.dumps({path.name: "0" * 64 if bad else digest}) + "\n# verification stays enabled\n"
    manifest.write_text(source)
    cache = path.parent / "__pycache__/__init__.cpython-314.pyc"
    cache.parent.mkdir()
    cache.write_bytes(b"stale compiled checksum table")
    record = root / "usr/local/lib/python3.14/site-packages/virtualenv-1.dist-info/RECORD"
    record.parent.mkdir()
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    for target in (path, manifest, cache):
        writer.writerow([target.relative_to(record.parent.parent).as_posix(),
            "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(target.read_bytes()).digest()).rstrip(b"=").decode(),
            str(target.stat().st_size)])
    writer.writerow(["virtualenv-1.dist-info/RECORD", "", ""])
    record.write_text(out.getvalue())
    return path, manifest, cache, record, source


def test_virtualenv_hash_verification_and_installed_record_are_retained(tmp_path):
    path, manifest, cache, record, before = virtualenv_bundle(tmp_path)
    old_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    PRUNE.prune(tmp_path)
    new_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    assert old_sha != new_sha
    table = ast.literal_eval(ast.parse(manifest.read_text()).body[0].value)
    assert table[path.name] == new_sha
    assert manifest.read_text() == before.replace(old_sha, new_sha)
    assert not cache.exists()
    rows = list(csv.reader(io.StringIO(record.read_text())))
    assert not any(row[0].endswith(".pyc") for row in rows)
    for row in rows:
        if row[0].endswith("/RECORD"):
            continue
        payload = (record.parent.parent / row[0]).read_bytes()
        expected = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode()
        assert row[1:] == ["sha256=" + expected, str(len(payload))]


def test_corrupt_original_virtualenv_seed_is_not_relabelled(tmp_path):
    path, manifest, _, _, _ = virtualenv_bundle(tmp_path, bad=True)
    before = path.read_bytes(), manifest.read_bytes()
    with pytest.raises(ValueError, match="checksum mismatch"):
        PRUNE.prune(tmp_path)
    assert before == (path.read_bytes(), manifest.read_bytes())


def test_native_windows_cleanup_is_refused_before_any_mutation(tmp_path, monkeypatch):
    path = _put(tmp_path, "usr/local/lib/python3.14/site-packages/distlib/t32.exe")
    with monkeypatch.context() as context:
        context.setattr(PRUNE.sys, 'platform', 'win32')
        with pytest.raises(ValueError, match="Linux images only"):
            PRUNE.prune(tmp_path)
    assert path.read_bytes() == pe()


def test_wheel_inspection_scratch_is_contained_and_cleaned(tmp_path, monkeypatch):
    path, _ = _wheel(tmp_path)
    original = PRUNE.tempfile.TemporaryDirectory
    parents = []

    def contained(*args, **kwargs):
        parents.append(kwargs.get("dir"))
        assert kwargs.get("dir") == path.parent
        return original(*args, **kwargs)

    patch_module_attribute(monkeypatch, PRUNE, 'tempfile', "TemporaryDirectory", contained)
    PRUNE.wheel_helpers(path)
    assert parents
    assert not list(path.parent.glob("wheel-pe-*"))


@pytest.mark.parametrize("missing", ["end_lineno", "end_col_offset"])
def test_incomplete_bundle_checksum_location_refuses_without_mutation(tmp_path, monkeypatch, missing):
    path, manifest, cache, record, _ = virtualenv_bundle(tmp_path)
    binding = PRUNE.bundle_checksum(path)
    assert binding is not None
    before = {target: target.read_bytes() for target in (path, manifest, cache, record)}
    original_parse = ast.parse

    def without_end_position(*args, **kwargs):
        tree = original_parse(*args, **kwargs)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant):
                setattr(node, missing, None)
        return tree

    with monkeypatch.context() as scoped:
        patch_module_attribute(scoped, PRUNE, "ast", "parse", without_end_position)
        assert ast.parse is original_parse
        with pytest.raises(ValueError, match="virtualenv bundle checksum location is incomplete"):
            PRUNE.refresh_bundle_checksum(path, binding)
    assert ast.parse is original_parse
    assert {target: target.read_bytes() for target in before} == before


def test_unrelated_files_skip_helper_classification(tmp_path, monkeypatch):
    parent = tmp_path / "usr/local/lib/site-packages/distlib"
    seen = []
    classify = PRUNE.helper_family

    def walk(directory, *, followlinks):
        if directory == tmp_path / "usr/local":
            yield str(parent), [], ["module.py", "README", "unknown.exe\n", "data.json"]

    def tracked(path):
        seen.append(path)
        return classify(path)

    patch_module_attribute(monkeypatch, PRUNE, "os", "walk", walk)
    monkeypatch.setattr(PRUNE, "helper_family", tracked)
    # The helper patterns also match before a final newline.
    with pytest.raises(ValueError, match="unreviewed Windows helper name"):
        PRUNE.prune(tmp_path, check=True)
    assert seen == ["/usr/local/lib/site-packages/distlib/unknown.exe\n"]


def test_installed_record_resolves_base_once(tmp_path):
    lookups = []

    class RecordPath(type(tmp_path)):
        @property
        def parent(self):
            lookups.append(self)
            return Path(self).parent

    metadata = tmp_path / "example.dist-info"
    metadata.mkdir()
    record = RecordPath(metadata / "RECORD")
    original = b"first.py,,\nsecond.py,,\nlast.py,,\n"
    record.write_bytes(original)
    PRUNE.refresh_installed_records([record], {tmp_path / "unrelated.py"})
    assert record.read_bytes() == original
    assert lookups == [record]


@pytest.mark.skipif(PRUNE.os.name != "posix", reason="POSIX inventory paths only")
def test_installed_record_avoids_path_objects_per_row(tmp_path):
    joins = []

    class RecordPath(type(tmp_path)):
        def __truediv__(self, name):
            joins.append(name)
            return super().__truediv__(name)

    metadata = tmp_path / "example.dist-info"
    metadata.mkdir()
    record = RecordPath(metadata / "RECORD")
    removed = tmp_path / "removed.py"
    with record.open("w", encoding="utf-8", newline="") as stream:
        csv.writer(stream).writerows([("keep.py", "", ""), ("pkg/../removed.py", "", ""), (str(removed), "", "")])
    PRUNE.refresh_installed_records([record], {removed})
    assert record.read_bytes() == b"keep.py,,\n"
    assert not joins


@pytest.mark.parametrize("dirty", [False, True])
def test_installed_record_releases_previous_rows(tmp_path, monkeypatch, dirty):
    import gc
    import weakref

    class Row(list):
        pass

    first_rows = []
    buffers = []

    def reader(stream):
        for index, fields in enumerate(csv.reader(stream)):
            row = Row(fields)
            if index == 0:
                first_rows.append(weakref.ref(row))
            yield row

    def buffer(*args, **kwargs):
        if args and first_rows:
            gc.collect()
            assert first_rows[-1]() is None
            assert all(ref() is None for ref in buffers)
        stream = io.StringIO(*args, **kwargs)
        if not args:
            buffers.append(weakref.ref(stream))
        return stream

    patch_module_attribute(monkeypatch, PRUNE, "csv", "reader", reader)
    patch_module_attribute(monkeypatch, PRUNE, "io", "StringIO", buffer)
    records = []
    for name in ("one", "two"):
        folder = tmp_path / f"{name}.dist-info"
        folder.mkdir()
        record = folder / "RECORD"
        record.write_bytes(b"keep.py,,\nremoved.py,,\n")
        records.append(record)
    changed = tmp_path / ("removed.py" if dirty else "unrelated.py")
    PRUNE.refresh_installed_records(records, {changed})
    expected = b"keep.py,,\n" if dirty else b"keep.py,,\nremoved.py,,\n"
    assert [record.read_bytes() for record in records] == [expected, expected]
    assert len(first_rows) == 2
    assert len(buffers) == (2 if dirty else 0)


def test_wheel_family_matching_skips_unrelated_names(tmp_path, monkeypatch):
    wheel = tmp_path / "resources.whl"
    candidates = ["docs/sample.exe.txt", "docs/example.exe\n"]
    with zipfile.ZipFile(wheel, "w") as archive:
        for name in ["pkg/__init__.py", "pkg/LICENSE", *candidates]:
            archive.writestr(name, b"text")

    matched = []
    original = PRUNE.helper_family

    def track(path):
        matched.append(path)
        return original(path)

    monkeypatch.setattr(PRUNE, "helper_family", track)
    assert PRUNE.wheel_helpers(wheel) == []
    assert matched == ["/site-packages/" + name for name in candidates]
