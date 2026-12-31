"""Hash-only refresh must never expand the reviewed launch catalogue."""

import hashlib
from pathlib import Path

import pytest

from core.testing import launch_catalogue as catalogue
from core.testing import launch_refresh
from core.testing.module_bindings import patch_module_attribute

_SOURCE = b"def probe():\n    return 1\n# original\n"


@pytest.fixture
def tree(tmp_path):
    path = tmp_path / "test_probe.py"
    path.write_bytes(_SOURCE)
    directory = tmp_path / catalogue.DIRECTORY
    directory.mkdir(parents=True)
    data = {"version": 1, "note": "sample", "shell_routers": {},
            "sources": {path.name: hashlib.sha256(_SOURCE).hexdigest()},
            "sites": [{"path": path.name, "scope": "probe", "signature": "a" * 64,
                       "purpose": "probe", "count": 2, "contract": "non-cli-probe"}]}
    for name, value in catalogue.split(data).items():
        (directory / name).write_text(catalogue.render(value))
    files = {str(p.relative_to(tmp_path)): p.read_bytes()
             for p in tmp_path.rglob("*") if p.is_file()}
    objects = {hashlib.sha256(f"blob {len(b)}\0".encode() + b).hexdigest(): p
               for p, b in files.items()}

    def git(command, *args):
        if command == "rev-parse":
            return b"base"
        if command == "diff":
            return b""
        if command == "ls-files":
            return b"".join(p.encode() + b"\0" for p in files)
        if command == "ls-tree":
            return b"".join(f"100644 blob {oid}\t{p}\0".encode() for oid, p in objects.items())
        assert command == "cat-file"
        return files[objects[args[-1]]]

    path.write_bytes(_SOURCE.replace(b"original", b"edited"))

    def run(write=False, paths=None, check=lambda root, paths: []):
        return launch_refresh.refresh(tmp_path, "base", paths or [path.name], write,
                                      git, catalogue, check)

    return path, directory, run


def test_preview_then_write_only_selected_hash(tree):
    path, directory, run = tree
    original = catalogue.load(directory)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    calls = []

    def check(root, paths):
        calls.append((root / path.name).read_bytes())
        assert path.name in paths
        return []

    diff = run(check=check)
    assert calls == [_SOURCE, path.read_bytes()]
    assert digest in diff and original["sources"][path.name] in diff
    assert catalogue.load(directory) == original
    assert run(write=True) == diff
    original["sources"][path.name] = digest
    assert catalogue.load(directory) == original


@pytest.mark.parametrize("error", ["unknown", "changed-code", "malformed", "catalogue",
                                   "baseline", "discovery", "race", "duplicate"])
def test_failed_checks_leave_catalogue_untouched(tree, error):
    path, directory, run = tree
    paths = [path.name]
    if error == "unknown":
        paths.append("new.py")
    elif error == "duplicate":
        paths.append(path.name)
    elif error == "changed-code":
        path.write_bytes(_SOURCE.replace(b"return 1", b"return 2"))
    elif error == "malformed":
        path.write_text("def ")
    elif error == "catalogue":
        meta = directory / "metadata.json"
        meta.write_bytes(meta.read_bytes() + b"\n")
    before = {p: p.read_bytes() for p in directory.iterdir()}

    def check(root, paths):
        baseline = (root / path.name).read_bytes() == _SOURCE
        if error == "race" and not baseline:
            path.write_bytes(_SOURCE)
        if error == ("baseline" if baseline else "discovery"):
            return ["unreviewed launch"]
        return []

    with pytest.raises((ValueError, SyntaxError)):
        run(write=True, paths=paths, check=check)
    assert {p: p.read_bytes() for p in directory.iterdir()} == before


def test_failed_second_replacement_restores_first(tmp_path, monkeypatch):
    import os

    replace = os.replace

    def fail(source, destination):
        if Path(source).name == "second":
            raise OSError("write failed")
        replace(source, destination)

    patch_module_attribute(monkeypatch, launch_refresh, "os", "replace", fail)
    assert os.replace is replace
    updates = dict.fromkeys(["first", "second"], (b"reviewed", b"candidate"))
    for name in updates:
        (tmp_path / name).write_bytes(b"reviewed")
    with pytest.raises(OSError, match="write failed"):
        launch_refresh._apply(tmp_path, updates, lambda: None)
    assert all((tmp_path / name).read_bytes() == b"reviewed" for name in updates)
