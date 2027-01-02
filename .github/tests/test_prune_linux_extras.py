"""Linux cleanup keeps runtime functionality and refuses unfamiliar layouts."""
import importlib
from unittest.mock import patch as _import_path_patch
import sys
from pathlib import Path

import pytest


from core.testing.module_bindings import patch_module_attribute


ROOT = Path(__file__).resolve().parents[2]
_expected_tool = (ROOT / '.devcontainer/prune-linux-extras.py').resolve()
with _import_path_patch.object(sys, 'path', [str(_expected_tool.parent), *sys.path]):
    tool = importlib.import_module('prune-linux-extras')
if tool.__file__ is None or Path(tool.__file__).resolve() != _expected_tool:
    raise ImportError('Linux extras helper belongs to a different checkout')
if (tool.__spec__ is None or tool.__spec__.origin is None
        or Path(tool.__spec__.origin).resolve() != _expected_tool):
    raise ImportError('Linux extras helper has a foreign import origin')
GUARD = ('if (process.platform === "darwin" || process.platform === "win32") {\n'
         'const { reflinkFileSync } = __require("@reflink/reflink");\n}')


def _package(tmp_path):
    root = tmp_path / "pnpm"
    scope = root / "dist/node_modules/@reflink"
    scope.mkdir(parents=True)
    (scope / "reflink").mkdir()
    (scope / "reflink/index.js").write_text("platform implementation")
    for name in ("pnpm.mjs", "worker.js"):
        (root / "dist" / name).write_text(GUARD)
    return root, scope


def test_only_unused_scope_is_removed_and_cleanup_is_repeatable(tmp_path):
    root, scope = _package(tmp_path)
    (root / "LICENSE").write_text("retain this notice")
    tool.prune_pnpm(root)
    tool.prune_pnpm(root)
    assert not scope.exists()
    assert (root / "LICENSE").read_text() == "retain this notice"
    assert (root / "dist/worker.js").read_text() == GUARD


@pytest.mark.parametrize("change", ["missing", "guard", "additional_use", "additional_file"])
def test_changed_consumers_are_retained_with_a_warning(tmp_path, capsys, change):
    root, scope = _package(tmp_path)
    source = root / "dist/worker.js"
    if change == "missing":
        source.unlink()
    elif change == "guard":
        source.write_text(GUARD.replace('"darwin"', '"linux"'))
    elif change == "additional_use":
        source.write_text(GUARD + '\n__require("@reflink/reflink")')
    else:
        (root / "dist/new.js").write_text('require("@reflink/new")')
    tool.prune_pnpm(root)
    assert scope.is_dir()
    assert "WARNING" in capsys.readouterr().out


def test_scope_symlink_cannot_delete_an_external_directory(tmp_path):
    root, scope = _package(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "keep"
    marker.write_text("keep")
    import shutil
    shutil.rmtree(scope)
    scope.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        tool.prune_pnpm(root)
    assert marker.read_text() == "keep"


def test_nvm_runtime_and_license_survive_fixture_removal(tmp_path):
    (tmp_path / "nvm.sh").write_text("runtime")
    (tmp_path / "LICENSE.md").write_text("license")
    (tmp_path / "test").mkdir()
    (tmp_path / "test/package.json").write_text("fixture")
    tool.prune_nvm_tests(tmp_path)
    tool.prune_nvm_tests(tmp_path)
    assert not (tmp_path / "test").exists()
    assert (tmp_path / "nvm.sh").read_text() == "runtime"
    assert (tmp_path / "LICENSE.md").read_text() == "license"


def test_unrecognized_nvm_layout_is_retained(tmp_path, capsys):
    (tmp_path / "test").mkdir()
    tool.prune_nvm_tests(tmp_path)
    assert (tmp_path / "test").is_dir()
    assert "WARNING" in capsys.readouterr().out


def test_non_linux_invocation_keeps_packages(tmp_path, monkeypatch):
    root, scope = _package(tmp_path)
    patch_module_attribute(monkeypatch, tool, 'sys', "platform", "win32")
    monkeypatch.setattr(sys, "argv", ["prune-linux-extras.py", "--pnpm-root", str(root)])
    tool.main()
    assert scope.exists()


def test_only_javascript_paths_check_scope_ancestry(tmp_path, monkeypatch):
    checked = []
    removed = []

    class TrackedPath(type(tmp_path)):
        @property
        def parents(self):
            checked.append(self.name)
            return super().parents

    root, scope = _package(tmp_path)
    (root / "LICENSE").write_text("package notice")
    (root / "extra.cjs").write_text("module.exports = {}")
    patch_module_attribute(monkeypatch, tool, "shutil", "rmtree", removed.append)
    tool.prune_pnpm(TrackedPath(root))
    assert "LICENSE" not in checked
    assert {"extra.cjs", "index.js", "pnpm.mjs", "worker.js"} <= set(checked)
    assert removed == [scope]


def test_pnpm_releases_bundle_text_before_next_read(tmp_path, monkeypatch):
    import gc
    import weakref

    bundles = []
    retained = []
    removed = []

    class Bundle(str):
        pass

    class TrackedPath(type(tmp_path)):
        def read_text(self, *args, **kwargs):
            gc.collect()
            retained.append(sum(ref() is not None for ref in bundles))
            text = Bundle(super().read_text(*args, **kwargs))
            bundles.append(weakref.ref(text))
            return text

    root, scope = _package(tmp_path)
    (root / "extra.cjs").write_text("module.exports = {}")
    patch_module_attribute(monkeypatch, tool, "shutil", "rmtree", removed.append)
    tool.prune_pnpm(TrackedPath(root))
    assert removed == [scope]
    assert retained == [0, 0, 0]
