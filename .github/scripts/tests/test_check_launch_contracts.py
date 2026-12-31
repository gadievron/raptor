"""Unit tests for the launch-contract closure gate.

The closure itself (inventory rows, witness pins, shell routers all
matching the reviewed catalogue) used to be enforced only by the slow
pytest tier, so per-PR CI could merge an unreviewed launch site. The
gate reruns the same closure per PR; these tests pin each drift
dimension on a synthetic tree so a comparison defect cannot silently
make the gate vacuous.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.testing.launch_catalogue import DIRECTORY, render, split
from core.testing.module_registry import module_registry_scope

_REPO = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO / ".github/scripts/check_launch_contracts.py"
_INVENTORY = _REPO / "core/testing/cli_launch_inventory.py"

_PROBE_TEST = (
    "import subprocess\n"
    "def test_probe(tmp_path):\n"
    "    subprocess.run(['true'], check=True)\n"
)
_PROBE_PATH = "core/testing/tests/test_probe.py"


@pytest.fixture(scope="module")
def gate():
    import sys

    with module_registry_scope("check_launch_contracts"):
        original_sys_path = sys.path
        try:
            sys.path = [str(_SCRIPT.parent), *original_sys_path]
            import check_launch_contracts as module
        finally:
            sys.path = original_sys_path
        if module.__file__ is None or Path(module.__file__).resolve() != _SCRIPT.resolve():
            raise ImportError("check_launch_contracts resolved outside the repository")
        if (module.__spec__ is None or module.__spec__.origin is None
                or Path(module.__spec__.origin).resolve() != _SCRIPT.resolve()):
            raise ImportError("check_launch_contracts has a foreign import origin")
        return module


def _tree(tmp_path: Path) -> tuple[Path, list[str]]:
    """Minimal tree: the real inventory module plus one launch site."""
    root = tmp_path / "root"
    inventory = root / "core/testing/cli_launch_inventory.py"
    inventory.parent.mkdir(parents=True)
    inventory.write_text(_INVENTORY.read_text(encoding="utf-8"),
                         encoding="utf-8")
    probe = root / _PROBE_PATH
    probe.parent.mkdir(parents=True)
    probe.write_text(_PROBE_TEST, encoding="utf-8")
    return root, [_PROBE_PATH]


def _catalogue_for(gate, root: Path, paths: list[str]) -> dict:
    """Derive a catalogue that exactly matches the tree's inventory."""
    mod = gate._load_inventory_module(root)
    rows = mod.inventory(root, paths)
    sites = [
        {"path": row["path"], "scope": row["scope"],
         "signature": row["signature"], "count": 1,
         "contract": "non-cli-probe", "purpose": "reviewed test probe"}
        for row in rows
    ]
    return {
        "version": 1, "note": "test catalogue", "sites": sites,
        "sources": mod.source_witnesses(root, paths, rows),
        "shell_routers": {},
    }


def _write_catalogue(root: Path, catalogue: dict) -> None:
    data = root / DIRECTORY
    data.mkdir(parents=True)
    full = {"version": 1, "note": "sample", "sites": [], "sources": {},
            "shell_routers": {}, **catalogue}
    for name, value in split(full).items():
        (data / name).write_text(render(value), encoding="utf-8")


def test_matching_tree_is_closed(gate, tmp_path) -> None:
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    assert gate.closure_failures(root, paths) == []


def test_new_launch_site_is_unclassified(gate, tmp_path) -> None:
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    extra = root / "core/testing/tests/test_extra.py"
    extra.write_text(_PROBE_TEST, encoding="utf-8")
    failures = gate.closure_failures(
        root, paths + ["core/testing/tests/test_extra.py"])
    assert any("unreviewed" in f and "test_extra.py" in f
               for f in failures), failures


def test_removed_launch_site_is_retired(gate, tmp_path) -> None:
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    (root / _PROBE_PATH).write_text("def test_probe():\n    pass\n",
                                    encoding="utf-8")
    failures = gate.closure_failures(root, paths)
    assert any("retire" in f and _PROBE_PATH in f
               for f in failures), failures


def test_witness_content_drift_is_reported(gate, tmp_path) -> None:
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    probe = root / _PROBE_PATH
    # A comment changes the pinned bytes but no launch-call AST, so the
    # site row still matches — only the witness sha may catch it.
    probe.write_text(probe.read_text(encoding="utf-8")
                     + "# changed environment setup\n", encoding="utf-8")
    failures = gate.closure_failures(root, paths)
    assert any("producers changed" in f and _PROBE_PATH in f
               for f in failures), failures


def test_new_witness_file_is_reported(gate, tmp_path) -> None:
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    conftest = root / "core/testing/tests/conftest.py"
    conftest.write_text("import os\n", encoding="utf-8")
    failures = gate.closure_failures(
        root, paths + ["core/testing/tests/conftest.py"])
    assert any("new launch environment/helper witnesses" in f
               and "conftest.py" in f for f in failures), failures


def test_shell_router_drift_is_reported(gate, tmp_path) -> None:
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    router = root / "bin/raptor-route"
    router.parent.mkdir(parents=True)
    router.write_text('#!/usr/bin/env bash\nexec python3 raptor.py "$@"\n',
                      encoding="utf-8")
    failures = gate.closure_failures(root, paths + ["bin/raptor-route"])
    assert any("shell routing changed" in f and "bin/raptor-route" in f
               for f in failures), failures


@pytest.mark.parametrize("shebang", [
    "#!/usr/bin/env zsh", "#!/bin/dash", "#!/bin/ksh",
])
def test_non_bash_shell_routers_are_reviewed(gate, tmp_path, shebang) -> None:
    """A zsh-/dash-/ksh-only router delegates into Python exactly like a
    bash one; the old filter (``bash``/``/sh`` substring) let it skip
    review. The body routes via a plain script path — the route shape
    the ``delegates``/``modules`` regexes also used to miss."""
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    router = root / "libexec/raptor-route"
    router.parent.mkdir(parents=True)
    router.write_text(f'{shebang}\nexec python3 tools/render/main.py "$@"\n',
                      encoding="utf-8")
    failures = gate.closure_failures(root, paths + ["libexec/raptor-route"])
    assert any("shell routing changed" in f and "libexec/raptor-route" in f
               for f in failures), failures


def test_undecodable_router_fails_closed(gate, tmp_path) -> None:
    """A router the closure cannot decode must be a failure, not a
    silent exemption from review."""
    root, paths = _tree(tmp_path)
    _write_catalogue(root, _catalogue_for(gate, root, paths))
    router = root / "bin/raptor-blob"
    router.parent.mkdir(parents=True)
    router.write_bytes(b"#!/bin/bash\n\xff\xfe exec python3 x.py\n")
    failures = gate.closure_failures(root, paths + ["bin/raptor-blob"])
    assert any("undecodable shell router" in f and "bin/raptor-blob" in f
               for f in failures), failures


def test_unknown_contract_and_empty_purpose_are_rejected(gate, tmp_path) -> None:
    root, paths = _tree(tmp_path)
    catalogue = _catalogue_for(gate, root, paths)
    catalogue["sites"][0]["contract"] = "rubber-stamp"
    catalogue["sites"][-1]["purpose"] = "  "
    _write_catalogue(root, catalogue)
    failures = gate.closure_failures(root, paths)
    assert any("unknown contract 'rubber-stamp'" in f for f in failures), failures
    assert any("empty purpose" in f for f in failures), failures


def test_missing_catalogue_is_a_usage_error(gate, tmp_path, capsys) -> None:
    assert gate.main(["--root", str(tmp_path)]) == 2
    assert "no launch-contract catalogue" in capsys.readouterr().err


@pytest.mark.slow
def test_live_tree_closure_is_green(gate) -> None:
    """Mirror of the CI invocation: the checked-in catalogue must match
    the live tree exactly."""
    paths = gate.tracked_paths(_REPO)
    assert gate.closure_failures(_REPO, paths) == []


@pytest.mark.parametrize("name", [
    "normal.py", "with spaces.py", "caf\u00e9.py", 'with"quote.py', "with\nnewline.py",
])
def test_tracked_paths_preserves_nul_delimited_names(gate, tmp_path, monkeypatch, name):
    from types import SimpleNamespace

    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(stdout=(name + "\0").encode("utf-8"))

    with monkeypatch.context() as scoped:
        scoped.setattr(gate, "os", SimpleNamespace(environ={"LANG": "owned-test"}))
        scoped.setattr(gate, "subprocess", SimpleNamespace(run=run))
        assert gate.tracked_paths(tmp_path) == [name]
        assert calls == [(["git", "ls-files", "--cached", "--others",
                           "--exclude-standard", "-z"],
                          {"cwd": tmp_path, "capture_output": True,
                           "check": True, "timeout": 60,
                           "env": {"LANG": "owned-test"}})]


def test_tracked_paths_keeps_sorted_unique_and_empty_listing(gate, tmp_path, monkeypatch):
    from types import SimpleNamespace

    outputs = iter([b"z.py\0a.py\0z.py\0", b""])
    monkeypatch.setattr(gate, "subprocess", SimpleNamespace(
        run=lambda *args, **kwargs: SimpleNamespace(stdout=next(outputs))))
    assert gate.tracked_paths(tmp_path) == ["a.py", "z.py"]
    assert gate.tracked_paths(tmp_path) == []


def test_tracked_paths_rejects_non_utf8(gate, tmp_path, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(gate, "subprocess", SimpleNamespace(
        run=lambda *args, **kwargs: SimpleNamespace(stdout=b"bad-\xff.py\0")))
    with pytest.raises(UnicodeDecodeError):
        gate.tracked_paths(tmp_path)


def test_non_utf8_listing_is_a_usage_error(gate, tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    _write_catalogue(tmp_path, {})
    monkeypatch.setattr(gate, "subprocess", SimpleNamespace(
        run=lambda *args, **kwargs: SimpleNamespace(stdout=b"bad-\xff.py\0"),
        SubprocessError=gate.subprocess.SubprocessError))
    assert gate.main(["--root", str(tmp_path)]) == 2
    assert "git file listing failed" in capsys.readouterr().err


@pytest.mark.parametrize("missing_digest", ["c" * 64, "MISSING"])
def test_pin_diagnostics_retain_sorted_reviewed_current_and_missing(
        gate, tmp_path, monkeypatch, missing_digest):
    import hashlib
    from types import SimpleNamespace

    (tmp_path / "z.py").write_bytes(b"current-z")
    (tmp_path / "a.py").write_bytes(b"current-a")
    reviewed = {"z.py": "b" * 64, "missing.py": missing_digest, "a.py": "a" * 64}
    sample = {"sites": [], "sources": reviewed, "shell_routers": {}}
    if missing_digest == "MISSING":
        # Exercise the sentinel collision even though the reader rejects it.
        monkeypatch.setattr(gate, "_load_catalogue", lambda directory: sample)
    else:
        _write_catalogue(tmp_path, sample)
    monkeypatch.setattr(gate, "_load_inventory_module", lambda root: SimpleNamespace(
        inventory=lambda root, paths: [],
        source_witnesses=lambda root, paths, rows: reviewed))
    original_read = Path.read_bytes
    reads = []

    def read(path):
        if path.parent == tmp_path:
            reads.append(path.name)
        return original_read(path)

    monkeypatch.setattr(Path, "read_bytes", read)
    failures = gate.closure_failures(tmp_path, [])
    assert len(failures) == 1
    report = failures[0]
    assert repr(("a.py", "a" * 64, hashlib.sha256(b"current-a").hexdigest())) in report
    assert repr(("missing.py", missing_digest, "MISSING")) in report
    assert repr(("z.py", "b" * 64, hashlib.sha256(b"current-z").hexdigest())) in report
    assert report.index("'a.py'") < report.index("'missing.py'") < report.index("'z.py'")
    assert sorted(reads) == ["a.py", "z.py"]


def test_router_diagnostics_show_reviewed_current_and_missing(gate, tmp_path, monkeypatch):
    import hashlib
    from types import SimpleNamespace

    router = tmp_path / "bin/route"
    router.parent.mkdir()
    body = b"#!/bin/sh\nexec python3 route.py\n"
    router.write_bytes(body)
    _write_catalogue(tmp_path, {
        "sites": [], "sources": {},
        "shell_routers": {"bin/route": "e" * 64, "bin/retired": "f" * 64}})
    monkeypatch.setattr(gate, "_load_inventory_module", lambda root: SimpleNamespace(
        inventory=lambda root, paths: [], source_witnesses=lambda *args: {},
        shell_routes=lambda *args: {"delegates": True, "modules": []}))
    failures = gate.closure_failures(tmp_path, ["bin/route"])
    assert len(failures) == 1
    report = failures[0]
    assert repr(("bin/retired", "f" * 64, "MISSING")) in report
    assert repr(("bin/route", "e" * 64, hashlib.sha256(body).hexdigest())) in report
    assert report.index("'bin/retired'") < report.index("'bin/route'")



@pytest.mark.parametrize('redirected', [False, True])
def test_tracked_paths_keeps_root_and_scrubs_only_git_environment(
        gate, tmp_path, monkeypatch, redirected):
    from types import SimpleNamespace

    preserved = {
        'PATH': '/owned/bin', 'HOME': '/owned/home', 'LANG': 'owned-locale',
        'GIT': 'literal-name', 'git_dir': 'lowercase-name', 'X_GIT_DIR': 'ordinary-name',
    }
    inherited = dict(preserved)
    if redirected:
        inherited.update({
            'GIT_DIR': '/other/repo.git', 'GIT_WORK_TREE': '/other/tree',
            'GIT_INDEX_FILE': '/other/index', 'GIT_CONFIG': '/other/config',
            'GIT_CONFIG_GLOBAL': '/other/global', 'GIT_CONFIG_SYSTEM': '/other/system',
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_PARAMETERS': 'redirected',
            'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.worktree',
            'GIT_CONFIG_VALUE_0': '/other/worktree', 'GIT_FUTURE_SETTING': 'unknown',
        })
    original = dict(inherited)
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        effective = kwargs.get('env', inherited)
        output = b'other.py\0' if 'GIT_DIR' in effective else b'owned.py\0'
        return SimpleNamespace(stdout=output)

    with monkeypatch.context() as scoped:
        scoped.setattr(gate, 'os', SimpleNamespace(environ=inherited))
        scoped.setattr(gate, 'subprocess', SimpleNamespace(run=run))
        assert gate.tracked_paths(tmp_path) == ['owned.py']
        assert calls == [(['git', 'ls-files', '--cached', '--others',
                           '--exclude-standard', '-z'],
                          {'cwd': tmp_path, 'capture_output': True,
                           'check': True, 'timeout': 60, 'env': preserved})]
        assert calls[0][1]['env'] is not inherited
        assert inherited == original


def test_normal_gate_import_keeps_root_under_check_loader(gate, tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    for root, label in ((first, "first"), (second, "second")):
        source = root / "core/testing/cli_launch_inventory.py"
        source.parent.mkdir(parents=True)
        source.write_text("ROOT_LABEL = " + repr(label) + "\n")
    assert gate._load_inventory_module(first).ROOT_LABEL == "first"
    assert gate._load_inventory_module(second).ROOT_LABEL == "second"
    assert gate._load_inventory_module(first).ROOT_LABEL == "first"
