"""Explicit scan boundaries must not inherit an unrelated ancestor project."""

from types import SimpleNamespace
from pathlib import Path

import pytest

from packages.semgrep import runner
from core.testing.module_bindings import patch_module_attribute


@pytest.mark.parametrize("override", [[], ["--project-root", "/caller/root"],
                                     ["--project-root=/caller/root"]])
def test_builder_keeps_explicit_root_and_original_target_list(tmp_path, monkeypatch, override):
    patch_module_attribute(monkeypatch, runner, "shutil", "which", lambda name: None)
    first, second = tmp_path / "one.c", tmp_path / "nested/two.c"
    cmd = runner.build_cmd(first, "local.yaml", semgrep_bin="owned-semgrep",
                           project_root=tmp_path, extra_targets=[second], extra_args=override)
    assert cmd[-2:] == [str(first), str(second)]
    assert "--no-git-ignore" in cmd
    assert "--x-ignore-semgrepignore-files" in cmd
    root_args = [a for a in cmd if a == "--project-root" or a.startswith("--project-root=")]
    assert len(root_args) == 1
    if override:
        assert "/caller/root" in " ".join(cmd)
    else:
        assert cmd[cmd.index("--project-root") + 1] == str(tmp_path)


def test_builder_without_proven_root_stays_subprocess_free(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("pure command builder attempted a subprocess")
    patch_module_attribute(monkeypatch, runner, "subprocess", "run", unexpected)
    patch_module_attribute(monkeypatch, runner, "shutil", "which", lambda name: None)
    cmd = runner.build_cmd(tmp_path, "local.yaml", semgrep_bin="owned-semgrep")
    assert "--project-root" not in cmd


def test_only_declared_project_or_single_directory_selects_root(tmp_path):
    first, second = tmp_path / "first/a.c", tmp_path / "second/b.c"
    first.parent.mkdir()
    second.parent.mkdir()
    first.write_text("int a;\n")
    second.write_text("int b;\n")
    assert runner._scan_project_root(first.parent, (), None) == first.parent
    assert runner._scan_project_root(first, (), None) is None
    assert runner._scan_project_root(first, (second,), None) is None
    assert runner._scan_project_root(first, (second,), tmp_path) == tmp_path


def test_unrelated_targets_do_not_become_filesystem_root():
    assert runner._scan_project_root(Path('/one/a.c'),
                                    (Path('/two/b.c'),), None) is None


@pytest.mark.parametrize("release,expected", [("1.79.0", False), ("1.171.0", False), ("1.172.0", True)])
def test_project_root_capability_uses_same_probed_identity_only(tmp_path, monkeypatch, release, expected):
    binary = tmp_path / "semgrep"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    monkeypatch.setattr(runner, "_SCOPE_PROBE_CACHE", None)
    monkeypatch.setattr(runner, "_SCOPE_PROBE_PENDING", None)
    calls = []
    def version_probe(*args):
        calls.append(args)
        return SimpleNamespace(path=str(binary), returncode=0, stdout=release + "\n", stderr="")
    monkeypatch.setattr(runner, "_version_probe", version_probe)
    assert not runner._project_root_available(str(binary))
    assert not calls  # No new probe or guessed flag from a builder decision.
    assert runner._scope_version(str(binary)) is not None
    assert runner._project_root_available(str(binary)) is expected
    assert len(calls) == 1
    binary.write_text("#!/bin/sh\n# replaced CLI\nexit 0\n")
    assert not runner._project_root_available(str(binary))
    assert len(calls) == 1


@pytest.mark.parametrize("file_target", [False, True])
def test_real_project_relative_rule_paths_keep_declared_boundary(tmp_path, file_target):
    if not runner.is_available():
        pytest.skip("Semgrep unavailable")
    if not runner.scope_isolation_available():
        pytest.skip("Semgrep below scope floor")
    root = tmp_path / "project"
    nested = root / "nested"
    nested.mkdir(parents=True)
    included = nested / "yes.py"
    included.write_text("eval('1')\n")
    (root / "no.py").write_text("eval('2')\n")
    rule = tmp_path / "local.yaml"
    rule.write_text("rules:\n- id: path.scope\n  languages: [python]\n  pattern: eval(...)\n  message: path scope\n  severity: WARNING\n  paths:\n    include: [nested/**]\n")
    result = runner.run_rule(included if file_target else root, str(rule),
                             target_root=root, timeout=120, unsandboxed=True)
    assert result.ok, result.errors
    assert len(result.findings) == 1
    assert Path(result.findings[0].file).name == "yes.py"
    assert not any(Path(f.file).name == "no.py" for f in result.findings)
