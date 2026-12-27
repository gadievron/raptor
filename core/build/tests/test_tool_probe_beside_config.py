"""Build-tool probes answer the same with and without a models config."""

import os
from pathlib import Path
import sys

import pytest

from core.build import tool_probe
from core.testing.config_pair import reports_with_and_without_config

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")

_VALIDATE = r'''
import json, sys
from pathlib import Path
from core.build.build_detector import BuildDetector, BuildSystem
repo = Path(sys.argv[1])
print(json.dumps({kind: BuildDetector(repo).validate_build_command(BuildSystem(
    type=kind, command=kind, working_dir=repo, env_vars={}, confidence=0.9,
    detected_files=[])) for kind in sys.argv[2:]}))
'''

_RUSTUP = r'''
import json
from core.build.toolchain import detect_RUSTUP_HOME
print(json.dumps(detect_RUSTUP_HOME()))
'''


@pytest.fixture
def sandbox_ready():
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")


def _script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def test_tools_outside_system_directories_validate(tmp_path, sandbox_ready):
    # An SDKMAN-shaped launcher reads its own tree and runs `java` from a
    # second one; the broken tool proves a failure is still reported.
    maven = _script(tmp_path / "candidates/maven/bin/mvn",
                    'read -r _ < "$(dirname "$0")/../boot/m2.conf" || exit 3\nexec java\n')
    (tmp_path / "candidates/maven/boot").mkdir()
    (tmp_path / "candidates/maven/boot/m2.conf").write_text("main\n")
    java = _script(tmp_path / "candidates/java/bin/java",
                   'read -r _ < "$(dirname "$0")/../release" || exit 4\n')
    (tmp_path / "candidates/java/release").write_text("17\n")
    broken = _script(tmp_path / "broken/bin/meson", "exit 1\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    path = os.pathsep.join([str(maven.parent), str(java.parent),
                            str(broken.parent), "/usr/bin", "/bin"])
    beside, without = reports_with_and_without_config(
        _VALIDATE, tmp_path, str(repo), "maven", "make", "meson", env={"PATH": path})
    assert beside == without
    assert beside["maven"] is True and beside["meson"] is False


def test_rustup_reports_the_real_home(tmp_path, sandbox_ready):
    # Like rustup, read the state directory and print a path under HOME.
    rustup = _script(tmp_path / "home/.cargo/bin/rustup",
                     'read -r _ < "$HOME/.rustup/settings.toml" || exit 3\n'
                     'cat "$HOME/.cargo/credentials.toml" 2>/dev/null && exit 4\n'
                     'echo "$HOME/.rustup"\n')
    (tmp_path / "home/.cargo/credentials.toml").write_text("owned-token\n")
    (tmp_path / "home/.rustup").mkdir()
    (tmp_path / "home/.rustup/settings.toml").write_text('version = "12"\n')
    beside, without = reports_with_and_without_config(
        _RUSTUP, tmp_path,
        env={"PATH": f"{rustup.parent}:/usr/bin:/bin", "HOME": str(tmp_path / "home")})
    assert beside == without == str(tmp_path / "home/.rustup")


@pytest.mark.parametrize(("tool", "granted"), [
    (".sdkman/candidates/maven/3.9/bin/mvn", ".sdkman/candidates/maven/3.9"),
    (".pyenv/shims/meson", ".pyenv"),
    (".local/bin/meson", None),
    (".cargo/bin/meson", None),
    ("bin/meson", None),
])
def test_install_roots_never_reach_shared_home(tmp_path, monkeypatch, tool, granted):
    import core.sandbox.python_paths as python_paths
    monkeypatch.setattr(python_paths, "_home_roots", lambda: (tmp_path,))
    launcher = _script(tmp_path / tool, "exit 0\n")
    paths = {str(path) for path in tool_probe.tool_install_paths(str(launcher), "/nowhere")}
    expected = {str(launcher.parent)}
    if granted is not None:
        expected.add(str(tmp_path / granted))
    assert paths == expected


def test_relative_tool_is_refused():
    with pytest.raises(FileNotFoundError):
        tool_probe.run_tool_probe(["mvn", "--version"], tool="bin/mvn", timeout=5)
