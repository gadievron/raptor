"""Programs installed below the home folder, by name and by path.

Real processes in a session that was started in ``project/``, with a stand-in
home. Beside a models config the read limits apply; without one there are none.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from core.testing.stand_in_account import stand_in_interpreter
from core.testing.standalone_cli import standalone_cli_env

REPO_ROOT = Path(__file__).resolve().parents[3]
LIBEXEC = REPO_ROOT / "libexec"
SYSTEM_PATH = "/usr/bin:/bin"
#: The sandbox does not find a program that is only on the home part of PATH.
NOT_FOUND = 3

pytestmark = pytest.mark.linux_native


def _script(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def _environment(folder: Path) -> None:
    """As ``python -m venv`` makes it, with a package and a console script."""
    subprocess.run(["/usr/bin/python3", "-m", "venv", "--without-pip", str(folder)],
                   check=True, capture_output=True, timeout=120)
    packages = next(folder.glob("lib/python*/site-packages"))
    (packages / "sample.py").write_text("def main(): print('sample')\n")
    _script(folder / "bin" / "sample",
            f"#!{folder}/bin/python3\nimport json, sample\nsample.main()\n")


@pytest.fixture
def lab(tmp_path):
    if not Path("/usr/bin/python3").exists():
        pytest.skip("needs the system's Python")
    with standalone_cli_env() as environment:
        home = Path(environment["HOME"])
        python = stand_in_interpreter(tmp_path / "python", home)
        environment.pop("RAPTOR_CONFIG", None)
        _environment(home / "venv")
        _environment(home / "project" / ".venv")
        # A tool that keeps its files in another folder below home.
        (home / ".tool").mkdir()
        (home / ".tool" / "data").write_text("data\n")
        _script(home / "bin" / "tool", f"#!/bin/sh\nexec cat {home}/.tool/data\n")
        out = home / "project" / "out"
        out.mkdir()

        def run(*command, active="", script="raptor-run-sandboxed", late=""):
            named = (["--output-dir", str(out)] if script == "raptor-run-sandboxed"
                     else ["--out", str(out / "observed"), "--"])
            path = f"{home / active}:{SYSTEM_PATH}" if active else SYSTEM_PATH
            return subprocess.run(
                [python, str(REPO_ROOT / "core" / "testing" / "front_end.py"),
                 "--folder", str(home / "project"), "--",
                 *(["/usr/bin/env", f"PATH={home / late}:{path}"] if late else []),
                 str(python), str(LIBEXEC / script), *named, *map(str, command)],
                cwd=home / "project", env=environment | {"PATH": path},
                capture_output=True, text=True, timeout=120,
                stdin=subprocess.DEVNULL, check=False)
        run.home, run.out = home, out
        yield run


def _installation(folder: Path) -> str:
    """A copy of the system's Python; returns the name of its program."""
    python = Path("/usr/bin/python3").resolve()
    library = Path(f"/usr/lib/{python.name}")
    if not library.is_dir():
        pytest.skip("the system's Python has another layout")
    (folder / "bin").mkdir(parents=True)
    shutil.copy2(python, folder / "bin" / python.name)
    shutil.copytree(library, folder / "lib" / python.name, ignore_dangling_symlinks=True,
                    ignore=shutil.ignore_patterns("test", "__pycache__", "sitecustomize.py"))
    return python.name


def _config(home: Path) -> None:
    config = home / ".config" / "raptor" / "models.json"
    config.parent.mkdir(parents=True, mode=0o700)
    config.write_text('{"models": []}')
    config.chmod(0o600)


IMPORT = ("-c", "import json, sample; sample.main()")


@pytest.mark.usefixtures("mount_view")
def test_without_a_config_nothing_is_limited(lab):
    """What the command did before it had read limits, case by case."""
    for active, command, code in (
            ("", (lab.home / "venv/bin/python3", *IMPORT), 0),
            ("", (lab.home / "venv/bin/sample",), 0),
            ("venv/bin", ("sample",), NOT_FOUND),
            ("", (lab.home / "project/.venv/bin/sample",), 0),
            ("project/.venv/bin", ("sample",), NOT_FOUND),
            ("", (lab.home / "bin/tool",), 0),
            ("bin", ("tool",), NOT_FOUND),
            ("", ("cat", lab.home / ".tool/data"), 1)):
        result = lab(*command, active=active)
        assert result.returncode == code, (command, result.stderr)
        assert "cannot read here" not in result.stderr
    result = lab(lab.home / "venv/bin/sample", script="raptor-sandbox-observe")
    assert result.returncode == 0, result.stderr
    assert "reads were limited" not in result.stdout


@pytest.mark.usefixtures("mount_view")
@pytest.mark.parametrize("script", ["raptor-run-sandboxed", "raptor-sandbox-observe"])
def test_an_environment_beside_a_config(lab, script):
    _config(lab.home)
    venv, own = lab.home / "venv/bin", lab.home / "project/.venv/bin"
    for active, command in (
            ("venv/bin", ("python3", *IMPORT)), ("venv/bin", ("sample",)),
            ("venv/bin", (venv / "python3", *IMPORT)), ("venv/bin", (venv / "sample",)),
            ("project/.venv/bin", ("sample",)),
            ("", (own / "python3", *IMPORT)), ("", (own / "sample",))):
        result = lab(*command, active=active, script=script)
        assert result.returncode == 0, (active, command, result.stderr)
        assert "sample\n" in result.stdout
    for command in ((venv / "python3", *IMPORT), (venv / "sample",)):
        result = lab(*command, script=script)
        assert result.returncode != 0
        assert "activate it and start RAPTOR again" in result.stderr
    # Neither home nor another folder in it became readable.
    result = lab("python3", "-c", f"open('{lab.home}/.tool/data')", active="venv/bin",
                 script=script)
    assert result.returncode != 0


@pytest.mark.usefixtures("mount_view")
def test_the_path_of_the_command_permits_nothing(lab):
    """Only the PATH that RAPTOR was started with leads to tools below home."""
    _config(lab.home)
    _script(lab.home / "bin" / "plain", "#!/bin/sh\necho plain\n")
    for folder, program, message in (
            ("venv/bin", "sample", "activate it and start RAPTOR again"),
            ("bin", "plain", "not a folder this session may use")):
        assert lab(program, active=folder).returncode == 0
        result = lab(program, late=folder)
        assert result.returncode != 0 and not result.stdout
        assert message in result.stderr


@pytest.mark.usefixtures("mount_view")
@pytest.mark.parametrize("layout", ["linked environment", "linked version"])
def test_an_environment_reached_through_a_link(lab, layout):
    """~/venv on another disk, or a base installation with a version link."""
    _config(lab.home)
    venv = lab.home / "venv"
    if layout == "linked environment":
        venv.rename(lab.home / "disk")
        venv.symlink_to("disk")
    else:
        versions = lab.home / ".local" / "share" / "uv" / "python"
        name = _installation(versions / "cpython-3.x.4")
        (versions / "cpython-3.x").symlink_to("cpython-3.x.4")
        for link in (venv / "bin").glob("python*"):
            link.unlink()
        (venv / "bin" / "python3").symlink_to(versions / "cpython-3.x" / "bin" / name)
        (venv / "pyvenv.cfg").write_text(f"home = {versions}/cpython-3.x/bin\n")
    for command in (("python3", *IMPORT), ("sample",),
                    (venv / "bin" / "python3", *IMPORT), (venv / "bin" / "sample",)):
        result = lab(*command, active="venv/bin")
        assert (result.returncode, result.stdout) == (0, "sample\n"), (
            command, result.stderr)


def test_a_written_environment_opens_no_other_folder(lab):
    """One in the output folder, which a program may have written."""
    _config(lab.home)
    other = lab.home / "other"
    _environment(other)
    (other / "lib" / "file").write_text("text")
    made = lab.out / "made"
    _environment(made)
    library = next((made / "lib").iterdir())
    library.rename(made / "moved")
    library.symlink_to(other / "lib")
    result = lab(made / "bin" / "sample")
    assert result.returncode == 1, result.stdout
    assert "neither in it nor in the Python installation" in result.stderr
    library.unlink()
    (made / "moved").rename(library)
    python = made / "bin" / "python3"
    python.unlink()
    python.symlink_to(other / "bin" / "python3")
    result = lab(python, "-c", f"print(open('{other}/lib/file').read())")
    assert result.returncode != 0
