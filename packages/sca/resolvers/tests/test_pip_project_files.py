"""pip and pip-compile beside the project's own files."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from packages.sca.resolvers import ResolverResult, pip
from packages.sca.resolvers._pip_settings import SettingRefused, compile_options

HOSTS = ["pypi.org", "mirror.example.org"]


@pytest.fixture(autouse=True)
def _known_hosts(monkeypatch):
    """Finding out the hosts starts pip-compile once."""
    monkeypatch.setattr(
        "packages.sca.resolvers._proxy_hosts.proxy_hosts_for_pip", lambda: list(HOSTS))


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _table(text: str) -> str:
    return f"[tool.pip-tools]\n{text}\n"


@pytest.mark.wall_budget(60.0)  # Creates a real environment with pip.
def test_the_environment_uses_pythons_own_modules(tmp_path):
    project = _write(tmp_path / "project", {
        f"{name}.py": "raise SystemExit('module of the project')\n"
        for name in ("venv", "ensurepip", "json", "tempfile", "pip")})
    environment = tmp_path / "environment"
    script = pip.PipResolver()._venv_setup_script(environment)
    done = subprocess.run(
        ["sh", "-c", script + f"{environment}/bin/python -I -m pip --version"],
        cwd=project, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("pip ")


def test_every_python_step_is_isolated(tmp_path, monkeypatch):
    seen = []

    def run(cmd, **_options):
        seen.append(cmd[2])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(pip, "_run", run)
    resolver = pip.PipResolver()
    resolver._run_pip_compile_in_venv(tmp_path, "requirements.txt", 5)
    _write(tmp_path, {"requirements.txt": ""})
    seen.append(resolver._build_batch_script(
        tmp_path / "environment", [(tmp_path, Path(), Path("requirements.txt"))], "0"))
    for script in seen:
        steps = re.findall(r"\S*python\S* (?:-I )?-m \w+", script)
        assert len(steps) == 3 and all(" -I -m " in step for step in steps), steps


@pytest.mark.parametrize("text, options", [
    ('extra = ["dev", "test"]', ["--extra=dev", "--extra=test"]),
    ('constraint = ["limits.txt"]', ["--constraint=limits.txt"]),
    ("strip-extras = true\nallow_unsafe = false", ["--strip-extras", "--no-allow-unsafe"]),
    ("no-annotate = true", ["--no-annotate"]),
    ("generate-hashes = true\npre = false", ["--generate-hashes"]),
    ('resolver = "backtracking"\nmax-rounds = 5', ["--resolver=backtracking", "--max-rounds=5"]),
    ("pre = true\n[tool.pip-tools.compile]\npre = false\n[tool.pip-tools.sync]\nask = true", []),
    ('index-url = "https://mirror.example.org/simple"',
     ["--index-url=https://mirror.example.org/simple"]),
    ('find-links = ["wheels"]\nno-index = true', ["--find-links=wheels", "--no-index"]),
    ("quiet = true\ncache-dir = 'x'", []),
])
def test_settings_that_shape_the_result_are_kept(tmp_path, caplog, text, options):
    _write(tmp_path, {"pyproject.toml": _table(text)})
    assert compile_options(tmp_path, HOSTS) == ["--no-config", *options]
    assert not caplog.records


@pytest.mark.parametrize("text", [
    'pip-args = "--proxy http://localhost:1"',
    'python-executable = "./python"',
    'trusted-host = ["pypi.org"]',
    'cert = "own.pem"',
    "build-isolation = false",
    "all-build-deps = true",
    'extra = ["a\\u0000b"]',
    'pre = "yes"',
])
def test_other_settings_are_named_and_not_used(tmp_path, caplog, text):
    _write(tmp_path, {".pip-tools.toml": _table(text)})
    assert compile_options(tmp_path, HOSTS) == ["--no-config"]
    assert text.split(" ")[0] in caplog.text


@pytest.mark.parametrize("text, reason", [
    ('index-url = "https://other.example.org/simple"', "sca-proxy-hosts.json"),
    ('extra-index-url = ["https://pypi.org/simple", "https://other.example.org"]',
     "names other.example.org, which RAPTOR may not contact"),
    ('find-links = ["https://other.example.org/files"]', "sca-proxy-hosts.json"),
    ('index-url = "http://pypi.org/simple"', "change it to https"),
    ('find-links = ["file:///srv/files"]', "as a plain path"),
    ('index-url = "file:///srv/simple"', "no https address"),
    ('index-url = ""', "is empty"),
    ('find-links = [""]', "is empty"),
    ('find-links = ["https://[bad"]', "no https address"),
])
def test_an_index_that_is_not_used_is_explained(tmp_path, text, reason):
    _write(tmp_path, {"requirements.txt": "a\n", "pyproject.toml": _table(text)})
    with pytest.raises(SettingRefused, match=re.escape(reason)):
        compile_options(tmp_path, HOSTS)
    script = pip.PipResolver()._build_batch_script(
        tmp_path / "environment", [(tmp_path, Path(), Path("requirements.txt"))], "0")
    assert reason in script and "bin/pip-compile" not in script


@pytest.mark.parametrize("name", [".pip-tools.toml", "pyproject.toml"])
def test_a_result_with_settings_is_not_kept(tmp_path, monkeypatch, name):
    _write(tmp_path, {"requirements.txt": "a\n"})
    monkeypatch.setattr(pip, "_find_pip_manifest", lambda folder: folder / "requirements.txt")
    assert pip.PipResolver().input_files(tmp_path)
    _write(tmp_path, {name: _table('constraint = ["limits.txt"]')})
    assert pip.PipResolver().input_files(tmp_path) == ()


def test_the_result_carries_the_explanation(tmp_path, monkeypatch):
    _write(tmp_path, {
        "requirements.txt": "a\n",
        ".pip-tools.toml": _table('index-url = "https://other.example.org"')})
    monkeypatch.setattr(pip, "_check_tool", lambda _cmd: True)
    monkeypatch.setattr(pip, "_run", lambda *_a, **_k: pytest.fail("a tool was started"))
    result = pip.PipResolver().dry_run(tmp_path)
    assert isinstance(result, ResolverResult) and not result.success
    assert "other.example.org" in result.error


@pytest.mark.parametrize("files, options", [
    ({}, []),
    ({"pyproject.toml": "[project]\nname = 'a'\n"}, []),
    ({"pyproject.toml": "[tool.pip-tools\n"}, ["--no-config"]),
    ({"pyproject.toml": "tool = 1\n"}, ["--no-config"]),
    # The first file that exists is the only one, as in pip-compile.
    ({".pip-tools.toml": "", "pyproject.toml": _table("pre = true")}, []),
    ({".pip-tools.toml": _table("pre = true"), "pyproject.toml": _table("")},
     ["--no-config", "--pre"]),
])
def test_which_file_is_read(tmp_path, files, options):
    assert compile_options(_write(tmp_path, files), HOSTS) == options


def test_the_options_reach_pip_compile(tmp_path, monkeypatch):
    _write(tmp_path, {"requirements.txt": "a\n", "pyproject.toml": _table("pre = true")})
    # pyproject.toml is the manifest that RAPTOR prefers.
    seen = []

    def run(cmd, **_options):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "no")

    monkeypatch.setattr(pip, "_check_tool", lambda _cmd: True)
    monkeypatch.setattr(pip, "_run", run)
    pip.PipResolver().dry_run(tmp_path)
    assert seen[0][-3:] == ["--no-config", "--pre", "pyproject.toml"]
    assert seen[1][2].endswith("--output-file - --no-config --pre pyproject.toml")


_BACKEND = '''
import pathlib
def _metadata(folder, config=None):
    place = pathlib.Path(folder, "local_part-1.0.dist-info")
    place.mkdir()
    (place / "METADATA").write_text(
        "Metadata-Version: 2.1\\nName: local-part\\nVersion: 1.0\\nRequires-Dist: ready\\n")
    return place.name
prepare_metadata_for_build_wheel = prepare_metadata_for_build_editable = _metadata
def build_wheel(folder, config=None, metadata=None): raise RuntimeError
build_editable = build_wheel
'''


@pytest.mark.parametrize("editable", ["", "-e "])
def test_references_to_project_files_still_work(tmp_path, editable):
    if shutil.which("pip-compile") is None:
        pytest.skip("pip-compile is not installed")
    import zipfile
    project = _write(tmp_path / "project", {
        "requirements.txt": f"-r more/base.txt\n-c limits.txt\n{editable}./part\n",
        "more/base.txt": "ready\n",
        "limits.txt": "ready<2\n",
        "part/pyproject.toml": (
            "[build-system]\nrequires = []\nbuild-backend = 'backend'\nbackend-path = ['.']\n"),
        "part/backend.py": _BACKEND,
        ".pip-tools.toml": _table(
            "find-links = ['wheels']\nno-index = true\npip-args = '--index-url https://x.example'"),
    })
    (project / "wheels").mkdir()
    for version in ("1.0", "2.0"):
        with zipfile.ZipFile(project / f"wheels/ready-{version}-py3-none-any.whl", "w") as wheel:
            folder = f"ready-{version}.dist-info"
            wheel.writestr(f"{folder}/METADATA",
                           f"Metadata-Version: 2.1\nName: ready\nVersion: {version}\n")
            wheel.writestr(f"{folder}/WHEEL",
                           "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            wheel.writestr(f"{folder}/RECORD", "")
    done = subprocess.run(
        ["pip-compile", "--quiet", "--output-file", "-",
         *compile_options(project, HOSTS), "requirements.txt"],
        cwd=project, capture_output=True, text=True, timeout=120, check=False,
        env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "PIP_ONLY_BINARY": ":all:"})
    if "No such option" in done.stderr:
        pytest.skip("this pip-compile reads no settings files")
    assert done.returncode == 0, done.stderr
    assert "ready==1.0" in done.stdout
    assert "/part" in done.stdout
    assert "x.example" not in done.stdout
