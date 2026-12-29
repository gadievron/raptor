"""Published instructions follow verified pushes without changing local-build commands."""
from dataclasses import replace
import re
import tomllib
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree, module_registry_scope

SCRIPTS = Path(__file__).resolve().parents[1]
with (
    fresh_module_tree("update_published_image_docs"),
    fresh_module_tree("dockerhub_scope"),
    patch.object(sys, "path", [str(SCRIPTS), *sys.path]),
):
    import update_published_image_docs as module

spec = module.__spec__
if spec is None or spec.loader is None:
    raise ImportError("Published-documentation helper has no source loader")
_expected = (SCRIPTS / "update_published_image_docs.py").resolve()
if (spec.name != "update_published_image_docs"
        or module.__file__ is None or Path(module.__file__).resolve() != _expected
        or spec.origin is None or Path(spec.origin).resolve() != _expected):
    raise ImportError("Published-documentation helper belongs to a different checkout")


@pytest.fixture(scope="module", autouse=True)
def _registered_helpers():
    with module_registry_scope(spec.name) as modules:
        modules[spec.name] = module
        yield


def publication(**changes):
    return replace(module.Publication(1, module.IMAGE, "sha256:" + "a" * 64,
                                     "b" * 40, "c" * 64, 123, 1, 1700000000,
                                     "https://github.com/gadievron/raptor/actions/runs/123"), **changes)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / ".github").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / ".devcontainer").mkdir()
    (tmp_path / ".devcontainer/Dockerfile").write_text("FROM base\nCOPY pyproject.toml /tmp/\n")
    for name in module.DOCS:
        (tmp_path / name).write_text("```bash\ndocker pull docker.io/danielcuthbert/raptor:latest\n"
                                    "docker run -it \\\n  danielcuthbert/raptor:latest\n"
                                    "docker build -t raptor:local .\n```\n")
    return tmp_path
















def command(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE, text=True).strip()


def commit(root, message):
    command(root, "add", ".")
    command(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", message)


def test_push_race_preserves_new_main_changes_and_uses_fast_forward(repo, tmp_path_factory, monkeypatch):
    command(repo, "init", "-q", "-b", "main")
    commit(repo, "initial")
    remote = tmp_path_factory.mktemp("publication-remote")
    command(remote, "init", "--bare", "-q", "--initial-branch=main")
    command(repo, "remote", "add", "origin", str(remote))
    command(repo, "push", "-q", "origin", "main")
    other = tmp_path_factory.mktemp("publication-racer")
    command(other, "clone", "-q", str(remote), ".")
    original = module.git
    pushed = []

    def race(root, *args, **kwargs):
        if args[0] == "push":
            pushed.append(args)
            if len(pushed) == 1:
                (other / "README.md").write_text("Concurrent user edit\n" + (other / "README.md").read_text())
                commit(other, "concurrent change")
                command(other, "push", "-q", "origin", "main")
        return original(root, *args, **kwargs)

    monkeypatch.setattr(module, "git", race)
    module.sync_main(repo, publication())
    assert len(pushed) == 2
    assert all(args == ("push", "origin", "HEAD:refs/heads/main") for args in pushed)
    published_readme = command(remote, "show", "main:README.md")
    assert "Concurrent user edit" in published_readme
    assert publication().digest in published_readme
    before = command(remote, "rev-parse", "main")
    module.sync_main(repo, publication())
    assert command(remote, "rev-parse", "main") == before


@pytest.mark.parametrize("filename", [
    "test_update_published_image_docs.py", "test_ci_publish_scope.py", "test_published_image_doc_data.py",
])
def test_test_collection_restores_import_state(filename):
    directory = SCRIPTS / "tests"
    with (
        fresh_module_tree(Path(filename).stem),
        patch.object(sys, "path", [str(directory), *sys.path]),
    ):
        # Check the live import state before our own path patch unwinds.
        path_object = sys.path
        path_values = list(sys.path)
        missing = object()
        names = ("update_published_image_docs", "dockerhub_scope", "ci_change_scope")
        if filename == "test_published_image_doc_data.py":
            names += ("test_update_published_image_docs",)
        before = {name: sys.modules.get(name, missing) for name in names}
        if filename == "test_update_published_image_docs.py":
            import test_update_published_image_docs as probe
        elif filename == "test_ci_publish_scope.py":
            import test_ci_publish_scope as probe
        elif filename == "test_published_image_doc_data.py":
            import test_published_image_doc_data as probe
        else:
            raise AssertionError(filename)
        expected = (directory / filename).resolve()
        assert probe.__file__ is not None and Path(probe.__file__).resolve() == expected
        assert probe.__spec__ is not None and probe.__spec__.loader is not None
        assert probe.__spec__.origin is not None and Path(probe.__spec__.origin).resolve() == expected
        assert sys.path is path_object
        assert sys.path == path_values
        assert all(sys.modules.get(name, missing) is value for name, value in before.items())




ROOT = Path(__file__).resolve().parents[3]

SCRIPT = ROOT / ".github/scripts/stamp-version"

DOCS = ("README.md", "docs/installation.md")



@pytest.fixture
def checkout(tmp_path):
    for name in (*DOCS, "core/config/__init__.py", "CITATION.cff", "pyproject.toml", "uv.lock"):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    return tmp_path



def stamp(root, tag):
    return subprocess.run([sys.executable, str(SCRIPT), tag], cwd=root,
                          text=True, capture_output=True, timeout=10)



@pytest.mark.parametrize("tag", ["v3.2.0", "v10.20.30-rc.1"])
def test_release_updates_all_operator_tags_without_changing_tools_or_examples(checkout, tag):
    before = {name: (checkout / name).read_text() for name in DOCS}
    previous = re.search(r"raptor:release-tag (\S+) -->", before[DOCS[0]])[1]
    for name in DOCS:
        with (checkout / name).open("a") as stream:
            stream.write("\nUnrelated dependency: v7.8.9. Extended tag: " + previous + "-example\n")
    lock = tomllib.loads((checkout / "uv.lock").read_text())
    result = stamp(checkout, tag)
    assert result.returncode == 0, result.stderr
    expected = lock
    local = next(row for row in expected["package"] if row["name"] == "raptor" and row["source"] == {"virtual": "."})
    local["version"] = tag.removeprefix("v")
    assert tomllib.loads((checkout / "uv.lock").read_text()) == expected
    for name in DOCS:
        text = (checkout / name).read_text()
        assert f"--branch {tag}" in text
        assert f"raptor:release-tag {tag} -->" in text
        assert not re.search(r"(?<![\w.-])" + re.escape(previous) + r"(?![\w.-])", text)
        assert "v7.8.9" in text and previous + "-example" in text
        assert re.findall(r"sha256:[a-f0-9]{64}", text) == re.findall(r"sha256:[a-f0-9]{64}", before[name])
    first = {name: (checkout / name).read_bytes() for name in DOCS}
    assert stamp(checkout, tag).returncode == 0
    assert first == {name: (checkout / name).read_bytes() for name in DOCS}



@pytest.mark.parametrize("name", DOCS)
def test_missing_release_marker_fails_instead_of_silently_leaving_stale_docs(checkout, name):
    path = checkout / name
    before = re.sub(r"<!-- raptor:release-tag .*? -->", "", path.read_text())
    path.write_text(before)
    result = stamp(checkout, "v3.2.0")
    assert result.returncode != 0 and name in result.stderr
    assert path.read_text() == before



def test_malformed_local_lock_record_fails_release(checkout):
    path = checkout / "uv.lock"
    path.write_text(path.read_text().replace('name = "raptor"', 'name = "missing"'))
    result = stamp(checkout, "v3.2.0")
    assert result.returncode != 0 and "uv.lock" in result.stderr

