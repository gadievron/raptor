"""Published-image Markdown and local-state data without publication commands."""
from dataclasses import asdict
import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

with (
    fresh_module_tree("test_update_published_image_docs"),
    patch.object(sys, "path", [str(Path(__file__).resolve().parent), *sys.path]),
):
    import test_update_published_image_docs as _publication_tests

if (_publication_tests.__file__ is None or Path(_publication_tests.__file__).resolve()
        != Path(__file__).with_name("test_update_published_image_docs.py").resolve()):
    raise ImportError("publication fixtures belong to a different checkout")

_spec = _publication_tests.__spec__
if (_spec is None or _spec.loader is None or _spec.origin is None
        or Path(_spec.origin).resolve() != Path(__file__).with_name("test_update_published_image_docs.py").resolve()):
    raise ImportError("publication fixtures have a foreign import origin")

_registered_helpers = _publication_tests._registered_helpers
publication = _publication_tests.publication
repo = _publication_tests.repo
module = _publication_tests.module
SCRIPTS = _publication_tests.SCRIPTS


def test_updates_all_examples_and_records_exact_publication(repo):
    p = publication()
    assert set(module.update(repo, p)) == {*module.DOCS, module.STATE}
    for name in module.DOCS:
        text = (repo / name).read_text()
        assert text.count("docker.io/" + module.IMAGE + ":latest@" + p.digest) == 2
        assert "docker build -t raptor:local ." in text
    assert json.loads((repo / module.STATE).read_text()) == asdict(p)
    assert module.update(repo, p) == []



def test_only_prebuilt_commands_change():
    text = """prose danielcuthbert/raptor:latest
```bash
docker pull danielcuthbert/raptor:latest
sudo docker run --rm \\
  danielcuthbert/raptor:latest
docker build -t danielcuthbert/raptor:latest .
docker pull danielcuthbert/raptor:1.2.3
docker pull elsewhere/danielcuthbert/raptor:latest
```
~~~powershell
docker run --rm `
  docker.io/danielcuthbert/raptor:latest
~~~
"""
    updated = module.pin_commands(text, publication().digest)
    assert updated.count("@sha256:") == 3
    assert updated.count("docker.io/danielcuthbert/raptor:latest@sha256:") == 3
    assert module.pin_commands(updated, publication().digest) == updated
    newer = module.pin_commands(updated, "sha256:" + "d" * 64)
    assert newer.count(":latest@sha256:" + "d" * 64) == 3
    assert "prose danielcuthbert/raptor:latest" in updated
    assert "docker build -t danielcuthbert/raptor:latest ." in updated
    assert "docker pull danielcuthbert/raptor:1.2.3" in updated
    assert "docker pull elsewhere/danielcuthbert/raptor:latest" in updated



def test_stale_docs_rerun_cannot_replace_a_newer_publication(repo):
    newer = publication(digest="sha256:" + "d" * 64, published_at=1700000050)
    module.update(repo, newer)
    # Run IDs alone cannot order publications: an old build may be rerun later.
    assert module.update(repo, publication(run_id=999, run_url="https://github.com/gadievron/raptor/actions/runs/999")) == []
    assert json.loads((repo / module.STATE).read_text())["digest"] == newer.digest
    module.update(repo, publication(published_at=1700000100))
    assert json.loads((repo / module.STATE).read_text())["digest"] == publication().digest



@pytest.mark.parametrize("state", ['{broken', '{"schema_version":2}', '[]'])
def test_malformed_state_does_not_overwrite_docs(repo, state):
    (repo / module.STATE).write_text(state)
    before = [(repo / p).read_bytes() for p in module.DOCS]
    with pytest.raises((ValueError, TypeError)):
        module.update(repo, publication())
    assert [(repo / p).read_bytes() for p in module.DOCS] == before



@pytest.mark.parametrize("source", [".", "README.md", "docs/", "docs/*.md", ".github/published-image.json"])
def test_rejects_self_referential_build_inputs(repo, source):
    (repo / ".devcontainer/Dockerfile").write_text(f"FROM base\nCOPY {source} /tmp/\n")
    with pytest.raises(ValueError, match="overlaps"):
        module.update(repo, publication())
    assert not (repo / module.STATE).exists()



@pytest.mark.parametrize("changes", [dict(digest="latest"), dict(source_commit="main"),
                                     dict(published_at=0), dict(run_url="https://elsewhere.invalid")])
def test_invalid_publication_never_writes(repo, changes):
    with pytest.raises(ValueError):
        module.update(repo, publication(**changes))
    assert not (repo / module.STATE).exists()



def test_missing_later_document_does_not_leave_partial_update(repo):
    before = (repo / module.DOCS[0]).read_bytes()
    (repo / module.DOCS[1]).unlink()
    with pytest.raises(FileNotFoundError):
        module.update(repo, publication())
    assert (repo / module.DOCS[0]).read_bytes() == before
    assert not (repo / module.STATE).exists()



def test_developer_commands_follow_the_verified_publication(repo):
    developer = repo / "docs/developers.md"
    developer.write_text("```bash\ndocker pull docker.io/danielcuthbert/raptor:latest\n"
                         "docker run -it docker.io/danielcuthbert/raptor:latest\n```\n")
    current = publication()
    module.update(repo, current)
    assert developer.read_text().count(":latest@" + current.digest) == 2
    newer = publication(digest="sha256:" + "d" * 64, published_at=current.published_at + 1)
    module.update(repo, newer)
    assert developer.read_text().count(":latest@" + newer.digest) == 2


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
