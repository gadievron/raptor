"""New witnesses require review of the exact source and launch inventory."""

import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from core.testing import cli_launch_inventory, launch_add, launch_catalogue, launch_refresh
from core.testing.module_bindings import patch_module_attribute


@pytest.fixture
def addition(tmp_path):
    root = tmp_path / "repo"
    directory = root / launch_catalogue.DIRECTORY
    directory.mkdir(parents=True)
    data = dict(version=1, note="example", sites=[], sources={}, shell_routers={})
    for name, value in launch_catalogue.split(data).items():
        (directory / name).write_text(launch_catalogue.render(value))
    files = {str(p.relative_to(root)): p.read_bytes() for p in directory.iterdir()}
    source = root / "example/test_fixture.py"
    source.parent.mkdir()
    source.write_text("import subprocess\ndef test_version():\n    subprocess.run(['example'])\n")
    path = str(source.relative_to(root))
    args = SimpleNamespace(base="HEAD", paths=[path], review=None, write=False)
    checker = SimpleNamespace(inventory=cli_launch_inventory,
                              _CONTRACTS={"non-cli-probe"}, closure_failures=lambda *_: [])

    def git(command, *args):
        if command == "rev-parse":
            return b"base"
        if command == "ls-files":
            return "".join(p + "\0" for p in [*files, path]).encode()
        if command == "ls-tree":
            return "".join(f"100644 blob {hashlib.sha256(b'blob ' + str(len(b)).encode() + bytes(1) + b).hexdigest()}\t{p}\0"
                           for p, b in files.items()).encode()
        assert command == "diff"
        return b""

    def run():
        return launch_add.add(root, args, git, launch_refresh, launch_catalogue, checker)

    plan = json.loads(run())
    assert plan["sites"][0]["contract"] == ""
    assert not launch_catalogue.load(directory)["sources"]
    yield run, args, plan, directory, source, checker


def test_preview_then_apply(addition, tmp_path):
    run, args, plan, directory, source, _ = addition
    args.review = tmp_path / "review.json"
    plan["sites"][0].update(contract="non-cli-probe", purpose="Fixture version query")
    args.review.write_text(json.dumps(plan))
    preview = run()
    assert "folder-example.json" in preview and "metadata.json" in preview
    assert not launch_catalogue.load(directory)["sites"]
    args.write = True
    assert run() == preview
    assert launch_catalogue.load(directory)["sites"] == plan["sites"]


@pytest.mark.parametrize("error", ["missing", "empty", "wrong", "stale", "closure"])
def test_failed_review_does_not_write(addition, tmp_path, error):
    run, args, plan, directory, source, checker = addition
    args.write = True
    if error != "missing":
        args.review = tmp_path / "review.json"
        if error != "empty":
            plan["sites"][0].update(contract="non-cli-probe", purpose="Fixture")
        if error == "wrong":
            plan["sites"][0]["count"] += 1
        if error == "stale":
            source.write_text(source.read_text() + "# drift\n")
        if error == "closure":
            checker.closure_failures = lambda _, paths: ["failure"] if args.paths[0] in paths else []
        args.review.write_text(json.dumps(plan))
    with pytest.raises(ValueError):
        run()
    assert not launch_catalogue.load(directory)["sources"]


def test_ignored_live_shard_is_not_overwritten(addition, tmp_path):
    run, args, plan, directory, _, _ = addition
    # The fixture's Git listing omits this file just like .git/info/exclude.
    ignored = directory / "folder-example.json"
    ignored.write_bytes(b"private")
    plan["sites"][0].update(contract="non-cli-probe", purpose="Fixture")
    args.review = tmp_path / "review.json"
    args.review.write_text(json.dumps(plan))
    for args.write in (False, True):
        with pytest.raises(ValueError, match="Unexpected live catalogue"):
            run()
        assert ignored.read_bytes() == b"private"


def test_new_shard_collision_rolls_back_partial_install(tmp_path):
    old = tmp_path / "metadata.json"
    old.write_bytes(b"original")
    collision = tmp_path / "folder-b.json"
    updates = {"metadata.json": (b"original", b"changed"),
               "folder-a.json": (None, b"new"), "folder-b.json": (None, b"other")}
    with pytest.raises(FileExistsError):
        launch_refresh._apply(tmp_path, updates, lambda: collision.write_bytes(b"private"))
    assert old.read_bytes() == b"original"
    assert not (tmp_path / "folder-a.json").exists()
    assert collision.read_bytes() == b"private"


def test_reconcile_mixed_changes(tmp_path):
    root = tmp_path / "repo"
    directory = root / launch_catalogue.DIRECTORY
    directory.mkdir(parents=True)
    old = "old/test_retire.py"
    new = "new/test_query.py"
    helper = "new/test_helper.py"
    launch = "import subprocess\ndef sample():\n    subprocess.run(['example'])\n"
    retained = ["z/test_keep.py", "a/test_keep.py"]
    paths = [old, helper, *retained]
    for path in [new, *paths]:
        (root / path).parent.mkdir(exist_ok=True)
    for path in paths:
        (root / path).write_text(launch)
    rows = cli_launch_inventory.inventory(root, paths)
    rows.sort(key=lambda row: paths.index(row["path"]))
    data = dict(version=1, note="example", shell_routers={},
                sources=cli_launch_inventory.source_witnesses(root, paths, rows),
                sites=[dict(path=r["path"], scope=r["scope"], signature=r["signature"],
                            count=1, purpose="Before", contract="non-cli-probe") for r in rows])
    for name, value in launch_catalogue.split(data).items():
        (directory / name).write_text(launch_catalogue.render(value))
    (root / old).write_text("# No launches remain\n")
    (root / helper).write_text("value = 1\n")
    (root / new).write_text("import new.test_helper\n" + launch)
    (root / "unrelated.txt").write_text("another commit")
    files = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    head = "tip"

    def git(command, *args):
        if command == "rev-parse":
            return (head if args[-1].startswith("HEAD") else "base").encode()
        if command in ("diff", "merge-base"):
            return b""
        if command == "ls-files":
            return "".join(p + "\0" for p in files).encode()
        assert command == "ls-tree"
        return "".join(f"100644 blob {hashlib.sha256(b'blob ' + str(len(b)).encode() + bytes(1) + b).hexdigest()}\t{p}\0"
                       for p, b in files.items()).encode()

    args = SimpleNamespace(base="base", paths=[old, new, helper], review=None, write=False)
    checker = SimpleNamespace(inventory=cli_launch_inventory,
                              _CONTRACTS={"non-cli-probe"}, closure_failures=lambda *_: [])

    def run():
        return launch_add.reconcile(root, args, git, launch_refresh, launch_catalogue, checker)

    plan = json.loads(run())
    assert plan["remove_sources"] == [old]
    assert set(plan["sources"]) == {helper, new}
    assert len(plan["retire_sites"]) == 2
    assert len(plan["sites"]) == 1
    assert launch_catalogue.load(directory) == data
    args.review = tmp_path / "review.json"
    args.write = True
    args.review.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="confirm"):
        run()
    plan["confirm"] = True
    plan["sites"][0].update(contract="non-cli-probe", purpose="New query")
    args.review.write_text(json.dumps(plan))
    head = "later"
    with pytest.raises(ValueError, match="differs"):
        run()
    head = "tip"
    args.write = False
    diff = run()
    assert "folder-old.json" in diff and "/dev/null" in diff
    assert launch_catalogue.load(directory) == data
    args.write = True
    assert run() == diff
    assert not (directory / "folder-old.json").exists()
    result = launch_catalogue.load(directory)
    unchanged = {path: data["sources"][path] for path in retained}
    assert result["sources"] == {**unchanged, **plan["sources"]}
    assert result["sites"] == data["sites"][2:] + plan["sites"]
    for index, folder in enumerate(("z", "a", "new")):
        shard = json.loads((directory / f"folder-{folder}.json").read_text())
        assert [row["index"] for row in shard["sites"]] == [index]


def test_retired_shard_restored_on_install_failure(tmp_path):
    old = tmp_path / "folder-old.json"
    old.write_bytes(b"old")
    collision = tmp_path / "folder-new.json"
    updates = {old.name: (b"old", None), collision.name: (None, b"new")}
    with pytest.raises(FileExistsError):
        launch_refresh._apply(tmp_path, updates, lambda: collision.write_bytes(b"private"))
    assert old.read_bytes() == b"old"
    assert collision.read_bytes() == b"private"


def test_changed_count_reopens_only_the_affected_group(tmp_path):
    path = "test_example.py"
    original = dict(path=path, scope="version", signature="a" * 64, count=2,
                    contract="non-cli-probe", purpose="Query twice")
    same = dict(original, scope="other", count=1)
    data = dict(sites=[same, original], sources={path: "b" * 64})
    inventory = SimpleNamespace(inventory=lambda *_: [same, original],
                                source_witnesses=lambda *_: {path: "c" * 64})
    plan, kept, _ = launch_add._changes(data, inventory, tmp_path, [path], {path})
    assert kept == [same]
    assert plan["retire_sites"] == [original]
    assert plan["sites"] == [dict(original, count=1, contract="", purpose="")]
    with pytest.raises(ValueError, match="affected paths"):
        launch_add._changes(data, inventory, tmp_path, [path], set())


def test_recreated_shard_does_not_interrupt_rollback(tmp_path, monkeypatch):
    first = tmp_path / "metadata.json"
    retired = tmp_path / "folder-old.json"
    last = tmp_path / "folder-new.json"
    first.write_bytes(b"original")
    retired.write_bytes(b"old")
    updates = {first.name: (b"original", b"changed"), retired.name: (b"old", None),
               last.name: (None, b"new")}
    link = os.link

    def fail(source, destination):
        if destination == last:
            assert not retired.exists()
            retired.write_bytes(b"private")
            raise OSError("installation interrupted")
        link(source, destination)

    patch_module_attribute(monkeypatch, launch_refresh, "os", "link", fail)
    with pytest.raises(OSError) as exc:
        launch_refresh._apply(tmp_path, updates, lambda: None)
    assert first.read_bytes() == b"original"
    assert retired.read_bytes() == b"private"
    assert not last.exists()
    assert "installation interrupted" in str(exc.value)
    assert retired.name in str(exc.value)


@pytest.mark.parametrize("drift", [None, "head", "index", "source", "destination"])
def test_bootstrap_without_target_tools(tmp_path, monkeypatch, drift):
    root = tmp_path / "empty"
    root.mkdir()
    path = root / "test_version.py"
    source = b"import subprocess\ndef version():\n    subprocess.run(['example'])\n"
    path.write_bytes(source)
    oid = hashlib.sha256(b"blob " + str(len(source)).encode() + bytes(1) + source).hexdigest()

    head = b"tip"
    staged = b""

    def git(command, *args):
        return {"rev-parse": head, "ls-tree": f"100644 blob {oid}\t{path.name}\0".encode(),
                "ls-files": path.name.encode() + bytes(1), "diff": staged}[command]

    checker = SimpleNamespace(inventory=cli_launch_inventory, _CONTRACTS={"non-cli-probe"},
                              shell_witnesses=lambda *_: ({}, []), closure_failures=lambda *_: [])
    args = SimpleNamespace(review=None, write=False)

    def run():
        return launch_add.generate(root, args, git, launch_refresh, launch_catalogue, checker)

    plan = json.loads(run())
    assert plan["sites"][0]["contract"] == ""
    assert not (root / "core").exists()
    args.write = True
    with pytest.raises(ValueError, match="requires"):
        run()
    args.review = tmp_path / "plan.json"
    plan["sites"][0].update(contract="non-cli-probe", purpose="Fixture query")
    args.review.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="confirm"):
        run()
    plan["confirm"] = True
    args.review.write_text(json.dumps(plan))
    args.write = False
    diff = run()
    assert not (root / "core").exists()
    args.write = True
    directory = root / launch_catalogue.DIRECTORY
    if drift:
        class StagingPath(type(tmp_path)):
            def write_bytes(self, content):
                nonlocal head, staged
                written = super().write_bytes(content)
                if self.name == "metadata.json":
                    if drift == "head":
                        head = b"later"
                    elif drift == "index":
                        staged = b"test_version.py\0"
                    elif drift == "source":
                        path.write_bytes(source + b"# edited\n")
                    else:
                        directory.mkdir(parents=True, exist_ok=True)
                        (directory / "local").write_bytes(b"private")
                return written

        monkeypatch.setattr(launch_refresh, "Path", StagingPath)
        with pytest.raises(ValueError, match="HEAD moved|Unreviewed change|Existing"):
            run()
        if drift == "destination":
            assert list(directory.iterdir()) == [directory / "local"]
            assert (directory / "local").read_bytes() == b"private"
        else:
            assert not directory.exists()
        return

    assert run() == diff
    assert launch_catalogue.load(directory)["sites"] == plan["sites"]
    with pytest.raises(ValueError, match="Existing"):
        run()
    assert launch_catalogue.load(directory)["sites"] == plan["sites"]
