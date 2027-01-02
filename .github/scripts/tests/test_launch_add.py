"""New witnesses require review of the exact source and launch inventory."""

import hashlib
import json
from types import SimpleNamespace

import pytest

from core.testing import cli_launch_inventory, launch_add, launch_catalogue, launch_refresh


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
    checker = SimpleNamespace(_load_inventory_module=lambda _: cli_launch_inventory,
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
