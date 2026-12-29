"""Unchanged files are taken over without workers, and the list stays the same."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.inventory import builder, read_checklist, save_checklist
from core.inventory.builder import build_inventory


def _tree(target):
    target.mkdir()
    for number in range(14):
        (target / f"m{number:02}.py").write_text(f"def f{number}():\n    return {number}\n")
    (target / "tool.pl").write_text("sub look {\n    return 1;\n}\nprint look();\n")
    (target / "part.c").write_text("int part(int a)\n{\n    return a;\n}\n")
    (target / "page.php").write_text("<?php\ninclude 'other.php';\nfunction page() {\n    return 1;\n}\n")
    (target / "broken.py").write_text("def broken(:\n    return\n")


def _nothing(target):
    pass


def _changed(target):
    file = target / "m03.py"
    times = file.stat()
    file.write_text("def f3():\n    return 9\n")
    # The same size and the old times: only the content tells the difference.
    os.utime(file, ns=(times.st_atime_ns, times.st_mtime_ns))


def _added(target):
    (target / "new.py").write_text("def new():\n    return 1\n")


def _removed(target):
    (target / "m04.py").unlink()


def _unreadable(target):
    (target / "m05.py").chmod(0)


def _saved_again(target):
    os.utime(target / "m06.py", ns=(1, 1))


def _many_changed(target):
    for number in range(12):
        (target / f"m{number:02}.py").write_text(f"\n\ndef f{number}():\n    return {number}\n")


def _comparable(output):
    listed = read_checklist(output)
    listed.pop("generated_at", None)
    return json.dumps(listed)


def _php_without_includes(target):
    """An entry from before the include layer has to be completed by the parser."""
    output = target.parent / "split"
    for folder in (output, target.parent / "workers"):
        listed = read_checklist(folder)
        [entry] = [entry for entry in listed["files"] if entry["path"] == "page.php"]
        del entry["call_graph"]["includes"]
        save_checklist(folder, listed)


@pytest.mark.parametrize("change,parsed,old_entries", [
    (_nothing, 0, 0), (_changed, 1, 1), (_added, 1, 0), (_removed, 0, 0), (_unreadable, 1, 1),
    (_saved_again, 0, 0), (_many_changed, 12, 12), (_php_without_includes, 1, 1)])
def test_list_is_the_same_as_from_workers_alone(tmp_path, monkeypatch, change, parsed, old_entries):
    if change is _unreadable and os.geteuid() == 0:
        pytest.skip("root reads every file")
    target = tmp_path / "target"
    _tree(target)
    outputs = [tmp_path / "split", tmp_path / "workers"]
    for output in outputs:
        build_inventory(str(target), str(output))
    assert _comparable(outputs[0]) == _comparable(outputs[1])
    change(target)
    given = []
    make_pool = builder._make_extractor_pool
    monkeypatch.setattr(builder, "_make_extractor_pool",
                        lambda initargs, max_workers: given.append((len(initargs[3]), max_workers))
                        or make_pool(initargs, max_workers=max_workers))
    build_inventory(str(target), str(outputs[0]))
    # A file that has to be parsed never stays in this process, not even alone.
    assert given == ([(old_entries, min(builder.MAX_WORKERS, parsed))] if parsed else [])
    monkeypatch.setattr(builder, "_split_by_content", lambda files, *_args: ([], files))
    build_inventory(str(target), str(outputs[1]))
    assert len(given) == (2 if parsed else 1)
    assert _comparable(outputs[0]) == _comparable(outputs[1])


def test_fault_while_taking_over_leaves_the_file_to_the_usual_way(tmp_path, monkeypatch):
    target, output = tmp_path / "target", tmp_path / "out"
    _tree(target)
    build_inventory(str(target), str(output))
    before = _comparable(output)
    process, failed = builder._process_one_with_gap_context, []

    def fails_once(filepath, *args):
        if filepath.name == "m07.py" and not failed:
            failed.append(filepath)
            raise RuntimeError("fault")
        return process(filepath, *args)

    monkeypatch.setattr(builder, "_process_one_with_gap_context", fails_once)
    build_inventory(str(target), str(output))
    assert failed
    assert json.loads(_comparable(output))["files"] == json.loads(before)["files"]


def test_file_that_changes_while_it_is_taken_over_goes_to_a_worker(tmp_path, monkeypatch):
    target, output = tmp_path / "target", tmp_path / "out"
    _tree(target)
    build_inventory(str(target), str(output))
    split = builder._split_by_content

    def change_afterwards(*args):
        divided = split(*args)
        _changed(target)
        return divided

    monkeypatch.setattr(builder, "_split_by_content", change_afterwards)
    parsed = []
    make_pool = builder._make_extractor_pool
    monkeypatch.setattr(builder, "_make_extractor_pool",
                        lambda initargs, max_workers: parsed.append(list(initargs[3]))
                        or make_pool(initargs, max_workers=max_workers))
    build_inventory(str(target), str(output))
    assert parsed == [["m03.py"]]


_HARMFUL = """
import os, sys, time
sys.path.insert(0, sys.argv[1])
from core.inventory import builder
refine = builder.refine_language
def harm(language, name, content, *args, **kwargs):
    if "HANGS" in content:
        time.sleep(100000)
    if "ENDS" in content:
        os._exit(139)
    return refine(language, name, content, *args, **kwargs)
builder.refine_language = harm
builder.INVENTORY_STALL_TIMEOUT_S = 8
if __name__ == "__main__":
    for _ in range(2):
        listed = builder.build_inventory(sys.argv[2], sys.argv[3])
        print(len(listed["files"]), [(row["path"], row["reason"]) for row in listed["excluded_files"]])
"""


def _two_lists(tmp_path, harmful):
    target, script = tmp_path / "target", tmp_path / "script.py"
    _tree(target)
    for name, text in harmful.items():
        (target / name).write_text(f"# {text}\ndef bad():\n    return 1\n")
    script.write_text(_HARMFUL)
    done = subprocess.run(
        [sys.executable, str(script), str(Path(builder.__file__).parents[2]), str(target), str(tmp_path / "out")],
        capture_output=True, text=True, timeout=400)
    assert len(done.stdout.splitlines()) == 2, done.stderr
    return done.stdout.splitlines()


@pytest.mark.slow
def test_file_that_hangs_the_parser_does_not_block_a_later_list(tmp_path):
    assert _two_lists(tmp_path, {"bad.py": "HANGS"}) == ["18 [('bad.py', 'worker_stalled')]"] * 2


@pytest.mark.slow
def test_file_that_ends_its_worker_costs_no_other_file(tmp_path):
    assert _two_lists(tmp_path, {"a_bad.py": "ENDS", "m99_bad.py": "ENDS"}) == [
        "18 [('a_bad.py', 'worker_died'), ('m99_bad.py', 'worker_died')]"] * 2
