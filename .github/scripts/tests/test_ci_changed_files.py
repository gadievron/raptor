"""Shared workflow producer: metadata-only API controls, no network calls."""
import sys
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "ci_changed_files.py"
_original_sys_path = sys.path
try:
    sys.path = [str(Path(__file__).resolve().parents[1]), *_original_sys_path]
    import ci_changed_files as producer

    _expected_tool = (Path(__file__).resolve().parents[1] / "ci_changed_files.py").resolve()
    if producer.__file__ is None or Path(producer.__file__).resolve() != _expected_tool:
        raise ImportError("ci_changed_files resolved outside the repository")
    if (producer.__spec__ is None or producer.__spec__.origin is None
            or Path(producer.__spec__.origin).resolve() != _expected_tool):
        raise ImportError("ci_changed_files has a foreign import origin")
finally:
    sys.path = _original_sys_path
assert Path(producer.__file__).resolve() == SCRIPT


def context(event="push", **values):
    env = dict(EVENT=event, REPO="owner/repo", BEFORE="a" * 40,
               AFTER="b" * 40, PR_NUMBER="42", VERIFIED_COMPARE="")
    env.update(values)
    return env


def entries(size, rename=False):
    return [dict(filename=f"core/owned/file_{i}.py",
                 **({"previous_filename": f"core/owned/old_{i}.py"} if rename else {}))
            for i in range(size)]


def test_pr_pages_preserve_names_and_use_read_only_projection(monkeypatch):
    calls = []
    pages = [entries(2, True), [{"filename": "core/owned/space #é.py"}]]

    def gh(*args):
        calls.append(args)
        return "\n".join(json.dumps(page) for page in pages)

    monkeypatch.setattr(producer, "_gh", gh)
    assert producer.changed_files(context("pull_request")) == [
        "core/owned/file_0.py", "core/owned/old_0.py",
        "core/owned/file_1.py", "core/owned/old_1.py", "core/owned/space #é.py",
    ]
    assert calls == [("api", "--paginate", "repos/owner/repo/pulls/42/files?per_page=100", "--jq",
                      "[(. // [])[]? | {filename, previous_filename}]")]


@pytest.mark.parametrize("event,limit", [("push", 300), ("pull_request", 3000)])
@pytest.mark.parametrize("at_cap", [False, True])
def test_caps_count_entries_not_rename_names(monkeypatch, event, limit, at_cap):
    rows = entries(limit if at_cap else limit - 1, True)
    payload = {"files": rows} if event == "push" else rows
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps(payload))
    result = producer.changed_files(context(event))
    if at_cap:
        assert result is None
    else:
        assert len(result) == 2 * (limit - 1)


def test_compare_pages_never_escape_cap(monkeypatch):
    monkeypatch.setattr(producer, "_gh", lambda *args: '\n'.join(
        json.dumps({"files": entries(n)}) for n in (200, 100)))
    assert producer.changed_files(context()) is None


@pytest.mark.parametrize("name", ["core/a\nb.py", "core/a\rb.py", "core/a\0b.py", " core/a.py", "core/a.py "])
def test_unrepresentable_name_discards_whole_list(monkeypatch, name):
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps({"files": [
        {"filename": "core/owned/first.py"}, {"filename": name},
    ]}))
    assert producer.changed_files(context()) is None


@pytest.mark.parametrize("payload", [[], None, {"files": "wrong"}, {"files": [None]},
    {"files": [{"previous_filename": "old.py"}]}, {"files": [{"filename": "ok.py", "previous_filename": 1}]}])
def test_invalid_metadata_never_publishes_a_prefix(monkeypatch, payload):
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps(payload))
    assert producer.changed_files(context()) is None


def test_missing_files_object_keeps_existing_empty_list_fallback(monkeypatch):
    monkeypatch.setattr(producer, "_gh", lambda *args: '{"message":"owned unavailable metadata"}')
    assert producer.changed_files(context()) == []


@pytest.mark.parametrize("event,base", [("schedule", "a" * 40), ("workflow_dispatch", "a" * 40),
    ("merge_group", "a" * 40), ("push", ""), ("push", "0" * 40)])
def test_unknown_scope_does_not_fetch(monkeypatch, event, base):
    monkeypatch.setattr(producer, "_gh", lambda *args: pytest.fail("unexpected API call"))
    env = context(event)
    env["BEFORE"] = base
    assert producer.changed_files(env) is None


@pytest.mark.parametrize("size", [2, 300])
def test_verified_comparison_is_reused_without_fetch(tmp_path, monkeypatch, size):
    path = tmp_path / "verified.json"
    path.write_text(json.dumps({"files": entries(size, True)}))
    env = context()
    env["VERIFIED_COMPARE"] = str(path)
    monkeypatch.setattr(producer, "_gh", lambda *args: pytest.fail("verified response fetched again"))
    result = producer.changed_files(env)
    if size == 300:
        assert result is None
    else:
        assert len(result) == 4


@pytest.fixture
def cli(tmp_path, monkeypatch):
    output = tmp_path / "outputs"
    output.write_text("")
    target = tmp_path / "changed.txt"
    target.write_text("owned stale list")
    for key, value in context().items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    return target, output


def test_cli_success_keeps_names_and_escapes_diagnostic_controls(cli, monkeypatch, capsys):
    target, output = cli
    name = "core/owned/\x1b[31mfile.py"
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps({"files": [{"filename": name}]}))
    assert producer.main(["--out", str(target)]) == 0
    assert target.read_text() == name + "\n"
    assert output.read_text() == f"list={target}\n"
    assert "\x1b" not in capsys.readouterr().out


def test_cli_cap_removes_stale_list_without_publishing(cli, monkeypatch):
    target, output = cli
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps({"files": entries(300)}))
    assert producer.main(["--out", str(target)]) == 0
    assert not target.exists() and output.read_text() == ""


@pytest.mark.parametrize("kind", ["transport", "parse", "missing-verified"])
def test_cli_failures_remain_failures_without_scoped_output(cli, monkeypatch, kind):
    target, output = cli
    if kind == "missing-verified":
        monkeypatch.setenv("VERIFIED_COMPARE", str(target.parent / "absent.json"))
        monkeypatch.setattr(producer, "_gh", lambda *args: pytest.fail("unexpected retry"))
    elif kind == "parse":
        monkeypatch.setattr(producer, "_gh", lambda *args: "{broken")
    else:
        def stop(*args):
            raise subprocess.CalledProcessError(23, ["owned-gh"])
        monkeypatch.setattr(producer, "_gh", stop)
    assert producer.main(["--out", str(target)]) == (23 if kind == "transport" else 1)
    assert not target.exists() and output.read_text() == ""


@pytest.mark.parametrize("error", [KeyboardInterrupt("owned stop"), SystemExit(17)])
def test_protected_api_stops_propagate_unchanged(cli, monkeypatch, error):
    target, output = cli
    def stop(*args):
        raise error
    monkeypatch.setattr(producer, "_gh", stop)
    with pytest.raises(type(error)) as caught:
        producer.main(["--out", str(target)])
    assert caught.value is error
    assert not target.exists() and output.read_text() == ""


@pytest.mark.parametrize("failure", [False, True])
def test_diagnostic_io_failure_does_not_change_scope_or_primary_status(cli, monkeypatch, failure):
    target, output = cli
    def gh(*args):
        if failure:
            raise subprocess.CalledProcessError(23, ["owned-gh"])
        return json.dumps({"files": entries(1)})
    monkeypatch.setattr(producer, "_gh", gh)
    with patch("builtins.print", side_effect=OSError("owned diagnostic sink refusal")):
        assert producer.main(["--out", str(target)]) == (23 if failure else 0)
    assert target.exists() is (not failure)
    assert ("list=" in output.read_text()) is (not failure)
