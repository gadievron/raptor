"""An interrupted audit goes on after RAPTOR, the target folder or the limit changed.

The real command runs with a local stand-in for the model. A changed target
file is still found by the hashes of the reviewed functions.
"""
import re
import shutil
import signal
import threading

import pytest

from core.audit.record import load_verified_audit_log
from core.audit.tests.test_interrupted_audit_continues import (  # noqa: F401 -- fixture
    REPO, _ended, _exit_code, _Model, _json, _start_command, _stop_during_a_call, audit, pytestmark as _real_audit)

pytestmark = _real_audit


def _versions(out):
    return [row for row in load_verified_audit_log(out) if row.get("action") == "audit_raptor_version"]


def _interrupted(setup, **kwargs):
    model, start, target, out = setup
    child, log = start(*_start_command(target, out), **kwargs)
    _stop_during_a_call(model, child, log, signal.SIGKILL)
    model.hold = False
    assert model.answered and _json(out / ".raptor-run.json")["status"] != "completed", log.read_text()[-4000:]
    return len(model.prompts)


@pytest.mark.fresh_process
def test_raptor_was_updated(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, _, out = audit
    installed = tmp_path / "raptor"
    shutil.copytree(REPO, installed, symlinks=True,
                    ignore=shutil.ignore_patterns(".git", "out", "tests", "__pycache__"))
    command = installed / "libexec" / "raptor-audit"
    asked = _interrupted(audit, script=command)
    first = _versions(out)
    assert len(first) == 1
    with (installed / "core" / "audit" / "context.py").open("a") as stream:
        stream.write("\n# A newer version.\n")

    def updated(*args):
        return start(*args, script=command)
    text = _ended(updated, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert "RAPTOR itself changed" in text
    assert model.first not in model.prompts[asked:]  # The finished review is kept.
    rows = _versions(out)
    assert len(rows) == 2 and rows[1]["segment"] > rows[0]["segment"]
    assert rows[0]["dependencies"]["policy"] != rows[1]["dependencies"]["policy"]


@pytest.mark.fresh_process
@pytest.mark.parametrize("changed", [False, True])
@pytest.mark.parametrize("replaced", [False, True])
def test_the_target_folder(audit, tmp_path, monkeypatch, replaced, changed):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    asked = _interrupted(audit)
    if replaced:
        shutil.copytree(target, tmp_path / "copy")
        target.rename(tmp_path / "old")
        (tmp_path / "copy").rename(target)
    if changed:
        number = model.first[-1]
        unit = target / "unit.py"
        lines = unit.read_text().replace(f'"/srv/{number}/" + name', f'"/tmp/{number}/" + name')
        unit.write_text("# One more line.\n" + lines if replaced else lines)
        text = _ended(start, 1, "target tree drifted", out, "--no-supervisor-bound")
        assert model.first in text and len(model.prompts) == asked
        _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound", "--allow-drift")
        assert model.first in model.prompts[asked:]  # Its old review is not used.
    else:
        text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
        assert model.first not in model.prompts[asked:]
        assert "RAPTOR itself changed" not in text and len(_versions(out)) == 1


@pytest.mark.fresh_process
def test_a_file_changed_before_its_first_review(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    later = target / "zz_later.py"
    later.write_text((target / "unit.py").read_text().replace("handle_", "later_"))
    texts: list[str] = []
    model.fields = lambda unit, text: texts.append(text) or {}
    _interrupted(audit)
    assert not any("zz_later.py:later_0" in text for text in texts)
    later.write_text("# One more line.\n" + later.read_text().replace("/srv/", "/tmp/"))
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert "made again: zz_later.py" in text
    assert any("## zz_later.py:later_0" in text and "/tmp/0/" in text for text in texts)
    assert not any("## zz_later.py" in text and "/srv/" in text for text in texts)


@pytest.mark.fresh_process
def test_a_limit_before_a_changed_function_is_reviewed(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    function = ("import subprocess\n\n\ndef {0}_fn(name):\n"
                "    return subprocess.check_output('cat /srv/{0}/' + name, shell=True)\n")
    (target / "unit.py").unlink()
    for name in "ab":
        (target / f"{name}.py").write_text(function.format(name))
    model.hold = False
    # An answer that cannot be used, so that no call keeps an amount reserved.
    model.fields = lambda unit, text: (
        {"status": "unknown", "body": None, "verdict": 7} if "## b.py:b_fn" in text else {})
    child, log = start(*_start_command(target, out))
    _exit_code(child, log)
    assert "Missing: model review of b.py:b_fn" in log.read_text(), log.read_text()[-4000:]
    (target / "a.py").write_text(function.format("a").replace("/srv/", "/tmp/"))
    (target / "b.py").unlink()
    asked = len(model.prompts)
    options = (out, "--no-supervisor-bound", "--allow-drift")
    _ended(start, 0, "Terminated: llm_budget_exceeded", *options, "--max-cost", "0.0001")
    assert len(model.prompts) == asked
    assert _json(out / ".raptor-run.json")["status"] == "interrupted"
    _ended(start, 0, "Terminated: complete", *options)  # The deleted file does not hold it up.
    assert len(model.prompts) > asked
    assert _json(out / ".raptor-run.json")["status"] == "completed"


@pytest.mark.fresh_process
def test_a_folder_that_is_away_for_one_resume(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    source = (target / "unit.py").read_text()
    (target / "unit.py").unlink()
    (target / "sub").mkdir()
    (target / "sub" / "b.py").write_text(source.replace("handle_", "b_"))
    (target / "a.py").write_text(source.replace("handle_", "a_"))
    model.hold, allowed = False, False
    texts: list[str] = []

    def answer(unit, text):
        texts.append(text)
        return {} if allowed else {"status": "unknown", "body": None, "verdict": 7}
    model.fields = answer
    child, log = start(*_start_command(target, out))
    _exit_code(child, log)
    assert _json(out / ".raptor-run.json")["status"] != "completed", log.read_text()[-4000:]
    options = (out, "--no-supervisor-bound")
    target.rename(tmp_path / "away")
    target.mkdir()
    _ended(start, 1, "mount it. Then resume again", *options)
    target.rmdir()
    (tmp_path / "away").rename(target)
    (target / "sub").rename(tmp_path / "sub")
    asked = len(texts)
    # Status 1 says that no review succeeded. The audit stays open.
    text = _ended(start, 1, "the audit goes on without them: sub/b.py", *options)
    assert not any("## sub/b.py" in text for text in texts[asked:])
    assert _json(out / ".raptor-run.json")["status"] != "completed"
    allowed = True
    (tmp_path / "sub").rename(target / "sub")
    text = _ended(start, 0, "Terminated: complete", *options)
    assert "These files are back: sub/b.py" in text
    assert any("## sub/b.py:b_0" in text for text in texts[asked:])


@pytest.mark.fresh_process
def test_a_limit_given_on_a_resume_is_for_that_resume_only(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, _, out = audit
    _interrupted(audit)
    settings = (out / "audit-run-config.json").read_bytes()
    model.hold = True
    child, log = start("resume", out, "--max-cost", "0", "--no-supervisor-bound")
    _stop_during_a_call(model, child, log, signal.SIGKILL)
    assert "cap removed for this segment" in log.read_text()
    assert (out / "audit-run-config.json").read_bytes() == settings
    model.hold = False
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert "original cap $5.00" in text


@pytest.mark.fresh_process
def test_a_saved_limit_that_is_no_number(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, _, out = audit
    asked = _interrupted(audit)
    settings = out / "audit-run-config.json"
    saved = settings.read_text()
    assert _json(settings)["max_cost_usd"] == 5 and saved.count('"review_passes": 1') == 1
    broken = re.sub(r'("max_cost_usd": )5(\.0)?', r"\1NaN", saved)
    assert broken != saved
    settings.write_text(broken.replace('"review_passes": 1', '"review_passes": NaN'))
    _ended(start, 1, "error", out, "--no-supervisor-bound")
    assert len(model.prompts) == asked
    settings.write_text(broken)
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert "not a valid amount: nan" in text and "original cap $5.00" in text
    assert model.first not in model.prompts[asked:]


@pytest.mark.fresh_process
def test_an_audit_that_this_version_cannot_check_has_a_way_on(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, _, out = audit
    asked = _interrupted(audit)
    log = out / ".audit-log.jsonl"
    complete = log.read_text()
    assert [row["workers"] for row in _versions(out)] == [1]  # As in _start_command.

    def rows():
        return {path: path.read_bytes() for path in out.iterdir()
                if path.is_file() and path.suffix == ".jsonl"}
    before = rows()
    key = tmp_path / "data" / "raptor" / "journal-mac.key"
    original = key.read_bytes()
    key.write_bytes(bytes(byte ^ 1 for byte in original))
    text = _ended(start, 1, "Put the original key file back", out, "--no-supervisor-bound")
    assert str(key) in text and "older RAPTOR" not in text and rows() == before
    key.write_bytes(original)

    older = "".join(line for line in complete.splitlines(keepends=True) if '"audit_raptor_version"' not in line)
    log.write_text(older)
    before = rows()
    text = _ended(start, 1, "no signed record of the RAPTOR version", out, "--no-supervisor-bound")
    assert "Nothing was changed" in text and f"  libexec/raptor-audit resume {out}" in text and rows() == before
    log.write_text(older + '{"cut')  # The older version could not read past this row.
    text = _ended(start, 1, "no signed record of the RAPTOR version", out, "--no-supervisor-bound")
    assert "Nothing was changed" not in text and rows() == before and len(model.prompts) == asked
    assert (out / ".audit-log.jsonl.cut-off").read_bytes() == b'{"cut\n'

    log.write_text(complete)  # The record of the version makes the difference.
    _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")


@pytest.mark.fresh_process
def test_another_address_of_the_same_model(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, _, out = audit
    asked = _interrupted(audit)
    other = _Model()
    other.hold = False
    threading.Thread(target=other.serve_forever, daemon=True).start()
    try:
        settings = tmp_path / "config" / "models.json"
        settings.write_text(settings.read_text().replace(f":{model.server_port}/", f":{other.server_port}/"))
        _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    finally:
        other.shutdown()
        other.server_close()
    assert len(model.prompts) == asked and other.prompts and model.first not in other.prompts
