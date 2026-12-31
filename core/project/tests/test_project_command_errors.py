"""Public project commands give short, copyable recovery instructions."""

import sys

import pytest

from core.project import cli, project
from core.testing.state_isolation import pin_user_state_dirs


@pytest.fixture
def run_project(tmp_path, monkeypatch, capsys):
    pin_user_state_dirs(monkeypatch, tmp_path)
    monkeypatch.setenv("RAPTOR_CALLER_DIR", str(tmp_path))
    for module in (cli, project):
        monkeypatch.setattr(module, "DEFAULT_OUTPUT_BASE", tmp_path / "output")

    def run(*args, code=0):
        monkeypatch.setattr(sys, "argv", ["raptor-project", *args])
        if code:
            with pytest.raises(SystemExit) as caught:
                cli.main()
            assert caught.value.code == code
        else:
            cli.main()
        captured = capsys.readouterr()
        assert "Traceback" not in captured.err + captured.out
        return captured.err or captured.out

    return run


@pytest.mark.parametrize("command", [
    "create", "binary", "ghidra", "graph", "ledger", "untrust", "get", "unset",
    "show", "delete", "rename", "notes", "add", "adopt", "remove", "diff",
    "annotations-diff", "export", "import",
])
def test_missing_arguments(run_project, command):
    error, suggestion = run_project(command, code=2).splitlines()
    assert "required" in error
    hint = "create my-project --target ." if command == "create" else f"help {command}"
    assert suggestion == f"Try: raptor project {hint}"


@pytest.mark.parametrize("args", [
    "status absent", "use absent", "delete absent", "notes absent", "export absent out",
    "coverage absent", "provenance absent", "show run absent", "findings absent",
    "annotations absent", "clean absent", "merge absent", "correlate absent",
    "diff absent a b", "annotations-diff a b --name absent", "report absent",
    "binary list absent", "ghidra list absent", "ledger status absent",
    "graph status absent", "threat-model show absent",
])
def test_missing_projects(run_project, args):
    assert run_project(*args.split()).splitlines() == [
        "Project 'absent' not found.", "Try: raptor project list",
    ]


@pytest.mark.parametrize("args", ["trust config", "untrust config", "set notes text", "unset notes", "get notes"])
def test_missing_named_settings_project(run_project, args):
    assert run_project(*args.split(), "absent", code=1).splitlines() == [
        "Project 'absent' not found.", "Try: raptor project list",
    ]


def test_invalid_input_and_unknown_topics(run_project):
    for command in ("list", "none", "sessions", "use"):
        error, hint = run_project(command, "--bad", code=2).splitlines()
        assert "unrecognized arguments" in error
        assert hint == f"Try: raptor project help {command}"
    for args, code in [(("help", "oops"), 0), (("oops",), 2)]:
        error, hint = run_project(*args, code=code).splitlines()
        assert "Unknown subcommand: oops" in error
        assert hint == "Try: raptor project help"
    error, hint = run_project("status", "two words\n").splitlines()
    assert "invalid characters" in error
    assert hint == "Try: raptor project list"


def test_existing_names_and_unavailable_target(run_project, tmp_path):
    target = tmp_path / "source folder"
    target.mkdir()
    for name in ("alpha", "beta"):
        assert "Created project" in run_project("create", name, "--target", str(target))
    for args in (("rename", "beta", "alpha"), ("create", "alpha", "--target", str(target))):
        error, hint = run_project(*args, code=1).splitlines()
        assert "already exists" in error
        assert hint == "Try: raptor project list"
    warning, hint = run_project("create", "offline", "--target", "missing").splitlines()
    assert "missing or unreadable" in warning
    assert hint == "Try: raptor project status offline"
    assert project.ProjectManager().load("offline").target == str(tmp_path / "missing")


def test_file_errors_and_notes_preservation(run_project, tmp_path):
    manager = project.ProjectManager()
    manager.create("alpha", str(tmp_path))
    notes = tmp_path / "notes file"
    notes.write_text("original", encoding="utf-8")
    assert "Notes updated" in run_project("notes", "alpha", "--file", notes.name)
    (tmp_path / "link").symlink_to(notes)
    for name, why in [("missing", "File not found"), (".", "regular notes file"), ("link", "symlink")]:
        error, hint = run_project("notes", "alpha", "--file", name).splitlines()
        assert why in error
        assert hint == "Try: raptor project help notes"
    notes.write_bytes(bytes([255]))
    for args, why in [
        (("notes", "alpha", "--file", notes.name), "UTF-8"),
        (("import", str(tmp_path / "absent.zip")), "not found"),
        (("add", "alpha", str(notes)), "Not a directory"),
        (("clean", "alpha", "--keep", "-1"), "keep must be"),
    ]:
        error, hint = run_project(*args, code=1).splitlines()
        assert why in error
        assert hint == f"Try: raptor project help {args[0]}"
    assert manager.load("alpha").notes == "original"


def test_status_hint_escapes_saved_name(run_project, monkeypatch, tmp_path):
    from types import SimpleNamespace
    from core.project import sessions

    saved = SimpleNamespace(name="alpha\nbeta", output_dir=tmp_path)
    monkeypatch.setattr(project.ProjectManager, "create", lambda *args, **kwargs: saved)
    monkeypatch.setattr(project.ProjectManager, "set_active", lambda *args: None)
    monkeypatch.setattr(sessions, "resolve_session_pid", lambda: None)

    _, hint = run_project("create", "alpha", "--target", "missing").splitlines()
    assert hint == r"Try: raptor project status alpha\x0abeta"
