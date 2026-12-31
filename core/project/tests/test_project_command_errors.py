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
        try:
            actual = cli.main()
        except SystemExit as exc:
            actual = exc.code
        assert actual == code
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
    assert run_project(*args.split(), code=1).splitlines() == [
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
    for args in (("help", "oops"), ("oops",)):
        error, hint = run_project(*args, code=2).splitlines()
        assert "Unknown subcommand: oops" in error
        assert hint == "Try: raptor project help"
    error, hint = run_project("status", "two words\n", code=1).splitlines()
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
        error, hint = run_project("notes", "alpha", "--file", name, code=1).splitlines()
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


@pytest.mark.parametrize("args", [
    "binary list", "ghidra list", "graph status", "ledger status", "threat-model",
    "status", "coverage", "provenance", "show run", "findings", "annotations",
    "annotations-diff a b", "report", "correlate", "clean", "merge",
])
def test_no_active_project(run_project, args, monkeypatch):
    monkeypatch.setattr(cli, "_get_active_project", lambda: None)
    assert "No project specified" in run_project(*args.split(), code=1)


def test_empty_displays_succeed(run_project):
    assert "No projects" in run_project("list")
    run_project("sessions")
    run_project("use")
    run_project("help", "list")


@pytest.fixture
def demo(run_project, tmp_path, monkeypatch):
    target = tmp_path / "source"
    target.mkdir()
    saved = project.ProjectManager().create("demo", str(target))
    monkeypatch.setattr(cli, "_get_active_project", lambda: "demo")
    return saved


@pytest.mark.parametrize("args", [
    "binary add", "binary remove", "binary add missing", "binary remove missing",
    "ghidra add", "ghidra remove", "ghidra add missing.gpr", "ghidra remove missing.gpr",
    "notes demo text --file missing", "notes absent --file missing",
    "show absent", "annotations --since wrong", "diff demo absent b", "diff demo a absent",
    "annotations-diff absent b", "annotations-diff a absent", "ledger show missing",
    "ledger build --max-archive-depth -1", "threat-model wrong demo",
    "threat-model export", "threat-model show --json", "adopt absent missing",
    "add demo source", "adopt demo source",
])
def test_unfulfilled_requests(run_project, demo, tmp_path, args):
    (demo.output_path / "a").mkdir()
    argv = [str(tmp_path / "source") if word == "source" else word for word in args.split()]
    run_project(*argv, code=1)


def test_run_arguments_must_be_directories(run_project, demo):
    (demo.output_path / "a").mkdir()
    (demo.output_path / "b").write_text("ordinary file")
    run_project("diff", "demo", "a", "b", code=1)
    run_project("annotations-diff", "b", "a", code=1)


def test_empty_project_queries(run_project, demo):
    for args in ("status", "coverage", "findings", "provenance", "annotations",
                 "ledger status", "graph status", "graph clear", "threat-model",
                 "binary list", "ghidra list", "merge", "clean"):
        run_project(*args.split())


def test_unavailable_target_and_unknown_artifact(run_project, demo, monkeypatch):
    from core.engagement import ledger

    monkeypatch.setattr(ledger, "load_ledger", lambda path: {"rows": []})
    run_project("ledger", "show", code=1)
    run_project("ledger", "show", "missing", code=1)
    run_project("create", "offline", "--target", "missing")
    run_project("ledger", "build", "offline", code=1)


def test_notes_too_large_and_delete_declined(run_project, demo, tmp_path, monkeypatch):
    (tmp_path / "big").write_bytes(b"x" * (1024 * 1024 + 1))
    run_project("notes", "demo", "--file", "big", code=1)
    run_project("notes", "demo", "--file", "", code=1)
    monkeypatch.setattr(cli, "_confirm", lambda prompt: False)
    run_project("delete", "demo", "--purge", code=1)
    assert project.ProjectManager().load("demo")


def test_failed_session_changes(run_project, demo, monkeypatch):
    from core.project import sessions

    monkeypatch.setattr(sessions, "resolve_session_pid", lambda: 10)
    monkeypatch.setattr(sessions, "bind_session", lambda *args, **kwargs: None)
    run_project("none", code=1)
    run_project("use", "demo", code=1)


def test_failed_graph_clear(run_project, demo, monkeypatch, tmp_path):
    from core import understand_graph

    monkeypatch.setattr(understand_graph, "graph_path_for_run", lambda path: tmp_path)
    monkeypatch.setattr(understand_graph, "remove_graph_db", lambda path: False)
    run_project("graph", "clear", code=1)


def test_model_input_and_output_errors(run_project, demo, monkeypatch, tmp_path):
    from core import threat_model

    bad = tmp_path / "invalid.json"
    bad.write_text("[]")
    run_project("threat-model", "init", "--from-context-map", str(bad), code=1)
    run_project("threat-model", "init")
    for args in ("add", "remove --field assets --value missing",
                 "add --field missing --value x", "diff"):
        run_project("threat-model", *args.split(), code=1)
    for action in ("diff", "report"):
        run_project("threat-model", action, "--context-map", str(bad), code=1)
    monkeypatch.setattr(cli, "_stream_threat_model_json", lambda *args: 1)
    run_project("threat-model", "show", "--json", code=1)

    def refuse(*args, **kwargs):
        raise RuntimeError("save refused")

    monkeypatch.setattr(threat_model, "save_model", refuse)
    run_project("threat-model", "add", "--field", "assets", "--value", "x", code=1)
    monkeypatch.setattr(threat_model, "_MAX_LIST_ENTRIES", 0)
    run_project("threat-model", "add", "--field", "assets", "--value", "x", code=1)
