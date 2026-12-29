"""The refusals in core.security.operator_folders."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.security import operator_folders as rules
from core.security.operator_folders import FolderRefused, authorize


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A planted home beside, not above, the folders under test."""
    for name in (*rules._LOCATION_VARIABLES,
                 *(variable for variable, _names in rules._BASE_VARIABLES)):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "users" / "me"
    (home / "project" / "src").mkdir(parents=True)
    (home / ".claude").mkdir()
    (home / ".claude" / "login").write_text("dummy")
    (home / "project" / "input").write_text("data")
    monkeypatch.setenv("HOME", str(home))
    # These tests are about refusals that no permission can lift.
    monkeypatch.setattr(rules, "_require_permission", lambda _opened, _use: None)
    return home


@pytest.fixture
def session(home, monkeypatch):
    """The permission rules, with the start folders of the session given."""
    monkeypatch.setattr(rules, "_require_permission", _REQUIRE_PERMISSION)
    monkeypatch.setattr(rules, "in_agent_session", lambda: True)
    started: dict[str, str] = {}
    monkeypatch.setattr(rules, "_start_values", lambda: started)
    return started


_REQUIRE_PERMISSION = rules._require_permission
_START_VALUES = rules._start_values
FOLDER, OUTPUT = rules._START_VARIABLES


def _started(started, folder, name=FOLDER):
    """Give *folder* as the launcher does."""
    info = os.stat(folder)
    started[name] = f"{info.st_dev}:{info.st_ino}:{os.path.realpath(folder)}"


def _read_only(_fd):
    return SimpleNamespace(f_flag=os.ST_RDONLY)


def _refused(path, use, match):
    with pytest.raises(FolderRefused, match=match):
        authorize(path, use).close()


def _accepted(path, use):
    opened = authorize(path, use)
    try:
        info = os.fstat(opened.fd)
        assert opened.identity == (info.st_dev, info.st_ino)
        assert opened.path == os.path.realpath(path)
    finally:
        opened.close()


FOLDER_USES = ("output folder", "working folder", "program folder")


@pytest.mark.parametrize("use", FOLDER_USES)
def test_home_and_its_ancestors_are_refused(home, use):
    for folder in (home, home.parent, home.parent.parent, Path("/")):
        _refused(folder, use, "home folder or a folder above it")


@pytest.mark.parametrize("use", FOLDER_USES)
def test_a_project_inside_the_home_is_accepted(home, use):
    _accepted(home / "project", use)
    _accepted(home / "project" / "src", use)


@pytest.mark.parametrize("name", rules._HOME_LOCATIONS)
def test_every_known_location_and_its_container_is_refused(home, name):
    location = home / name
    location.mkdir(parents=True, exist_ok=True)
    (location / "below").mkdir()
    _refused(location, "working folder", "inside")
    _refused(location / "below", "output folder", "inside")
    if location.parent != home:
        _refused(location.parent, "output folder", "contains|inside")


def test_a_location_that_does_not_exist_yet_is_refused(home):
    _refused(home / ".aws", "output folder", "inside")
    assert not (home / ".aws").exists()
    (home / ".local" / "share").mkdir(parents=True)
    _refused(home / ".local" / "share", "output folder", "contains")


def test_a_linked_location_is_refused_where_it_really_is(home, tmp_path):
    real = tmp_path / "disk" / "keys"
    real.mkdir(parents=True)
    (home / ".ssh").symlink_to(real)
    _refused(real, "working folder", "inside")
    _refused(real.parent, "output folder", "contains")


@pytest.mark.parametrize("variable", rules._LOCATION_VARIABLES)
def test_a_moved_location_is_refused(home, tmp_path, monkeypatch, variable):
    moved = tmp_path / "moved" / "place"
    moved.mkdir(parents=True)
    _accepted(moved, "output folder")
    monkeypatch.setenv(variable, str(moved))
    _refused(moved, "output folder", "inside")
    _refused(moved.parent, "working folder", "contains")


@pytest.mark.parametrize("variable", ["XDG_DATA_HOME", "XDG_CONFIG_HOME"])
def test_a_moved_base_folder_is_refused(home, tmp_path, monkeypatch, variable):
    base = tmp_path / "base"
    (base / "raptor").mkdir(parents=True)
    monkeypatch.setenv(variable, str(base))
    _refused(base / "raptor", "working folder", "inside")
    _refused(base, "output folder", "contains|inside")


def test_the_account_home_is_protected_when_the_variable_differs(
        home, tmp_path, monkeypatch):
    import pwd
    other = tmp_path / "account"
    other.mkdir()
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(other)))
    _refused(other, "working folder", "home folder")
    _refused(home, "working folder", "home folder")


def test_identity_counts_when_the_name_differs(home, monkeypatch):
    # A bind mount gives a protected folder a second name; the walk then
    # reports a chain that holds the protected folder's identity.
    info = os.stat(home / ".claude")
    chain = ((1, 1), (info.st_dev, info.st_ino), (1, 2))
    with pytest.raises(FolderRefused, match="inside"):
        rules.judge_folder("/elsewhere/below", chain)
    with pytest.raises(FolderRefused, match="home folder"):
        info = os.stat(home)
        rules.judge_folder("/elsewhere", ((1, 1), (info.st_dev, info.st_ino)))


def test_a_protected_folder_mounted_inside_is_refused(home, monkeypatch):
    monkeypatch.setattr(rules, "_mounts_below",
                        lambda _path: [str(home / ".claude")])
    _refused(home / "project", "working folder", "mounted inside")


def test_a_link_to_a_folder_is_judged_by_its_destination(home):
    link = home / "project" / "link"
    link.symlink_to(home / ".claude")
    _refused(link, "output folder", "inside")
    fine = home / "project" / "fine"
    fine.symlink_to(home / "project" / "src")
    _accepted(fine, "output folder")


def test_a_link_planted_after_resolution_is_not_followed(home, monkeypatch):
    victim = home / "project" / "src"
    resolved = os.path.realpath(victim)
    victim.rmdir()
    victim.symlink_to(home / ".claude")
    monkeypatch.setattr(rules.os.path, "realpath", lambda _path: resolved)
    with pytest.raises(OSError):
        rules._open_folder(resolved)


def test_output_folder_is_created_only_where_allowed(home):
    _accepted(home / "project" / "new", "output folder")
    _refused(home / ".claude" / "new", "output folder", "inside")
    assert not (home / ".claude" / "new").exists()
    _refused(home / "project" / "a" / "b", "output folder", "cannot open")
    _refused(home / "project" / "absent", "working folder", "cannot open")


def test_the_installation_is_not_writable_except_its_output(
        home, tmp_path, monkeypatch):
    install = tmp_path / "opt" / "raptor"
    (install / "core").mkdir(parents=True)
    monkeypatch.setattr(rules, "_INSTALLATION", install)
    for folder in (install, install / "core", install.parent, install / "new"):
        _refused(folder, "output folder", "installation")
    assert not (install / "new").exists()
    _accepted(install, "working folder")
    _accepted(install / "out", "output folder")
    _accepted(install / "out" / "run", "output folder")
    _accepted(install.parent / "beside", "output folder")


def test_input_file_is_opened_as_checked(home):
    opened = authorize(home / "project" / "input", "input file")
    # Exchanged after the check: the handle still holds the checked file.
    (home / "project" / "input").unlink()
    (home / "project" / "input").symlink_to(home / ".claude" / "login")
    with os.fdopen(opened.fd, "rb") as stream:
        assert stream.read() == b"data"


def test_input_file_links_are_refused(home):
    project = home / "project"
    (project / "soft").symlink_to(home / ".claude" / "login")
    _refused(project / "soft", "input file", "it is a link")
    os.link(home / ".claude" / "login", project / "hard")
    _refused(project / "hard", "input file", "more than one name")


def test_input_file_kinds_and_places(home, monkeypatch):
    project = home / "project"
    os.mkfifo(project / "pipe")
    _refused(project / "pipe", "input file", "not a regular file")
    _refused(project / "src", "input file", "not a regular file")
    _refused(project / "none", "input file", "cannot open")
    _refused(home / ".claude" / "login", "input file", "inside")
    (home / "secret").write_text("dummy")
    _refused(home / "secret", "input file", "home folder")
    monkeypatch.setenv("NETRC", str(project / "input"))
    _refused(project / "input", "input file", "contains|inside")


@pytest.mark.parametrize("path", ["", "a\nb", "a\0b", "a\rb"])
def test_unusable_paths_are_refused(home, path):
    _refused(path, "output folder", "empty or contains control bytes")


linux_only = pytest.mark.skipif(
    sys.platform != "linux", reason="procfs and its mount table are Linux-only")


@linux_only
def test_kernel_files_are_not_input(home):
    paths = ["/proc/self/environ", f"/proc/{os.getppid()}/environ",
             "/proc/self/root/proc/self/environ", "/proc/cpuinfo"]
    paths += [str(path) for path in Path("/sys/kernel").glob("*") if path.is_file()][:3]
    for path in paths:
        _refused(path, "input file", "does not hold ordinary files")


@linux_only
@pytest.mark.parametrize("use", [*FOLDER_USES, "tool folder"])
def test_kernel_folders_are_refused(home, use):
    for folder in ("/proc", f"/proc/{os.getppid()}", "/sys/kernel"):
        _refused(folder, use, "does not hold ordinary files")


@linux_only
def test_an_unlisted_file_system_is_refused(home, monkeypatch):
    monkeypatch.setattr(rules, "_mount_table", list)
    _refused(home / "project", "working folder", "'unknown' file system")
    _refused(home / "project" / "input", "input file", "'unknown' file system")


def test_an_uncheckable_location_refuses(home, monkeypatch):
    def denied(_path):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(rules.os, "stat", denied)
    with pytest.raises(FolderRefused, match="cannot be checked"):
        rules._existing_identity("/anything")


@pytest.mark.linux_native
def test_mount_table_names_are_decoded(monkeypatch, tmp_path):
    table = tmp_path / "table"
    table.write_bytes(b"1 2 0:1 / /work/a\\040b rw shared:1 - ext4 x x\n"
                      b"1 2 0:1 / /work rw - ext4 x x\n"
                      b"1 2 0:1 / /workshop rw - ext4 x x\n")
    real_open = open
    monkeypatch.setattr("builtins.open", lambda *_a: real_open(table, "rb"))
    assert rules._mounts_below("/work") == ["/work/a b"]


# --- permission -----------------------------------------------------------

NOT_ALLOWED = "not a folder this session may use"


def test_a_session_may_use_only_what_the_operator_gave_it(home, session):
    project = home / "project"
    for use in FOLDER_USES:
        _refused(project, use, NOT_ALLOWED)
    _refused(project / "input", "input file", NOT_ALLOWED)
    _refused(project / "new", "output folder", NOT_ALLOWED)
    assert not (project / "new").exists()
    _started(session, project, FOLDER)
    for use in FOLDER_USES:
        _accepted(project, use)
        _accepted(project / "src", use)
    _accepted(project / "input", "input file")
    _accepted(project / "new", "output folder")
    other = home / "other"
    other.mkdir()
    _refused(other, "output folder", NOT_ALLOWED)


def test_a_link_out_of_the_permitted_folder_is_refused(home, session):
    _started(session, home / "project", FOLDER)
    (home / "other").mkdir()
    (home / "project" / "link").symlink_to(home / "other")
    _refused(home / "project" / "link", "output folder", NOT_ALLOWED)
    _refused(home / "project" / "link" / "new", "output folder", NOT_ALLOWED)
    assert not (home / "other" / "new").exists()


def test_a_moved_output_folder_is_permitted_by_the_record_only(
        home, session, monkeypatch):
    moved = home / "project" / "src"
    monkeypatch.setenv("RAPTOR_OUT_DIR", str(moved))
    _refused(moved, "output folder", NOT_ALLOWED)
    _started(session, moved, OUTPUT)
    _accepted(moved / "run", "output folder")


def test_the_checkout_is_readable_and_its_output_writable(
        home, session, tmp_path, monkeypatch):
    install = tmp_path / "raptor"
    (install / "core").mkdir(parents=True)
    monkeypatch.setattr(rules, "_INSTALLATION", install)
    _accepted(install, "working folder")
    _accepted(install / "core", "program folder")
    _accepted(install / "out", "output folder")
    _accepted(install / "out" / "run", "output folder")


def test_a_home_as_start_folder_permits_nothing(home, session):
    _started(session, home, FOLDER)
    _refused(home, "output folder", "home folder")
    _refused(home / "project", "output folder", NOT_ALLOWED)


def test_outside_a_session_the_started_folder_is_permitted(
        home, session, monkeypatch):
    monkeypatch.setattr(rules, "in_agent_session", lambda: False)
    monkeypatch.delenv("RAPTOR_OUT_DIR", raising=False)
    monkeypatch.chdir(home / "project")
    _accepted(home / "project" / "src", "output folder")
    (home / "other").mkdir()
    _refused(home / "other", "output folder", NOT_ALLOWED)
    monkeypatch.setenv("RAPTOR_OUT_DIR", str(home / "other"))
    _accepted(home / "other", "output folder")


@pytest.mark.linux_native
def test_another_file_system_needs_its_own_permission(home, session, monkeypatch):
    project = home / "project"
    _started(session, project, FOLDER)
    opened = authorize(project / "src", "working folder")
    opened.close()
    elsewhere = rules.Opened(-1, opened.path, (*opened.chain[:-1], (999, 1)))
    with pytest.raises(FolderRefused, match=NOT_ALLOWED):
        rules._require_permission(elsewhere, "working folder")
    monkeypatch.setattr(rules, "_mounts_below", lambda _path: ["/proc"])
    _refused(project, "working folder", "another file system")
    # An empty folder that nobody can write shows nothing.
    empty = home / "empty"
    empty.mkdir()
    monkeypatch.setattr(rules, "_mounts_below", lambda _path: [str(empty)])
    monkeypatch.setattr(rules, "_existing_identity", lambda path, real=(
        rules._existing_identity): (999, 1) if path == str(empty) else real(path))
    _refused(project, "working folder", "another file system")
    monkeypatch.setattr(os, "fstatvfs", _read_only)
    authorize(project, "working folder").close()
    (empty / "file").touch()
    _refused(project, "working folder", "another file system")
    # The same for a file.
    empty = empty / "file"
    authorize(project, "working folder").close()
    empty.write_text("x")
    _refused(project, "working folder", "another file system")
    empty = Path("/proc/self/status")
    assert not os.stat(empty).st_size
    _refused(project, "working folder", "another file system")


@pytest.mark.linux_native
def test_only_an_ordinary_file_is_opened_to_see_whether_it_is_blank(tmp_path, monkeypatch):
    pipe, empty = tmp_path / "pipe", tmp_path / "empty"
    os.mkfifo(pipe)
    empty.touch()
    link = tmp_path / "link"
    link.symlink_to(empty)
    monkeypatch.setattr(os, "fstatvfs", _read_only)
    real, reading = os.open, []

    def watched(path, flags, *rest, **options):
        if not flags & os.O_PATH:
            reading.append(path)
        return real(path, flags, *rest, **options)

    monkeypatch.setattr(os, "open", watched)
    for other in (pipe, link, "/dev/null", "/proc/self/status", "/proc/self/task"):
        assert not rules._is_blank(str(other))
    assert not reading
    assert rules._is_blank(str(empty))


def test_a_front_end_that_cannot_be_examined_is_explained(home, session, monkeypatch):
    def unreadable():
        raise PermissionError("a parent process is hidden")
    monkeypatch.setattr(rules, "_start_values", _START_VALUES)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(rules, "_front_ends", unreadable)
    _refused(home / "project", "output folder",
             "cannot be examined.*only RAPTOR's own output folder .*/out' can be used"
             ".*start RAPTOR without RAPTOR_OUT_DIR")


def test_a_program_from_the_path_needs_no_permission(home, session):
    _accepted(home / "project", "tool folder")
    _refused(home / ".claude", "tool folder", "inside")


# --- a permitted folder that is exchanged afterwards -------------------------

@pytest.fixture
def workspace(home, tmp_path, monkeypatch):
    """An installation whose out/ holds a target, beside private projects."""
    install = tmp_path / "raptor"
    (install / "out" / "clones" / "target").mkdir(parents=True)
    monkeypatch.setattr(rules, "_INSTALLATION", install)
    (home / "sibling").mkdir()
    (home / "sibling" / "private").write_text("private")
    return install / "out" / "clones" / "target"


@pytest.mark.parametrize("name", [FOLDER, OUTPUT])
def test_a_link_put_in_place_of_a_launch_folder_permits_nothing(
        home, session, workspace, name):
    """Write to the folder above, exchange the target, use what it leads to."""
    sibling = home / "sibling"
    _started(session, workspace, name)
    _accepted(workspace, "output folder")
    _accepted(workspace.parent, "output folder")  # Step 1: writable, in out/.
    workspace.rename(workspace.with_name("aside"))  # Step 2.
    workspace.symlink_to(sibling)
    for path in (workspace, sibling):  # Steps 3 and 4: write and read it.
        for use in ("output folder", "working folder", "program folder"):
            _refused(path, use, "was replaced after RAPTOR was started")
        _refused(path / "private", "input file", "start RAPTOR again")
    assert rules.permitted_folders() == []


@pytest.mark.parametrize("name", [FOLDER, OUTPUT])
@pytest.mark.parametrize("how", ["folder", "above"])
def test_other_exchanges_of_a_launch_folder(home, session, name, how):
    folder = home / "project" / "src"
    _started(session, folder, name)
    if how == "folder":
        folder.rename(folder.with_name("aside"))
        folder.mkdir()
    else:  # A link further up, and the folder's own name below it.
        (home / "work" / folder.name).mkdir(parents=True)
        folder.parent.rename(home / "aside")
        (home / "project").symlink_to(home / "work")
    _refused(folder, "output folder", "was replaced")
    assert rules.permitted_folders() == []


def test_a_start_value_without_an_identity_permits_nothing(home, session):
    project = home / "project"
    for value in (str(project), "", "1", f"x:y:{project}", f"1:{project}",
                  f"-1:-1:{project}", "1:2:relative"):
        session[FOLDER] = value
        _refused(project, "working folder", "start RAPTOR again")
        assert rules.permitted_folders() == []


def test_an_exchange_during_the_command_permits_nothing(home, session, monkeypatch):
    """The link appears between opening the request and looking up permission."""
    project, sibling = home / "project", home / "sibling"
    sibling.mkdir()
    _started(session, project)
    real = rules._require_permission

    def exchange(opened, use):
        if not project.is_symlink():
            project.rename(home / "aside")
            project.symlink_to(sibling)
        real(opened, use)

    monkeypatch.setattr(rules, "_require_permission", exchange)
    _refused(sibling, "output folder", NOT_ALLOWED)


def test_what_leads_to_raptors_output_may_not_be_written(
        home, session, tmp_path, monkeypatch):
    install, disk = tmp_path / "raptor", home / "disk"
    install.mkdir()
    (disk / "links").mkdir(parents=True)
    (disk / "real" / "out").mkdir(parents=True)
    (install / "out").symlink_to(disk / "links" / "out")
    (disk / "links" / "out").symlink_to("../real/out")
    monkeypatch.setattr(rules, "_INSTALLATION", install)
    _started(session, disk)
    for folder in (disk, disk / "links", disk / "real"):
        _refused(folder, "output folder", "holds RAPTOR's output folder")
        _accepted(folder, "working folder")
    _accepted(disk / "real" / "out", "output folder")
    _accepted(disk / "real" / "out" / "run", "output folder")
    _accepted(disk / "elsewhere", "output folder")


# --- who started this process ----------------------------------------------

@pytest.fixture
def ancestry(monkeypatch):
    for name in rules._SESSION_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    names = {os.getpid(): ("python3", 50), 50: ("bash", 40), 40: ("tmux", 1),
             1: ("systemd", 0)}
    monkeypatch.setattr(rules, "_process_above", lambda pid: names[pid])
    return names


def test_a_plain_shell_is_not_a_session(ancestry):
    assert rules.in_agent_session() is False


@pytest.mark.parametrize("name", rules._SESSION_VARIABLES)
def test_each_variable_marks_a_session(ancestry, monkeypatch, name):
    monkeypatch.setenv(name, "1")
    assert rules.in_agent_session() is True


@pytest.mark.parametrize("name", ["claude", "codex", "codex-linux-sandbox", "bwrap"])
def test_a_front_end_above_marks_a_session(ancestry, name):
    ancestry[40] = (name, 1)
    assert rules.in_agent_session() is True


def test_an_unreadable_parent_counts_as_a_session(ancestry):
    del ancestry[40]
    assert rules.in_agent_session() is True


def test_process_table_is_read_for_real():
    name, parent = rules._process_above(os.getpid())
    assert name
    assert parent == os.getppid()


def test_another_system_refuses_with_a_reason(home, session, monkeypatch):
    monkeypatch.setattr(rules, "_start_values", _START_VALUES)
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(FolderRefused, match="cannot tell for certain"):
        rules._operator_sources()
    assert rules.permitted_folders() == []


# --- what the launcher gives the front end -----------------------------------

def _value(folder):
    info = os.stat(folder)
    with open("/proc/self/stat", encoding="utf-8") as stream:
        started = stream.read().rpartition(")")[2].split()[19]
    return f"{os.getpid()}:{started}:{info.st_dev}:{info.st_ino}:{folder}"


@pytest.mark.skipif(sys.platform != "linux", reason="reads the process table")
def test_start_values(home, monkeypatch, capsys):
    project = home / "project"
    monkeypatch.delenv("RAPTOR_OUT_DIR", raising=False)
    assert rules._main(["--start-values", str(os.getpid()), str(project)]) == 0
    assert capsys.readouterr().out == f"{_value(project)}\n\n"
    monkeypatch.setenv("RAPTOR_OUT_DIR", str(project / "later"))
    rules._main(["--start-values", str(os.getpid()), str(home)])  # Made, to have an identity.
    assert capsys.readouterr().out == f"\n{_value(project / 'later')}\n"
    linked = home / "linked"
    linked.symlink_to(project)
    assert rules._start_value(str(os.getpid()), str(linked)) == _value(project)
    odd = project / "a\u2028project=x"
    odd.mkdir()
    for folder in ("", "relative", str(home), str(home / ".claude"), str(odd),
                   str(home / "absent")):
        assert rules._start_value(str(os.getpid()), folder) == ""


@pytest.mark.skipif(sys.platform != "linux", reason="reads the process table")
def test_the_launcher_is_told_how_to_name_its_process(home, monkeypatch, capsys):
    project = home / "project"
    monkeypatch.delenv("RAPTOR_OUT_DIR", raising=False)
    named = ":".join(_value(project).split(":")[:2])
    for folder, value in ((project, _value(project)), (home, "")):
        assert rules._main(["--start-values", str(os.getpid()), str(folder), "--process"]) == 0
        assert capsys.readouterr().out == f"{value}\n\n{named}:\n"


@pytest.fixture
def paths(monkeypatch):
    """The PATH given to the front end, that RAPTOR was started with, and that of the command."""
    monkeypatch.setattr(rules, "in_agent_session", lambda: True)
    monkeypatch.setattr(rules, "sys", SimpleNamespace(platform="linux"))

    def found(given, recorded, own, *, process=b"7:8:"):
        outer = {b"PATH": given.encode()} | ({} if recorded is None else {b"_RAPTOR_START_PATH": recorded.encode()})
        inner = {b"PATH": b"/inner", b"_RAPTOR_START_PATH": b"9:9:/inner"}
        monkeypatch.setattr(rules, "_front_ends", lambda: [(b"9:9:", inner), (process, outer)])
        monkeypatch.setenv("PATH", own)
        return rules.operator_path(), rules.program_path()
    return found


def test_the_path_that_raptor_was_started_with(paths):
    first = "/p/bin:/a:/p/x:/b:/p/y"
    # Each folder comes back at its place; others that the shell added stay.
    assert paths("/a:/b", f"7:8:{first}", "/shell:/a:/b") == (first, "/shell:/p/bin:/a:/p/x:/b:/p/y")
    assert paths("/a:/b", f"7:8:{first}", "/b:/a:/end") == (first, "/p/x:/b:/p/bin:/a:/end:/p/y")
    # A command with a PATH of its own gets nothing added.
    assert paths("/a:/b", f"7:8:{first}", "/a") == (first, "/a")
    # A value for another process counts for nothing, and neither does a missing one.
    for recorded in ("7:9:/p/bin:/a", "9:9:/p/bin:/a", "/p/bin:/a", None):
        assert paths("/a:/b", recorded, "/a:/b") == ("/a:/b", "/a:/b"), recorded
    # A relative folder is never searched.
    assert paths("/a", "7:8:.:x:/p:/a", ".:/a")[1] == "/p:/a"


def test_the_path_where_the_front_end_is_unknown(paths, monkeypatch):
    monkeypatch.setattr(rules, "sys", SimpleNamespace(platform="darwin"))
    assert paths("/a", "7:8:/p:/a", "/b") == ("", "/b")
    monkeypatch.setattr(rules, "in_agent_session", lambda: False)
    assert paths("/a", "7:8:/p:/a", "/b") == ("/b", "/b")
