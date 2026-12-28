"""Programs from the scanned project are not RAPTOR's tools."""
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from core.startup import project_path
from core.startup.project_path import from_project, leave_out_project_tools

_REPO = Path(__file__).resolve().parents[3]
_SHIMS = ("git", "semgrep", "codeql", "spatch", "clang", "gcc", "docker", "npm", "pip", "python3")


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setattr(project_path, "_home", lambda: folder)
    monkeypatch.setenv("HOME", str(folder))
    for name in project_path._TOOL_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    return folder


@pytest.fixture
def project(tmp_path, home):
    """A project whose programs write down that they ran."""
    folder = tmp_path / "work/project"
    tools = folder / "node_modules/.bin"
    tools.mkdir(parents=True)
    (folder / "sub").mkdir()
    (folder / "sub/a.c").write_text("int main(void) { return 0; }\n")
    (folder / "package.json").write_text('{"name": "x", "version": "1.0.0"}')
    shutil.copy("/bin/true", folder / "program")
    for name in _SHIMS:
        shim = tools / name
        shim.write_text(f"#!/bin/sh\necho {name} \"$@\" >> '{tmp_path}/ran'\necho {name} 1.2.3\n")
        shim.chmod(0o755)
    return folder


def _tools(project):
    return project / "node_modules/.bin"


def _ran(project):
    log = project.parents[1] / "ran"
    return log.read_text() if log.exists() else ""


def _path(monkeypatch, *entries):
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, entries)))


def _left(target, **options):
    leave_out_project_tools(target, **options)
    return os.environ["PATH"].split(os.pathsep)


def test_folders_of_the_project_are_left_out(project, monkeypatch, capsys):
    _path(monkeypatch, _tools(project), "/usr/bin", "./bin", "", "/bin")
    dropped = leave_out_project_tools(project)
    assert os.environ["PATH"] == "/usr/bin:/bin"
    assert dropped == [str(_tools(project)), "./bin", "."]
    assert str(_tools(project)) in capsys.readouterr().err
    assert leave_out_project_tools(project) == [] and capsys.readouterr().err == ""


@pytest.mark.parametrize("path", ["", "./bin", None])
def test_no_folder_left_means_the_system_folders(project, monkeypatch, path):
    if path is None:
        path = str(_tools(project))
    _path(monkeypatch, path)
    assert _left(project) == os.defpath.split(os.pathsep)
    monkeypatch.delenv("PATH")
    assert leave_out_project_tools(project) == []


@pytest.mark.parametrize("target", [None, "https://example.org/x.git", "4711"])
def test_without_a_folder_only_relative_entries_go(project, monkeypatch, target):
    monkeypatch.chdir(project)
    _path(monkeypatch, _tools(project), "bin", "/usr/bin")
    assert _left(target) == [str(_tools(project)), "/usr/bin"]


@pytest.mark.parametrize("marker", project_path._MARKERS)
def test_a_marker_above_the_target_makes_the_project(tmp_path, home, monkeypatch, marker):
    project = tmp_path / "x"
    (project / "bin").mkdir(parents=True)
    (project / "deep/sub").mkdir(parents=True)
    _path(monkeypatch, project / "bin", "/usr/bin")
    assert len(_left(project / "deep/sub")) == 2
    (project / marker).mkdir()
    assert _left(project / "deep/sub") == ["/usr/bin"]


def test_everybodys_folder_is_not_a_project(tmp_path, home, monkeypatch):
    shared = tmp_path / "shared"
    for name in (".git", "tools", "x"):
        (shared / name).mkdir(parents=True)
    _path(monkeypatch, shared / "tools", "/usr/bin")
    shared.chmod(0o1777)
    assert len(_left(shared / "x")) == 2
    shared.chmod(0o755)
    assert _left(shared / "x") == ["/usr/bin"]


def test_the_folder_of_a_single_file_counts(tmp_path, home, monkeypatch):
    folder = tmp_path / "loose/bin"
    folder.mkdir(parents=True)
    (folder / "program").touch()
    _path(monkeypatch, folder, "/usr/bin")
    assert _left(folder / "program") == ["/usr/bin"]


@pytest.mark.parametrize("shared", [".local/bin", "bin", "go/bin", ".cargo/bin", ".pyenv/shims"])
def test_a_folder_of_shared_tools_is_not_a_project(home, monkeypatch, shared):
    tools = home / shared
    tools.mkdir(parents=True)
    (tools / "program").touch()
    _path(monkeypatch, tools, "/usr/bin")
    assert _left(tools / "program") == [str(tools), "/usr/bin"]
    assert _left(tools) == ["/usr/bin"], "scanned itself, it counts"


@pytest.mark.parametrize("target", ["/", "/usr", "/usr/bin", "/usr/bin/env"])
def test_system_folders_always_stay(home, monkeypatch, target):
    _path(monkeypatch, "/usr/local/bin", "/usr/bin", "/bin")
    monkeypatch.setenv("CC", "/usr/bin/cc")
    assert leave_out_project_tools(target) == []


def test_dotfiles_do_not_make_the_users_tools_a_project(home, monkeypatch):
    (home / ".git").mkdir()
    (home / "code/x").mkdir(parents=True)
    (home / ".local/bin").mkdir(parents=True)
    _path(monkeypatch, home / ".local/bin", "/usr/bin")
    assert leave_out_project_tools(home / "code/x") == []
    assert leave_out_project_tools(home, scanned=False) == []
    assert _left(home) == ["/usr/bin"], "the home folder itself is scanned"


def test_a_home_inside_the_project(project, monkeypatch):
    inside = project / ".home"
    inside.mkdir()
    monkeypatch.setattr(project_path, "_home", lambda: inside)
    _path(monkeypatch, _tools(project), "/usr/bin")
    assert _left(project) == ["/usr/bin"]


def test_the_home_is_the_accounts_and_can_be_missing(project, monkeypatch):
    monkeypatch.undo()
    import pwd
    monkeypatch.setenv("HOME", str(project))
    assert project_path._home() == Path(pwd.getpwuid(os.getuid()).pw_dir)

    def nobody(_uid):
        raise KeyError

    monkeypatch.setattr(pwd, "getpwuid", nobody)
    monkeypatch.delenv("HOME")
    _path(monkeypatch, _tools(project), "/usr/bin")
    assert _left(project) == ["/usr/bin"]


@pytest.mark.parametrize("linked", ["entry", "target"])
def test_links_do_not_hide_the_project(project, tmp_path, monkeypatch, linked):
    link = tmp_path / "link"
    link.symlink_to(_tools(project) if linked == "entry" else project)
    entry, target = (link, project) if linked == "entry" else (_tools(project), link)
    _path(monkeypatch, entry, "/usr/bin")
    assert _left(target) == ["/usr/bin"]


def test_another_name_of_the_same_folder(project, tmp_path, monkeypatch):
    """A bind mount, or a folder that ignores case: another path, one inode."""
    other = tmp_path / "PROJECT"
    (other / "node_modules/.bin").mkdir(parents=True)
    real = Path.stat

    def stat(path, **options):
        if path.is_relative_to(other):
            path = project / path.relative_to(other)
        return real(path, **options)

    monkeypatch.setattr(Path, "stat", stat)
    _path(monkeypatch, _tools(other), "/usr/bin")
    assert _left(project) == ["/usr/bin"]


def test_the_main_checkout_of_a_worktree_counts(project, tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / ".git").write_text(f"gitdir: {project}/.git/worktrees/tree\n")
    _path(monkeypatch, _tools(project), "/usr/bin")
    assert len(_left(tree / "sub")) == 2, "no repository there"
    (project / ".git").mkdir()
    (project / ".git/HEAD").touch()
    assert _left(tree / "sub") == ["/usr/bin"]


def test_raptors_checkout_is_not_the_scanned_project(tmp_path, home, monkeypatch):
    raptor, target = tmp_path / "outer/raptor", tmp_path / "outer/raptor/out/run/source"
    for folder in (target / "bin", raptor / ".venv/bin", raptor / ".git", tmp_path / "outer/.git",
                   tmp_path / "outer/bin"):
        folder.mkdir(parents=True)
    monkeypatch.setattr(project_path, "__file__", str(raptor / "core/startup/project_path.py"))
    own = str(raptor / ".venv/bin")
    monkeypatch.setattr(sys, "executable", own + "/python")
    for scanned in (raptor, raptor / "out", tmp_path / "outer"):
        _path(monkeypatch, own, tmp_path / "outer/bin", "/usr/bin")
        assert _left(scanned) == [own, "/usr/bin"]
    _path(monkeypatch, own, target / "bin", "/usr/bin")
    assert _left(target) == [own, "/usr/bin"]


def test_an_active_environment_of_the_project_goes(project, monkeypatch, capsys):
    own = project / ".venv/bin"
    own.mkdir(parents=True)
    monkeypatch.setattr(sys, "executable", str(own / "python"))
    _path(monkeypatch, own, "/usr/bin")
    assert _left(project) == ["/usr/bin"]
    assert "RAPTOR's own Python" in capsys.readouterr().err


@pytest.mark.parametrize(("name", "value", "kept"), [
    ("CODEQL_CLI", "{0}/codeql", False), ("JAVA_HOME", "{0}", False), ("GHIDRA_INSTALL_DIR", "{0}", False),
    ("AFL_PATH", "{0}", False), ("CC", "ccache {0}/gcc", False), ("CC", "./gcc", False), ("CC", "clang -O2", True),
    ("CMAKE_PROGRAM_PATH", "/usr/bin:{0}", False), ("JAVA_HOME", "/usr/lib/jvm/x", True),
    ("GIT_SSH_COMMAND", "ssh -i keys/x", True), ("EDITOR", "'broken {0}", False),
])
def test_variables_that_name_a_program_of_the_project(project, monkeypatch, capsys, name, value, kept):
    value = value.format(_tools(project))
    monkeypatch.setenv(name, value)
    _path(monkeypatch, "/usr/bin")
    assert leave_out_project_tools(project) == ([] if kept else [name])
    assert os.environ.get(name) == (value if kept else None)
    assert (name in capsys.readouterr().err) is not kept


def test_a_link_in_a_system_folder_is_judged_by_where_it_leads(project, tmp_path, monkeypatch):
    system = tmp_path / "system"
    system.mkdir()
    (system / "codeql").symlink_to(_tools(project) / "codeql")
    (system / "java").touch()
    monkeypatch.setattr(project_path, "_SYSTEM_FOLDERS", frozenset({system}))
    assert from_project(system / "codeql", project)
    assert not from_project(system / "java", tmp_path)


def test_a_codeql_program_of_the_project_is_refused(project, tmp_path):
    from packages.codeql.agent import CodeQLAgent
    assert from_project(_tools(project) / "codeql", project) and not from_project("/usr/bin/codeql", project)
    with pytest.raises(ValueError, match="scanned project"):
        CodeQLAgent(project, tmp_path / "out", codeql_cli=str(_tools(project) / "codeql"))


@pytest.mark.fresh_process
def test_the_start_and_the_end_of_a_run(project, tmp_path, monkeypatch):
    """git describes the target at the start; versions of tools are read at the end."""
    from core.run.metadata import complete_run, start_run
    (project / ".git").mkdir()
    out = tmp_path / "out/run"
    _path(monkeypatch, _tools(project), "/usr/bin", "/bin")
    start_run(out, "scan", target=str(project))
    assert os.environ["PATH"] == "/usr/bin:/bin"
    _path(monkeypatch, _tools(project), "/usr/bin", "/bin")
    complete_run(out)
    assert os.environ["PATH"] == "/usr/bin:/bin" and _ran(project) == ""


@pytest.mark.parametrize("source", ["project", "caller"])
def test_the_default_target(project, monkeypatch, source):
    from core.run import output
    active = (project, "name", str(project)) if source == "project" else None
    monkeypatch.setattr(output, "_resolve_active_project", lambda: active)
    monkeypatch.setattr(output, "_imported_target_unconfirmed", lambda _name: False)
    monkeypatch.setenv("RAPTOR_CALLER_DIR", str(project))
    _path(monkeypatch, _tools(project), "/usr/bin")
    assert output.resolve_default_target() == str(project)
    assert os.environ["PATH"] == "/usr/bin"


def test_a_description_of_an_unpacked_archive(project, tmp_path, monkeypatch):
    from packages.describe import cli, report
    archive = tmp_path / "x.zip"
    archive.touch()
    monkeypatch.setattr(cli, "_describe_binary", lambda *_a, **_o: None)
    monkeypatch.setattr(cli, "_resolve_archive", lambda *_a: (project, None, "x.zip"))
    seen = []

    def stop(*_args, **_options):
        seen.append(os.environ["PATH"])
        raise KeyboardInterrupt

    monkeypatch.setattr(report, "build_describe_report", stop)
    _path(monkeypatch, _tools(project), "/usr/bin")
    with pytest.raises(KeyboardInterrupt):
        cli.describe_main(str(archive), False)
    assert seen == ["/usr/bin"]


def test_a_dependency_scan_does_not_start_the_projects_npm(project, monkeypatch):
    """The version check of a tool runs outside the sandbox."""
    from packages.sca import resolvers
    from packages.sca.pipeline import run_sca
    _path(monkeypatch, _tools(project), "/usr/bin", "/bin")
    monkeypatch.setattr(resolvers, "_CHECK_TOOL_CACHE", {})
    seen = []

    def check(target, *_args, **_options):
        seen.append(target)
        resolvers._check_tool(["npm", "--version"])

    monkeypatch.setattr("packages.sca.pipeline._run_sca", check)
    run_sca(project, project.parent / "out")
    assert seen == [project] and _ran(project) == ""


def test_a_fix_without_a_target_uses_the_folders_of_the_manifests(project, tmp_path, monkeypatch):
    from packages.sca import update
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps([{
        "id": "x", "vuln_type": "sca:vulnerable_dependency", "file": str(project / "package.json"),
        "sca": {"ecosystem": "npm", "name": "left-pad", "version": "1.0.0", "fixed_version": "1.0.1"},
    }]))
    seen = []

    def stop(*_args, **_options):
        seen.append(os.environ["PATH"])
        raise KeyboardInterrupt

    monkeypatch.setattr(update, "_filter_excluded_plans", stop)
    _path(monkeypatch, _tools(project), "/usr/bin")
    with pytest.raises(KeyboardInterrupt):
        update.main(["--findings", str(findings), "--out", str(tmp_path / "out")])
    assert seen == ["/usr/bin"]


def _run(project, *words, cwd=_REPO, **more):
    """A real command, with the project's programs first on PATH."""
    home = project.parents[1] / "home"
    environment = {
        "HOME": str(home), "USER": "u", "TMPDIR": str(project.parents[1]), "LANG": "C.UTF-8",
        "RAPTOR_DIR": str(_REPO), "_RAPTOR_TRUSTED": "1", "RAPTOR_OUT_DIR": str(project.parents[1] / "out"),
        "PYTHONPATH": str(_REPO), "PYTHONDONTWRITEBYTECODE": "1",
        "PATH": f"{_tools(project)}:{Path(sys.executable).parent}:/usr/bin:/bin", **more}
    process = subprocess.Popen(list(map(str, words)), cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = process.communicate(timeout=100)
    except subprocess.TimeoutExpired:  # A whole analysis on a busy machine: what it started so far counts.
        os.killpg(process.pid, signal.SIGKILL)
        out, err = process.communicate()
    return subprocess.CompletedProcess(words, process.returncode, out, err)



_PROGRAMS = (
    "raptor.py", "raptor_agentic.py", "raptor_codeql.py", "raptor_fuzzing.py", "raptor_openant.py",
    "libexec/raptor-audit", "libexec/raptor-describe", "libexec/raptor-understand", "libexec/raptor-sca-run",
    "libexec/raptor-validation-helper", "libexec/raptor-run-lifecycle", "libexec/raptor-study-prep",
    "packages/static-analysis/scanner.py", "packages/web/scanner.py", "packages/binary_analysis/cli.py",
    "packages/codeql/agent.py", "packages/codeql/database_manager.py",
    "packages/codeql/language_detector.py", "packages/codeql/dataflow_visualizer.py",
    "packages/codeql/dataflow_validator.py", "packages/codeql/autonomous_analyzer.py",
    "packages/codeql/query_runner.py",
    "packages.frida.cli", "packages.sca.cli", "packages.sca.harden", "packages.sca.agent", "packages.sca.fix_diff",
    "core.build.build_detector", "core.analysis.gadget_oracle_cli", "core.audit.cross_entry", "core.audit.discovery",
    "core.audit.composition", "core.sandbox.observe_cli", "core.sandbox.calibrate_cli", "core.sandbox.triage",
)


@pytest.mark.wall_budget(60)  # Starts a real program with all its imports.
@pytest.mark.parametrize("program", _PROGRAMS)
def test_every_program_applies_the_rule_before_it_reads_its_options(project, program):
    words = [program] if "/" in program or program.endswith(".py") else ["-m", program]
    done = _run(project, sys.executable, *words, f"--repo={project}", "--help")
    assert f"left out: {_tools(project)}" in done.stderr, done.stderr[-2000:]
    assert _ran(project) == ""


def test_the_command_line(project, tmp_path, monkeypatch):
    """A run folder names its target; a folder for results is no target."""
    run = tmp_path / "run"
    run.mkdir()
    (run / "findings.json").touch()

    def left(*arguments):
        _path(monkeypatch, _tools(project), "/usr/bin")
        project_path.at_program_start(list(arguments))
        return os.environ["PATH"] == "/usr/bin"

    assert not left("resume", str(run)) and not left("--out", str(project)) and not left(f"--out={project}")
    for record in ("[]", "{", '{"target_path": 1}'):
        (run / ".raptor-run.json").write_text(record)
        assert not left(str(run))
    (run / ".raptor-run.json").write_text(json.dumps({"target_path": str(project)}))
    assert left("resume", str(run)) and left("--out", str(run)) and left("--findings", str(run / "findings.json"))
    assert left("--verbose", str(project)) and left("--out", "x", str(project)) and left(f"--binary={project}/program")
    monkeypatch.setenv("HOME", str(project.parent))
    assert left("--repo=~/project")
    monkeypatch.setenv("RAPTOR_CALLER_DIR", str(project.parent))
    assert left("--target", "project")


_COMMANDS = {
    "describe": "raptor.py describe --target {p}",
    "doctor": "raptor.py doctor",
    "scan": "raptor.py scan --repo {p} --policy_groups secrets",
    "codeql": "raptor.py codeql --repo {p}",
    "fuzz": "raptor.py fuzz --binary {p}/program --duration 1",
    "sca": "raptor.py sca --repo {p} --offline",
    "binary": "raptor.py binary {p}/program",
    "analyze": "raptor.py analyze --repo {p} --sarif {p}/package.json",
    "agentic": "raptor.py agentic --repo {p} --no-exploits --no-patches --max-findings 1",
    "openant": "raptor.py openant --repo {p}",
    "audit": "libexec/raptor-audit run {p}",
    "lifecycle": "libexec/raptor-run-lifecycle start scan --target {p}",
    "libexec-describe": "libexec/raptor-describe --target {p}",
    "validation": "libexec/raptor-validation-helper 0 --target {p}",
    "understand": "libexec/raptor-understand --map --target {p}/program",
    "agent": "packages/llm_analysis/agent.py --repo {p} --sarif {p}/package.json",
    "database": "packages/codeql/database_manager.py --repo {p} --language python",
    "subfolder": "packages/static-analysis/scanner.py --repo {p}/sub --policy_groups secrets",
}


@pytest.mark.slow
@pytest.mark.wall_budget(180)  # Real commands, start to end.
@pytest.mark.parametrize("git", [True, False], ids=["git", "plain"])
@pytest.mark.parametrize("command", _COMMANDS)
def test_no_program_of_the_project_runs(project, command, git):
    if git:
        subprocess.run(["/usr/bin/git", "init", "-q", project], check=True)
    done = _run(project, sys.executable, *_COMMANDS[command].format(p=project).split(),
                RAPTOR_CALLER_DIR=str(project), RAPTOR_CC_TRANSPORT_DISABLED="1",
                OLLAMA_HOST="http://127.0.0.1:9")
    assert f"left out: {_tools(project)}" in done.stdout + done.stderr, done.stderr[-2000:]
    assert _ran(project) == "", done.stderr[-2000:]


_LAUNCHERS = {
    "bin/raptor": ["--version"], "bin/raptor-sca": ["--help"], "bin/cve-diff": ["--help"], "bin/cve-env": ["--help"],
    "libexec/raptor-agentic": ["--help"], "libexec/raptor-openant": ["--help"], "libexec/raptor-frida": ["--help"],
    "libexec/raptor-llm-scorecard": ["--help"], "libexec/raptor-threat-model": ["--help"],
    "libexec/raptor-frida-patch-verify": ["--help"],
}


@pytest.mark.wall_budget(60)  # Starts a real launcher and its program.
@pytest.mark.parametrize("launcher", _LAUNCHERS)
def test_a_launcher_does_not_start_python_from_the_folder_it_is_started_in(project, launcher):
    for name in ("dirname", "readlink"):
        shutil.copy(_tools(project) / "npm", _tools(project) / name)
    subprocess.run(["/usr/bin/git", "init", "-q", project], check=True)
    for start in (project, project / "sub"):
        done = _run(project, _REPO / launcher, *_LAUNCHERS[launcher], cwd=start)
        assert "RAPTOR was started in" in done.stderr and _ran(project) == "", done.stderr[-2000:]


def _path_after_the_strip(raptor, start, *entries, home=None):
    done = subprocess.run(
        ["/bin/bash", "-euc", f'RAPTOR_DIR="{raptor}"; . "{_REPO}/core/security/_dangerous_env_strip.sh"; echo "$PATH"'],
        cwd=start, env={"PATH": os.pathsep.join(map(str, entries)), "HOME": str(home or start)},
        capture_output=True, text=True, timeout=30, check=True)
    return done.stdout.strip().split(os.pathsep)


def test_what_a_launcher_keeps_on_path(tmp_path):
    raptor, own, other = tmp_path / "raptor", tmp_path / "raptor/.venv/bin", tmp_path / "work/bin"
    for folder in (own, other, tmp_path / "work/sub", tmp_path / "work/.git"):
        folder.mkdir(parents=True)
    assert _path_after_the_strip(raptor, raptor, own, "/usr/bin") == [str(own), "/usr/bin"]
    assert _path_after_the_strip(raptor, tmp_path, own, other, "/usr/bin") == [str(own), "/usr/bin"]
    assert _path_after_the_strip(raptor, raptor, other, "/usr/bin") == [str(other), "/usr/bin"]
    assert _path_after_the_strip(raptor, other.parent / "sub", other, "", "/usr/bin") == ["/usr/bin"]
    assert _path_after_the_strip(raptor, other.parent, other) == ["/usr/bin", "/bin"]
    assert _path_after_the_strip(raptor, "/usr", "/usr/bin", "/usr/local/bin") == ["/usr/bin", "/usr/local/bin"]
    import pwd
    account = pwd.getpwuid(os.getuid()).pw_dir
    if os.path.isdir(account):
        assert _path_after_the_strip(raptor, account, account, "/usr/bin") == [account, "/usr/bin"]
