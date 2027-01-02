"""``~/.config/raptor`` is made private when RAPTOR starts, and only then.

Every case is a real process with a dummy home. Cases that leave the folder
alone end with the same folder without the special sign, which must be fixed:
so none of them can pass because nothing happens at all.
"""

import os
import shutil
import struct
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from core.testing.stand_in_account import stand_in_interpreter
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key guard")

_REPO = Path(__file__).resolve().parents[3]
_LINE = "RAPTOR: set ~/.config/raptor to mode 0700"
_START = [sys.executable, "raptor.py", "--version"]
_CALL = "from core.startup import config_folder; config_folder.at_process_start()"
# Launch one guarded child, and print the refusal or the return code.
_LAUNCH = """
from core.sandbox import run
from core.sandbox.errors import SandboxSetupError
def launch():
    import os
    work = os.environ["TMPDIR"]
    try:
        print(run(["/bin/true"], target=work, output=work, restrict_reads=True,
                  block_network=True, capture_output=True).returncode, flush=True)
    except SandboxSetupError as error:
        print("refused", str(error).replace(chr(10), " "), flush=True)
"""


class _Home:
    def __init__(self, env):
        self.env = env
        self.path = Path(env["HOME"])
        # Some keys follow the account, not HOME: never reach the real ones.
        self.interpreter = stand_in_interpreter(
            Path(env["TMPDIR"]).with_name("python"), self.path)
        # System tools only: a CodeQL or Joern of the real user would work for
        # minutes and leave its database in the checkout.
        env["PATH"] = f"{self.interpreter.parent}:/usr/bin:/bin"
        self.folder = self.path / ".config/raptor"

    def make(self, mode):
        self.folder.mkdir(parents=True)
        config = self.folder / "models.json"
        config.write_text('{"models": [{"provider": "ollama", "model": "dummy", '
                          '"api_base": "http://127.0.0.1:9/v1"}]}')
        config.chmod(0o600)
        self.folder.chmod(mode)
        return self

    def mode(self):
        return self.folder.stat().st_mode & 0o7777

    def run(self, command, **extra):
        if command[0] == sys.executable:
            command = [str(self.interpreter), *command[1:]]
        return subprocess.run(command, cwd=_REPO, env={**self.env, **extra},
                              stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=900)

    def python(self, code, **extra):
        return self.run([sys.executable, "-c", code], **extra)

    def assert_untouched(self, done, mode):
        assert done.returncode == 0, done.stderr
        assert self.mode() == mode
        assert "RAPTOR: " not in done.stderr

    def assert_fixed(self, done, command=None):
        assert_ran(done, command)
        assert self.mode() == 0o700
        assert done.stderr.count(_LINE) == 1
        assert _LINE not in done.stdout


def assert_ran(done, command=None):
    """An audit gets as far as its model, which does not answer: exit code 1."""
    if command == "audit":
        assert done.returncode == 1, done.stderr
        assert "Interrupted by environment fault (model attempt" in done.stderr
    else:
        # Code 4: a complete run that could not fetch its rule packs from semgrep.dev.
        assert done.returncode == 0 or done.returncode == 4 and "NOT COMPLETE" in (
            done.stdout + done.stderr), done.stderr


@contextmanager
def _home():
    with standalone_cli_env() as env:
        env.pop("RAPTOR_CONFIG", None)
        env.update(PYTHONPATH=str(_REPO), RAPTOR_DIR=str(_REPO), _RAPTOR_TRUSTED="1",
                   RAPTOR_OUT_DIR=env["HOME"] + "/out", OLLAMA_HOST="http://127.0.0.1:9",
                   PYTHONDONTWRITEBYTECODE="1")
        yield _Home(env)


@pytest.fixture
def home():
    with _home() as value:
        yield value


@pytest.mark.parametrize("mode", [0o750, 0o755, 0o775])
def test_an_open_folder_is_fixed_once_and_said_on_stderr(home, mode):
    first = home.make(mode).run(_START)
    home.assert_fixed(first)
    assert f"it was {mode:04o}" in first.stderr
    assert ("check them" in first.stderr) == bool(mode & 0o022)
    home.assert_untouched(home.run(_START), 0o700)  # A private folder is silent.


def test_files_in_the_folder_keep_their_mode(home):
    config = home.make(0o755).folder / "models.json"
    config.chmod(0o644)
    home.assert_fixed(home.run(_START))
    assert config.stat().st_mode & 0o777 == 0o644


def test_a_missing_folder_stays_missing(home):
    done = home.run(_START)
    assert done.returncode == 0 and "RAPTOR: " not in done.stderr
    assert not home.folder.exists()
    home.assert_fixed(home.make(0o755).run(_START))


@pytest.mark.parametrize("linked", ["raptor", ".config", "home"])
def test_a_symbolic_link_is_left_alone(home, linked):
    home.make(0o755)
    place = {"raptor": home.folder, ".config": home.folder.parent, "home": home.path}[linked]
    real = place.with_name("real")
    place.rename(real)
    place.symlink_to(real)
    home.assert_untouched(home.run(_START), 0o755)
    place.unlink()
    real.rename(place)
    home.assert_fixed(home.run(_START))


@pytest.mark.parametrize("bit", [0o2000, 0o4000, 0o1000])
def test_a_special_bit_means_shared_on_purpose(home, bit):
    home.make(0o775 | bit)
    home.assert_untouched(home.run(_START), 0o775 | bit)
    os.chmod(home.folder, 0o755)
    home.assert_fixed(home.run(_START))




@pytest.mark.parametrize("kind", ["access", "default"])
def test_an_acl_means_shared_on_purpose(home, kind):
    """The kernel's own ACL format, so setfacl is not needed."""
    home.make(0o755)
    none = 0xFFFFFFFF
    entries = [(1, 7, none), (2, 7, os.getuid() + 1), (4, 5, none), (16, 7, none), (32, 5, none)]
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    name = f"system.posix_acl_{kind}"
    os.setxattr(home.folder, name, acl)
    mode = home.mode()
    home.assert_untouched(home.run(_START), mode)
    assert name in os.listxattr(home.folder)
    os.removexattr(home.folder, name)
    home.assert_fixed(home.run(_START))


def test_another_group_means_shared_on_purpose(home):
    home.make(0o770)
    foreign = ("from core.startup import config_folder; "
               "config_folder._own_groups = lambda: {-1}; ")
    home.assert_untouched(home.python(foreign + _CALL), 0o770)
    home.assert_fixed(home.python(_CALL))


def test_a_folder_of_another_owner_is_left_alone(home):
    home.make(0o755)
    other = "import os; uid = os.getuid() + 1; os.getuid = os.geteuid = lambda: uid; "
    home.assert_untouched(home.python(other + _CALL), 0o755)
    home.assert_fixed(home.python(_CALL))


@pytest.mark.parametrize("place", ["default", "elsewhere"])
def test_nothing_is_changed_while_raptor_config_is_set(home, place):
    home.make(0o755)
    chosen = home.folder
    if place == "elsewhere":
        chosen = home.path / "chosen"
        shutil.copytree(home.folder, chosen)
        chosen.chmod(0o755)
    done = home.run(_START, RAPTOR_CONFIG=str(chosen / "models.json"))
    home.assert_untouched(done, 0o755)
    assert chosen.stat().st_mode & 0o777 == 0o755
    home.assert_fixed(home.run(_START, RAPTOR_CONFIG=""))  # Empty counts as unset.


def test_a_failing_change_is_not_fatal_and_the_guard_still_refuses(home):
    home.make(0o755)
    failing = ("import errno, os\ndef fail(*_): raise OSError(errno.EROFS, 'read-only')\n"
               "original, os.fchmod = os.fchmod, fail\n" + _CALL
               + "\nos.fchmod = original\n" + _LAUNCH + "launch()\n")
    done = home.python(failing)
    home.assert_untouched(done, 0o755)
    assert done.stdout.startswith("refused") and "Run: chmod 700" in done.stdout


def test_a_folder_swapped_during_the_change_is_reported(home):
    home.make(0o755)
    swap = ("import os\noriginal = os.fchmod\ndef swapped(*args):\n"
            "    original(*args)\n"
            f"    os.rename({str(home.folder)!r}, {str(home.folder) + '-old'!r})\n"
            f"    os.mkdir({str(home.folder)!r}); os.chmod({str(home.folder)!r}, 0o755)\n"
            "os.fchmod = swapped\n" + _CALL)
    done = home.python(swap)
    assert done.returncode == 0, done.stderr
    assert "was replaced while its mode was changed" in done.stderr
    assert _LINE not in done.stderr
    assert home.mode() == 0o755  # Looked at again, not changed again.


def test_a_child_without_new_privileges_changes_nothing(home):
    """What every sandboxed child of RAPTOR has set."""
    home.make(0o755)
    child = ("import ctypes, os, sys; assert ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) == 0; "
             "os.execv(sys.executable, [sys.executable, 'raptor.py', '--version'])")
    home.assert_untouched(home.python(child), 0o755)
    home.assert_fixed(home.run(_START))


@pytest.mark.parametrize("sign", [
    "sys.platform = 'darwin'",
    "uid = os.getuid() + 1; os.getuid = lambda: uid",
    "pathlib.Path.read_text = lambda *_: 'NoNewPrivs:\\t1\\nSeccomp:\\t2\\n'",
], ids=["macos", "real-user-differs", "child-of-a-protected-session"])
def test_other_processes_change_nothing(home, sign):
    home.make(0o755)
    home.env["RAPTOR_INSTALL_PROTECTED"] = "1"
    home.assert_untouched(home.python(f"import os, pathlib, sys; {sign}; {_CALL}"), 0o755)
    home.assert_fixed(home.python(_CALL))


def test_an_import_changes_nothing(home):
    home.make(0o755)
    home.assert_untouched(home.python(
        "import core.startup.process_init, core.startup.config_folder, raptor"), 0o755)
    home.assert_fixed(home.run(_START))


def test_pytest_inside_the_checkout_changes_nothing(home, tmp_path):
    """The documented virtual environment is in the checkout."""
    home.make(0o755)
    root = tmp_path / "checkout"
    for name in ("core/__init__.py", "core/startup/__init__.py", "core/startup/air_gap.py",
                 "core/startup/config_folder.py",
                 "core/startup/operator_settings.py", "core/startup/policy_file.py",
                 "core/startup/project_path.py",
                 "core/security/__init__.py",
                 "core/security/project_path.txt", "core/security/log_sanitisation.py",
                 "core/security/operator_folders.py", "core/security/session_variables.py",
                 "core/project/__init__.py", "core/project/registry_home.py"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(_REPO / name, root / name)
    code = ("from core.startup import config_folder as c\n"
            "if c.started_as_program(): c.at_process_start()\n")
    for name in (".venv/bin/pytest", "venv/lib/python3/site-packages/pytest/__main__.py",
                 "test/run.py", "core/startup/tests/run.py", "libexec/raptor-session-title",
                 "libexec/raptor-startup-check", "libexec/raptor-audit"):
        program = root / name
        program.parent.mkdir(parents=True, exist_ok=True)
        program.write_text(code)
        done = home.run([sys.executable, str(program)], PYTHONPATH=str(root))
        if name != "libexec/raptor-audit":
            home.assert_untouched(done, 0o755)
    home.assert_fixed(done)


def test_the_real_banner_says_it_whichever_hook_is_first(home):
    home.make(0o775)
    home.env.update(CLAUDECODE="1", CLAUDE_ENV_FILE=str(home.path / "env"))
    for name in ("raptor-startup-check", "raptor-session-title", "raptor-lifecycle-hook"):
        words = ["stop"] if name == "raptor-lifecycle-hook" else []
        home.assert_untouched(home.run([sys.executable, f"libexec/{name}", *words]), 0o775)
    done = home.run([sys.executable, "libexec/raptor-session-init"])
    assert home.mode() == 0o700 and "set ~/.config/raptor to mode 0700" in done.stdout


def test_nothing_is_changed_or_reset_after_a_refusal(home):
    """Neither in the refused process, nor for it by a RAPTOR started later."""
    home.make(0o755)
    code = _LAUNCH + "launch()\n" + _CALL + "\nlaunch()\ninput()\nlaunch()\n"
    with subprocess.Popen(
            [str(home.interpreter), "-c", code], cwd=_REPO, env=home.env, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as refused:
        try:
            assert refused.stdout.readline().startswith("refused")
            assert refused.stdout.readline().startswith("refused")
            assert home.mode() == 0o755
            home.assert_fixed(home.run(_START))
            out, err = refused.communicate("\n", timeout=120)
        finally:
            refused.kill()
    assert out.startswith("refused"), out
    assert refused.returncode == 0 and _LINE not in err


def test_the_session_banner_repeats_the_line(monkeypatch, tmp_path):
    """Claude Code does not show the stderr of the hook that starts first."""
    from core.startup import config_folder, init

    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "missing.json"))
    monkeypatch.setattr(init, "_resolve_primary_transport", lambda: None)
    monkeypatch.setattr(init, "_PROVIDER_ENV_KEYS", {})
    monkeypatch.setattr(config_folder, "_notices", ["folder line"])
    assert "folder line" in init.check_llm()[1]


_ENTRY_POINTS = [
    ["raptor.py"], ["raptor_agentic.py"], ["raptor_codeql.py"], ["raptor_fuzzing.py"],
    ["raptor_openant.py"], ["packages/codeql/agent.py"], ["packages/llm_analysis/agent.py"],
    ["packages/static-analysis/scanner.py"], ["packages/web/scanner.py"],
    ["-m", "core.startup.doctor"], ["-m", "core.llm.scorecard.cli"],
    ["-m", "core.audit.corpus.run_corpus"], ["-m", "core.audit.corpus.rule_eval"],
    ["libexec/raptor-audit"], ["libexec/raptor-run-sandboxed"], ["libexec/raptor-llm-ask"],
    ["libexec/raptor-frida"], ["libexec/raptor-frida-patch-verify"],
    ["-m", "packages.frida.sandboxed"], ["bin/cve-diff"], ["bin/cve-env"], ["bin/raptor-sca"], ["libexec/raptor-agentic"],
]


@pytest.mark.parametrize("entry", _ENTRY_POINTS, ids=lambda entry: entry[-1])
def test_every_kind_of_entry_point_fixes_the_folder(home, entry):
    home.make(0o755)
    shell = (_REPO / entry[0]).is_file() and b"bash" in (_REPO / entry[0]).read_bytes()[:30]
    # This one answers --help before it loads anything of RAPTOR.
    argument = "--no-such-option" if entry[0] == "packages/llm_analysis/agent.py" else "--help"
    done = home.run([*(["bash"] if shell else [sys.executable]), *entry, argument])
    assert home.mode() == 0o700, done.stderr
    assert done.stderr.count(_LINE) == 1


def _semgrep(home):
    """A semgrep that finds nothing and needs no network."""
    folder = home.path / "tools"
    folder.mkdir()
    program = folder / "semgrep"
    program.write_text("""#!/bin/sh
empty='{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[]}},"results":[]}]}'
for word in "$@"; do
  case "$word" in
    --version) echo 1.99.0; exit 0;;
    --help) echo "--x-ignore-semgrepignore-files"; exit 0;;
    --sarif-output=*|--output=*) echo "$empty" > "${word#*=}";;
  esac
done
echo "$empty"
""")
    program.chmod(0o755)
    home.env["PATH"] = f"{folder}:{home.env['PATH']}"


def _real_run(home, command, *, session=False, scan_flags=("--sequential",)):
    """The real command on a small target; its model refuses connections.

    ``session`` puts it below a process named claude, as in Claude Code. A run
    uses its key more often there, and only then a scan refuses an open one.
    """
    _semgrep(home)
    target = home.path / "target"
    target.mkdir()
    (target / "a.py").write_text("import os\ndef f(x):\n    os.system(x)\n")
    if command == "scan":
        words = ["raptor.py", "scan", "--repo", str(target), "--policy-groups", "secrets",
                 *scan_flags]
    elif command == "codeql":
        words = ["raptor.py", "codeql", "--repo", str(target), "--languages", "python"]
    else:
        words = ["libexec/raptor-audit", "run", str(target), "--out", str(home.path / "audit"),
                 "--budget", "1", "--no-validate", "--max-time", "600"]
    words = [sys.executable, *words]
    if session:
        words[0] = str(home.interpreter)
        claude = home.path / "session/claude"  # Not on PATH.
        claude.parent.mkdir()
        claude.symlink_to(home.interpreter)
        words = [str(claude), "-c", "import subprocess, sys; "
                 "sys.exit(subprocess.call(sys.argv[1:]))", *words]
    return home.run(words)


@pytest.mark.parametrize("command", ["scan", "audit"])
def test_a_real_run_with_a_shared_folder_is_still_refused(home, command):
    done = _real_run(home.make(0o2755), command)
    assert done.returncode != 0 and home.mode() == 0o2755
    assert "Run: chmod 700" in done.stderr and _LINE not in done.stderr
    home.folder.chmod(0o755)
    home.assert_fixed(home.run(_START))


@pytest.mark.wall_budget(90)  # Real commands, start to end.
@pytest.mark.parametrize("command", ["scan", "audit"])
def test_a_real_run_with_an_open_folder_starts(home, command):
    done = _real_run(home.make(0o755), command)
    home.assert_fixed(done, command)
    assert "chmod 700" not in done.stderr


@pytest.mark.parametrize("command", ["scan", "audit"])
@pytest.mark.parametrize("mode", [0o644, 0o664])
def test_a_real_run_names_an_open_config_file(home, command, mode):
    """The file is the user's to change: RAPTOR says how, and leaves it."""
    config = home.make(0o700).folder / "models.json"
    config.chmod(mode)
    done = _real_run(home, command)
    assert done.returncode != 0
    assert f"open to other users (mode {mode:04o}). Run: chmod 600 {config}" in done.stderr
    assert config.stat().st_mode & 0o777 == mode


@pytest.mark.parametrize("attempt", range(3))
def test_a_default_scan_runs_its_packs_side_by_side(home, attempt):
    """No --sequential: launches overlap beside the config and the signing keys."""
    home.make(0o755)
    done = _real_run(home, "scan", scan_flags=())
    home.assert_fixed(done)
    assert "launch protection" not in done.stdout + done.stderr


def test_children_use_the_stand_in_account(home):
    """Also a grandchild that ignores its environment."""
    code = "import subprocess, sys; subprocess.run([sys.executable, '-I', '-c', sys.argv[1]])"
    where = ("import sys; sys.path.insert(0, %r); from core.sandbox import telemetry_mac; "
             "print(telemetry_mac._key_path())" % str(_REPO))
    done = home.run([sys.executable, "-c", code, where])
    assert done.stdout.strip() == str(home.path / ".local/share/raptor/telemetry-mac.key"), done
