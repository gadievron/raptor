r"""Run ``packages.frida.cli`` inside a sandbox.

Invoked by ``libexec/raptor-frida`` when ``--unsafe-attach`` is NOT
set.  Wraps the CLI subprocess in ``core.sandbox.run()`` with the
``frida`` profile (ptrace allowed). Spawned targets and ``--host``
sessions run in an isolated process view; local attach keeps the host's
(``skip_pid_ns=True``) and is therefore refused beside a live credential.

Network policy depends on target mode:
  * **spawn** (``--target ./binary``): ``block_network=True`` — we
    control the process, no reason to let it reach out.
  * **attach** (``--target <pid|name>``): network untouched — the
    process is already running with whatever connectivity it needs.

Usage (from libexec/raptor-frida)::

    python3 -m packages.frida.sandboxed --spawn --out /tmp/run -- \
        python3 -m packages.frida.cli --target ./victim ...
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.sandbox._pathpin import PythonRuntimeAlias


import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from core.startup.air_gap import refusal

_KNOWN_PYTHON_PREFIXES = ("/usr/", "/opt/", "/home/", "/nix/", "/Users/", "/Library/")


def _find_frida_site() -> str | None:
    """Locate frida's site-packages directory.

    Searches sys.executable first, then follows the ``frida`` CLI
    shebang (covers pipx / venv installs), without initializing frida.
    Returns the site-packages
    directory, or None if frida is not installed.
    """
    import shutil

    def _probe(python: str) -> str | None:
        if not python or not os.path.isfile(python):
            return None
        try:
            from core.security.python_probe import run_python_probe
            # Locate the installed package without executing its __init__ or
            # native extension in this unsandboxed discovery process.
            r = run_python_probe(
                python,
                "import importlib.util; s = importlib.util.find_spec('frida'); "
                "print(s.origin if s and s.submodule_search_locations and s.origin else '')",
                timeout=5,
            )
            if r.returncode == 0 and r.stdout.strip():
                site = Path(os.fsdecode(r.stdout).strip()).resolve().parent.parent
                if site.is_dir():
                    return str(site)
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    result = _probe(sys.executable)
    if result:
        return result

    frida_bin = shutil.which("frida")
    if not frida_bin:
        return None
    try:
        with open(frida_bin, encoding="utf-8") as f:
            shebang = f.readline(256).strip()
        if shebang.startswith("#!"):
            parts = shebang[2:].strip().split()
            if not parts:
                return None
            python = parts[0]
            if not any(python.startswith(p) for p in _KNOWN_PYTHON_PREFIXES):
                return None
            return _probe(python)
    except OSError:
        pass
    return None


def _flag_value(cmd: list[str], flag: str) -> str | None:
    """Last value of *flag* in argv, accepting both ``--flag value``
    and ``--flag=value`` (argparse takes the last occurrence)."""
    value: str | None = None
    for i, token in enumerate(cmd):
        if token == flag and i + 1 < len(cmd):
            value = cmd[i + 1]
        elif token.startswith(flag + "="):
            value = token.split("=", 1)[1]
    return value


def _isolated_view_available() -> bool:
    """True where the sandbox can give frida its own pid and mount view."""
    if sys.platform != "linux":
        return False
    from core.sandbox.probes import check_mount_available
    return bool(check_mount_available())


def main() -> int:
    argv = sys.argv[1:]

    spawn_mode = False
    out_dir = None
    cmd_start = None

    i = 0
    while i < len(argv):
        if argv[i] == "--spawn":
            spawn_mode = True
            i += 1
        elif argv[i] == "--out" and i + 1 < len(argv):
            out_dir = argv[i + 1]
            i += 2
        elif argv[i] == "--":
            cmd_start = i + 1
            break
        else:
            i += 1

    if cmd_start is None or cmd_start >= len(argv):
        print("usage: python3 -m packages.frida.sandboxed "
              "[--spawn] --out DIR -- CMD...", file=sys.stderr)
        return 2

    cmd = argv[cmd_start:]

    try:
        from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE, SandboxSetupError, run as sandbox_run
    except ImportError as exc:
        print(f"Fatal: core.sandbox not importable: {exc}", file=sys.stderr)
        print("Refusing to run frida unsandboxed. Fix the installation "
              "or use --unsafe-attach explicitly.", file=sys.stderr)
        return 1

    # Hard RAPTOR_DIR lookup (KeyError when unset — configuration
    # error): this value becomes the child's PYTHONPATH, i.e. its
    # sys.path, where a guessed anchor is most dangerous.
    from core.paths import raptor_dir
    raptor_root = str(raptor_dir())
    tool_paths: list[str | PythonRuntimeAlias] = [raptor_root]
    pypath_parts = [raptor_root]

    frida_site = _find_frida_site()
    if frida_site:
        pypath_parts.append(frida_site)
        tool_paths.append(frida_site)

    from core.sandbox.python_paths import python_runtime_tool_paths
    from core.sandbox.tool_folders import file_folder, program_folder
    for p in python_runtime_tool_paths():
        if p not in tool_paths:
            tool_paths.append(p)

    # Operator-supplied inputs live at arbitrary paths outside the
    # default readable set; under restrict_reads the CLI would fail
    # before any hook loads: hook sources (--script JS, --sink-watch
    # sinks/attack-paths JSON) and --stdin PoC input with an
    # "unreadable file" error, and a spawn-target binary
    # (--target /path/to/bin) with frida's PermissionDeniedError.
    # Grant each file's parent directory — the target may also
    # dlopen sibling libraries.
    for flag in ("--script", "--sink-watch", "--stdin", "--target"):
        value = _flag_value(cmd, flag)
        if not value:
            continue
        value_path = Path(value)
        if flag == "--target" and not value_path.is_file():
            continue  # PID / process name / bundle id, not a path
        grant = program_folder if flag == "--target" else file_folder
        parent = grant(value_path.resolve())
        if parent not in tool_paths:
            tool_paths.append(parent)

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "TERM": "dumb",
        "RAPTOR_DIR": raptor_root,
    }
    if pypath_parts:
        env["PYTHONPATH"] = ":".join(pypath_parts)

    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)

    # restrict_reads carries the fileless-exec seccomp deny; the frida
    # profile carves memfd_create back out of it (agent injection
    # writes frida-agent.so into a memfd and the target dlopen-maps it
    # from /proc/self/fd — the wholesale deny aborts every spawn/attach
    # at injection). Consented-instrumentation rationale and the
    # execveat arm that stays: core/sandbox/seccomp.py,
    # _make_seccomp_preexec docstring.
    #
    # Spawned targets and remote servers need no host process view, so they
    # run in the isolated one: that is the only shape a launch beside a live
    # models config accepts. Its environment filter drops the names below, so
    # bind them on the command line. Local attach needs the host's pids.
    view: dict[str, bool] = {"skip_pid_ns": True, "skip_mount_ns": True}
    remote_host = _flag_value(cmd, "--host")
    remote = remote_host is not None
    if remote_host is not None and (refused := refusal("--host: a Frida server cannot be reached, so it is")):
        print(f"raptor-frida: {refused}", file=sys.stderr)
        return SANDBOX_ENGAGE_EXIT_CODE
    if (spawn_mode or remote) and _isolated_view_available():
        view = {"require_fresh_procfs": True}
        cmd = ["/usr/bin/env",
               *(f"{name}={env[name]}" for name in ("RAPTOR_DIR", "PYTHONPATH")
                 if name in env),
               *cmd]
    elif _files_open_to_a_session():
        print("raptor-frida: This kernel has no Landlock, so for this target the sandbox cannot "
              "limit which files Frida and the hook script use. In an agent session RAPTOR does "
              "not accept that.\n"
              + ("" if spawn_mode else
                 "  If you can, let RAPTOR start the program: --target /path/to/program\n")
              + "  To run it as it is, use your own terminal, outside the agent session:\n"
              f"    {_raptor_command(cmd)}", file=sys.stderr)
        return SANDBOX_ENGAGE_EXIT_CODE
    local_attach = not (spawn_mode or remote or "--usb" in cmd)
    streams, relays = _relay_terminal_output()
    try:
        result = _launch(sandbox_run, cmd, view, spawn_mode, out_dir, env,
                         tool_paths, streams)
    except SandboxSetupError as exc:
        from core.security.log_sanitisation import escape_nonprintable
        print("raptor-frida: The sandbox did not start: "
              + escape_nonprintable(str(exc), preserve_newlines=True), file=sys.stderr)
        if local_attach and "isolated process view" in str(exc):
            print("  Attaching needs a view of all your processes. RAPTOR does not give that to "
                  "a sandboxed program while you have a models config or signing key.\n"
                  + _attach_advice(cmd), file=sys.stderr)
        return SANDBOX_ENGAGE_EXIT_CODE
    finally:
        for relay in relays:
            relay.stdin.close()
            relay.wait()
    if result.returncode and out_dir and local_attach:
        reason = _how_the_sandbox_stopped_it(out_dir)
        target = _flag_value(cmd, "--target") or ""
        if reason and "/" in target and not Path(target).exists():
            # A path with a mistake in it was taken for the name of a program.
            from core.security.log_sanitisation import sanitise_for_terminal
            print(f"raptor-frida: There is no file {sanitise_for_terminal(target)}. Check the path "
                  "of --target.", file=sys.stderr)
        elif reason:
            print(f"raptor-frida: {reason}\n{_attach_advice(cmd)}", file=sys.stderr)
    return result.returncode


def _files_open_to_a_session() -> bool:
    """Whether an agent session asks for a sandbox that cannot limit files.

    Only for a sandbox that keeps the computer's own view of files and
    processes. There Landlock alone limits files.
    """
    if sys.platform != "linux":
        return False
    from core.sandbox.landlock import check_landlock_available
    from core.security.operator_folders import in_agent_session
    return not check_landlock_available() and in_agent_session()


def _raptor_command(cmd: list[str], *extra: str) -> str:
    """The user's ``raptor frida`` command for the CLI command *cmd*."""
    from core.security.log_sanitisation import sanitise_for_terminal
    options = cmd[cmd.index("packages.frida.cli") + 1:]
    if "--out" in options:  # Added by the wrapper. A new run gets a folder of its own.
        at = options.index("--out")
        del options[at:at + 2]
    command = shlex.join([str(Path(__file__).resolve().parents[2] / "bin" / "raptor"),
                          "frida", *extra, *options])
    return sanitise_for_terminal(command, max_len=8000)


def _how_the_sandbox_stopped_it(out_dir: str) -> str:
    """Why Frida could not attach, if the record of the run points to the sandbox, or ""."""
    from core.json import load_json
    run = load_json(Path(out_dir) / "metadata.json", max_bytes=1024 * 1024)
    error = str(run.get("error")) if isinstance(run, dict) else ""
    if sys.platform != "linux":
        return ""
    if error.startswith("ProcessNotFoundError: unable to find process with name "):
        from core.sandbox.landlock import check_landlock_available
        return ("Inside its sandbox Frida cannot see your other programs, so RAPTOR cannot say "
                "whether one with this name is running." if check_landlock_available() else "")
    # The record has the process only after an attach, but the refusal names it.
    refused = re.match(r"PermissionDeniedError\b.*\bpid (\d+)", error)
    try:  # For another user's process the sandbox is not the reason.
        if refused is None or os.stat(f"/proc/{refused[1]}").st_uid != os.geteuid():
            return ""
    except OSError:
        return ""
    return "Frida runs in a sandbox and may not attach to a process outside it."


def _attach_advice(cmd: list[str]) -> str:
    """What the user can do instead of a local attach in the sandbox."""
    from core.security.operator_folders import in_agent_session
    from .platform import _linux_ptrace_scope
    where = ("run this in your own terminal, outside the agent session" if in_agent_session()
             else "run")
    lines = [
        "  To keep the sandbox, let RAPTOR start the program: --target /path/to/program",
        "  --unsafe-attach attaches without a sandbox. Frida and the hook script can then "
        "use your files, keys and network as you can.",
        f"  To do that, {where}:",
        f"    {_raptor_command(cmd, '--unsafe-attach')}"]
    scope = _linux_ptrace_scope()
    if scope in (1, 2):
        lines.append(
            f"  This computer also limits attaching for all programs (kernel.yama.ptrace_scope "
            f"is {scope}). See \"Linux\" in docs/frida.md.")
    elif scope == 3:
        lines.append("  It will not work either while kernel.yama.ptrace_scope is 3.")
    return "\n".join(lines)


def _relay_terminal_output():
    """Give the child pipes where our output is a terminal.

    A launch beside a live credential never receives the operator's terminal.
    ``cat`` copies the pipes, in its own session so that Ctrl-C reaches frida
    first and its last lines still print.
    """
    streams: dict[str, object] = {}
    relays: list[subprocess.Popen] = []
    if sys.platform != "linux":
        return streams, relays
    for name, descriptor in (("stdout", 1), ("stderr", 2)):
        if os.isatty(descriptor):
            relay = subprocess.Popen(
                ["/usr/bin/env", "cat"], stdin=subprocess.PIPE,
                stdout=descriptor, start_new_session=True)
            relays.append(relay)
            streams[name] = relay.stdin
    return streams, relays


def _launch(sandbox_run, cmd, view, spawn_mode, out_dir, env, tool_paths, streams):
    return sandbox_run(
        cmd,
        profile="frida",
        **view,
        **streams,
        fake_home=True,
        block_network=spawn_mode,
        output=out_dir,
        restrict_reads=True,
        caller_label="frida",
        env=env,
        tool_paths=tool_paths or None,
    )


if __name__ == "__main__":
    from core.startup.config_folder import at_process_start
    at_process_start()
    sys.exit(main())
