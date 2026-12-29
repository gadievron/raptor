"""Run a command below a front end of its own, with real processes.

``front_end.py [--name claude|codex] [--folder F] [--output O] -- COMMAND...``

With another name, such as ``terminal``, there is no session.

What a session may use is read from the environment its outermost front end
was started with. The tests themselves often run below one. This script
therefore leaves that process tree first, and then starts a shell under the
front end's name, with the start folders as bin/raptor sets them. Standard
streams, working folder and exit code are those of the command.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile
import time


def _below(name: str, command: list[str], folders: dict[str, str]) -> int:
    from core.security import operator_folders as rules
    with tempfile.TemporaryDirectory(prefix="front-end-") as folder:
        program = Path(folder) / name
        program.symlink_to(os.path.realpath("/bin/sh"))
        child = os.fork()
        if child == 0:
            # As bin/raptor does: this process becomes the front end.
            variables = {key: rules._start_value(str(os.getpid()), path)
                         for key, path in folders.items()}
            environment = {key: value for key, value in os.environ.items()
                           if key not in rules._SESSION_VARIABLES}
            if name.startswith(("claude", "codex")):
                environment["CLAUDECODE"] = "1"
            # Not the shell's last command, which it would run in its own place.
            os.execve(program, [str(program), "-c", '"$@"; code=$?; exit $code',
                                "sh", *command],
                      {**environment, **variables})
        return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from core.security import operator_folders as rules
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", default="claude")
    parser.add_argument("--folder", default="")
    parser.add_argument("--output", default="")
    parser.add_argument("command", nargs="+")
    arguments = parser.parse_args()
    folders = dict(zip(rules._START_VARIABLES, (arguments.folder, arguments.output),
                       strict=True))
    reading, writing = os.pipe()
    if os.fork() == 0:
        os.close(reading)
        os.setsid()
        middle = os.getpid()
        if os.fork():
            os._exit(0)
        while os.getppid() == middle:
            time.sleep(0.01)
        code = 125
        try:
            code = _below(arguments.name, arguments.command, folders)
        finally:
            os.write(writing, b"%d" % (code & 0xFF))
            os._exit(0)
    os.close(writing)
    os.wait()
    with open(reading, "rb") as stream:
        answer = stream.read()
    return int(answer or 125)


if __name__ == "__main__":
    sys.exit(main())
