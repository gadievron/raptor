"""spatch's own Python does not start from an activated virtual environment."""

import os

from packages.coccinelle import runner


def test_virtual_environments_leave_the_path(tmp_path):
    system, activated = tmp_path / "usr/bin", tmp_path / "venv/bin"
    system.mkdir(parents=True)
    activated.mkdir(parents=True)
    (tmp_path / "venv/pyvenv.cfg").write_text("home = /usr/bin\n")
    env = {"PATH": os.pathsep.join(map(str, (activated, system))), "LANG": "C"}
    runner._own_environment(env, tmp_path)
    assert (env["PATH"], env["LANG"]) == (str(system), "C")
