"""spatch's own Python does not start from an activated virtual environment."""

import os

from packages.coccinelle import runner


def test_virtual_environments_leave_the_path(tmp_path, monkeypatch):
    system, activated = tmp_path / "usr/bin", tmp_path / "venv/bin"
    system.mkdir(parents=True)
    activated.mkdir(parents=True)
    (tmp_path / "venv/pyvenv.cfg").write_text("home = /usr/bin\n")
    seen = {}
    monkeypatch.setattr("core.sandbox.run", lambda cmd, **kwargs: seen.update(kwargs))
    env = {"PATH": os.pathsep.join(map(str, (activated, system))), "LANG": "C"}
    runner._sandboxed_run(["spatch", "--version"], env=env)
    assert seen["env"] == {"PATH": str(system), "LANG": "C"}
    assert str(activated) in env["PATH"]
