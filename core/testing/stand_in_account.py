"""An interpreter for which this user's account home is a test folder.

Some of RAPTOR's keys live below the home in the account file, whatever HOME
says, and RAPTOR must not offer a way to move them. A test that starts the real
commands would read or create the real user's key there. So the test starts them
with its own virtual environment, whose site folder changes the lookup. Every
Python that RAPTOR starts through ``sys.executable`` or ``PATH`` is the same
environment, also with ``-I``. Nothing in the product knows about this.
"""

from __future__ import annotations

import site
import sys
import sysconfig
import venv
from pathlib import Path

_HOOK = '''\
import os, pwd
_getpwuid = pwd.getpwuid
def getpwuid(uid):
    entry = _getpwuid(uid)
    if uid != os.getuid():
        return entry
    return pwd.struct_passwd((*entry[:5], {home!r}, *entry[6:]))
pwd.getpwuid = getpwuid
'''


def stand_in_interpreter(folder: Path, home: Path) -> Path:
    """Create the environment in *folder*; return its ``python3``."""
    venv.EnvBuilder(with_pip=False, symlinks=True).create(folder)
    packages = next(folder.glob("lib/python*/site-packages"))
    (packages / "stand_in_account.py").write_text(_HOOK.format(home=str(home)))
    used = dict.fromkeys([*site.getsitepackages(), sysconfig.get_path("purelib"),
                          sysconfig.get_path("platlib")])
    if site.ENABLE_USER_SITE:
        used[site.getusersitepackages()] = None
    (packages / "stand_in.pth").write_text(
        "import stand_in_account\n" + "".join(
            f"import site; site.addsitedir({path!r})\n" for path in used if Path(path).is_dir()))
    return folder / "bin" / Path(sys.executable).name
