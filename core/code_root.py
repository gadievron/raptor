"""Run RAPTOR code where RAPTOR's own folder cannot be listed.

usage: code_root.py [--parent-proxy] <script.py> [arguments...]
       code_root.py [--parent-proxy] -m <module> [arguments...]

--parent-proxy: the launcher put this process behind its own egress proxy; use it.

Python finds a package by listing the folder that contains it. A sandboxed
RAPTOR child may read ``core/`` and ``packages/`` but not the folder above them,
which also holds earlier results and local settings. So both packages are loaded
from beside this file first; everything below them then imports as usual.
"""

import sys

if __name__ == "__main__" and not sys.flags.safe_path:
    # Python put this file's folder first; core/logging and others there would
    # hide the standard modules of the same name.
    del sys.path[0]

import importlib.util
import os
import runpy


def _load_package(name: str, folder: str) -> None:
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(folder, "__init__.py"), submodule_search_locations=[folder])
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {name} from {folder}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)


def main() -> None:
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    for name in ("core", "packages"):
        _load_package(name, os.path.join(root, name))
    del sys.argv[0]
    if sys.argv[0] == "--parent-proxy":
        del sys.argv[0]
        from core.http.egress_backend import use_parent_proxy
        use_parent_proxy()
    if sys.argv[0] == "-m":
        del sys.argv[0]
        runpy.run_module(sys.argv[0], run_name="__main__", alter_sys=True)
    else:
        runpy.run_path(sys.argv[0], run_name="__main__")


if __name__ == "__main__":
    main()
