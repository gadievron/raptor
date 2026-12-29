"""Read the reviewed tempfile factory exercise for the isolated path tests."""

import ast
from contextlib import ExitStack
import errno
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
from types import FunctionType

import pytest

from core.testing.module_views import module_function_view
from core.testing.tempdirs import private_tempfile_module


def _load_factory(root: Path) -> FunctionType:
    """Compile the undecorated factory exercise in its original private namespace."""
    source = root / "core/testing/tests/test_tempfile_views.py"
    data = source.read_bytes()
    assert hashlib.sha256(data).hexdigest() == "e7ca53ee28e5c30ab22b0d23de1c2c8f78c7c2551934e84b3f5abc6cb5896b2d"
    tree = ast.parse(data)
    node = next(
        n for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and n.name == "test_real_factory_obeys_private_root_and_releases_resources"
    )
    node.decorator_list = []
    namespace = {
        "pytest": pytest,
        "tempfile": tempfile,
        "Path": Path,
        "os": os,
        "errno": errno,
        "module_function_view": module_function_view,
        "private_tempfile_module": private_tempfile_module,
        "ExitStack": ExitStack,
        "shutil": shutil,
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(source), "exec"), namespace)
    original = namespace[node.name]
    assert isinstance(original, FunctionType)
    return original
