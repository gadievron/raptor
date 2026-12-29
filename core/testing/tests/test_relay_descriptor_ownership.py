"""Relay fixture streams close before unittest removes their paths after IO failure."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

_CHILD_TEMPLATE = r"""import ast
import builtins
import errno
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import weakref

ROOT = Path(os.environ["RELAY_ROOT"])
SOURCE = ROOT / "packages/autonomous/tests/test_relay_handler_scoping.py"
METHOD = os.environ["RELAY_METHOD"]
TEXT = SOURCE.read_text()
assert hashlib.sha256(TEXT.encode()).hexdigest() == "@RELAY_SOURCE_SHA256@"
CLS = next(n for n in ast.parse(TEXT).body if isinstance(n, ast.ClassDef) and n.name == "RelayHandlerLiveTests")
NODE = next(n for n in CLS.body if isinstance(n, ast.FunctionDef) and n.name == METHOD)
PINS = {'_fake_binary': '1f61a964cbef8ab3019acb907f4ff0ab89cb5c3e336f95464598943fd07b7904', '_one_finding_sarif': 'b501ba54034b9e95deb65067775e99773714ece9775653ec7be534472482a6c1'}
assert hashlib.sha256(ast.get_source_segment(TEXT, NODE).encode()).hexdigest() == PINS[METHOD]
assert not NODE.decorator_list
META = {}

def refuse(*args, **kwargs):
    raise OSError(errno.ENOSPC, "owned relay first write refusal")

def factory(*args, **kwargs):
    assert "dir" not in kwargs
    handle = tempfile.NamedTemporaryFile(*args, dir=os.environ["RELAY_DATA"], **kwargs)
    st = os.fstat(handle.fileno())
    META.update(ref=weakref.ref(handle), fd=handle.fileno(), name=handle.name, identity=(st.st_dev, st.st_ino))
    handle.write = refuse
    return handle

IMPORT = builtins.__import__
def private_import(name, *args, **kwargs):
    if name == "tempfile":
        return SimpleNamespace(NamedTemporaryFile=factory)
    return IMPORT(name, *args, **kwargs)

NS = {"__builtins__": dict(vars(builtins), __import__=private_import), "Path": Path, "os": os}
exec(compile(ast.Module(body=[NODE], type_ignores=[]), str(SOURCE), "exec"), NS)
NATIVE = NS[METHOD]

class TestNativeFailure(unittest.TestCase):
    def test_first_write(self):
        self.addCleanup(self.observe_after_path_cleanup)
        NATIVE(self)

    def observe_after_path_cleanup(self):
        result = self._outcome.result
        exact = [entry for info in result._excinfo for entry in info.traceback if entry.frame.code.raw is NATIVE.__code__]
        retained = len(exact) == 1 and exact[0].frame.f_locals["handle"] is META["ref"]()
        try:
            os.fstat(META["fd"])
        except OSError as exc:
            consumed = exc.errno == errno.EBADF
        else:
            consumed = False
        record = {"method": METHOD, "native_traceback_retains_handle": retained, "fd_consumed": consumed, "stream_closed": META["ref"]().closed, "pathname_removed": not Path(META["name"]).exists(), "result_type": type(result).__module__ + "." + type(result).__qualname__}
        Path(os.environ["RELAY_OBSERVATION"]).write_text(json.dumps(record, indent=2) + "\n")
        META["ref"]().close()
"""


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate launch catalogue field")
    return fields


def _failure_case() -> str:
    catalogue = Path(__file__).resolve().with_name("data") / "cli_launch_contracts.json"
    sources = json.loads(
        catalogue.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields,
    )["sources"]
    digest = sources["packages/autonomous/tests/test_relay_handler_scoping.py"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Invalid source digest for the relay fixture")
    return _CHILD_TEMPLATE.replace("@RELAY_SOURCE_SHA256@", digest)


@pytest.mark.parametrize("method", ["_fake_binary", "_one_finding_sarif"])
def test_relay_descriptor_closes_before_path_cleanup(method, tmp_path):
    root = Path(__file__).resolve().parents[3]
    child = tmp_path / "test_native_failure.py"
    child.write_text(_failure_case())
    for name in ("data", "home", "tmp"):
        (tmp_path / name).mkdir()
    observation = tmp_path / "observation.json"
    report = tmp_path / "result.xml"
    env = dict(
        os.environ,
        PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
        HOME=str(tmp_path / "home"),
        TMPDIR=str(tmp_path / "tmp"),
        RELAY_METHOD=method,
        RELAY_ROOT=str(root),
        RELAY_DATA=str(tmp_path / "data"),
        RELAY_OBSERVATION=str(observation),
    )
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "pytest",
            "--noconftest",
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:faulthandler",
            str(child) + "::TestNativeFailure::test_first_write",
            "--basetemp=" + str(tmp_path / "pytest-tmp"),
            "--junitxml=" + str(report),
            "-q",
        ],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 1, (result.stdout, result.stderr)
    cases = ET.parse(report).findall(".//testcase")
    assert len(cases) == 1 and len(cases[0].findall("failure")) == 1
    assert not cases[0].findall("error") and not cases[0].findall("skipped")
    assert "owned relay first write refusal" in cases[0].find("failure").text
    assert json.loads(observation.read_text()) == {
        "method": method,
        "native_traceback_retains_handle": True,
        "fd_consumed": True,
        "stream_closed": True,
        "pathname_removed": True,
        "result_type": "_pytest.unittest.TestCaseFunction",
    }
    assert not list((tmp_path / "data").iterdir())
