"""Read source shebangs only: no env/interpreter/target script executes."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.languages as module
from core.inventory.languages import detect_language_from_shebang

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/languages.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_ENV_UNSET_ROOT"), os.getenv("ANALYSIS_ENV_UNSET_SHA"))


def _observe(tmp_path, line):
    path = tmp_path / "launcher"
    path.write_bytes(line + b"\n")
    public = detect_language_from_shebang(str(path))
    private = module._parse_shebang(line + b"\n")
    return public, private


def test_env_unset_variable_name_cannot_be_a_python_interpreter_hint(tmp_path):
    public, private = _observe(tmp_path, b"#!/usr/bin/env -S -u python node")
    assert public is None
    assert private is None


@pytest.mark.parametrize("line", [
    b"#!/usr/bin/env -S -u python node",
    b"#!/usr/bin/env -S --unset python node",
    b"#!/usr/bin/env -S -u ruby python3",
    b"#!/usr/bin/env -S --unset node ruby",
    b"#!/usr/bin/env -S -i -u python3.12 node",
    b"#!/usr/bin/env -S -u python -u ruby node",
], ids=["short", "long", "ruby-variable", "node-variable", "versioned-variable", "repeated"])
def test_unsupported_operand_taking_env_options_refuse_known_wrong_hint(tmp_path, line):
    public, private = _observe(tmp_path, line)
    assert public is None
    assert private is None


@pytest.mark.parametrize("line,expected", [
    (b"#!/usr/bin/python3 -u", "python"),
    (b"#!/usr/bin/env python3", "python"),
    (b"#!/usr/bin/env -S python3 -u", "python"),
    (b"#!/usr/bin/env -S python3 --unset", "python"),
    (b"#!/usr/bin/env -S --unset=python node", None),
    (b"#!/usr/bin/env -S -upython node", "javascript"),
    (b"#!/usr/bin/env -S -i ruby", "ruby"),
    (b"#!/usr/bin/env -S -- node", "javascript"),
    (b"#!/usr/bin/env -S FLAG=owned python3", "python"),
    (b"#!/usr/bin/env -S -u unknown-command", None),
], ids=["direct-python-flag", "plain-env", "interpreter-short-flag", "interpreter-long-flag",
        "attached-long-unset", "attached-short-unset", "flag-without-operand", "separator",
        "prior-closed-assignment", "missing-command"])
def test_existing_interpreter_and_closed_assignment_hints_preserved(tmp_path, line, expected):
    public, private = _observe(tmp_path, line)
    assert public == expected
    assert private == expected


def test_non_shebang_and_probe_width_remain_unchanged(tmp_path):
    public, private = _observe(tmp_path, b"python node")
    assert public is None and private is None
    path = tmp_path / "bounded"
    path.write_bytes(b"not a shebang" + b"x" * 200 + b"\n#!/usr/bin/python3\n")
    assert detect_language_from_shebang(str(path)) is None


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
