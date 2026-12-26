"""The exact hostile-header test owns files across setup and body refusals.

These source-bound checks stop at generator construction. They qualify file
ownership, not harness generation, compilation or actual disk exhaustion.
"""

import ast
import copy
import errno
import hashlib
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest

import pytest


_SETUP_COMPONENT_SHA256 = "0594c0d30509ece6015f00d12a74516e7d8d7061f9f59b61182fc98818c839a2"


def _setup_component(text):
    owners = [n for n in ast.parse(text).body
              if isinstance(n, ast.ClassDef) and n.name == "TestHarnessGenerator"]
    assert len(owners) == 1, "header fixture owner missing or ambiguous"
    methods = [n for n in owners[0].body if isinstance(n, ast.FunctionDef)
               and n.name == "test_fallback_gates_hostile_header_filename"]
    assert len(methods) == 1, "header fixture method missing or ambiguous"
    method = copy.deepcopy(methods[0])
    assert not method.decorator_list
    body = method.body
    if (body and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        body = body[1:]  # The docstring is not setup behavior.
    assert len(body) == 1 and isinstance(body[0], ast.With), "header setup owner shape changed"
    context = body[0]
    boundaries = [i for i, n in enumerate(context.body)
                  if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                  and isinstance(n.value.func, ast.Name) and n.value.func.id == "HarnessGenerator"]
    assert len(boundaries) == 1, "header setup boundary missing or ambiguous"
    context.body = context.body[:boundaries[0] + 1]
    method.body = [context]
    # Bind every executed node, including definition metadata and owner cleanup.
    component = ast.dump(method, include_attributes=False)
    assert hashlib.sha256(component.encode()).hexdigest() == _SETUP_COMPONENT_SHA256, (
        "executed header setup component changed"
    )
    return method


@pytest.mark.parametrize("mode", ["first-error", "second-error", "body-error", "body-interrupt"])
def test_header_scope_retires_setup_files(mode, tmp_path):
    source = Path(__file__).resolve().parents[3] / "packages/fuzzing/tests/test_harness_generator.py"
    text = source.read_text()
    method = _setup_component(text)
    roots, writes, boundaries = [], [], []
    failure = (KeyboardInterrupt("owned header body interruption") if mode == "body-interrupt"
               else OSError(errno.ENOSPC, "owned header setup refusal") if mode.endswith("error") and mode != "body-error"
               else RuntimeError("owned header body refusal"))

    class HeaderPath(type(Path())):
        def write_text(self, data, *args, **kwargs):
            writes.append(self.name)
            selected = ((mode == "first-error" and len(writes) == 1)
                        or (mode == "second-error" and len(writes) == 2))
            if selected:
                boundaries.append("write")
                raise failure
            return super().write_text(data, *args, **kwargs)

    def directory():
        owned = tempfile.TemporaryDirectory(prefix="headers-", dir=tmp_path)
        roots.append(Path(owned.name))
        return owned

    def generator(*args, **kwargs):
        assert mode.startswith("body-")
        boundaries.append("body")
        assert len(writes) == 2 and len(list(roots[0].iterdir())) == 2
        raise failure

    def forbidden(*args, **kwargs):
        pytest.fail("unreviewed harness behavior reached")

    namespace = {"Path": HeaderPath, "tempfile": SimpleNamespace(TemporaryDirectory=directory),
                 "HarnessGenerator": generator, "HarnessSpec": forbidden}
    exec(compile(ast.Module(body=[method], type_ignores=[]), str(source), "exec"), namespace)
    try:
        with pytest.raises(type(failure)) as caught:
            namespace[method.name](unittest.TestCase())
        assert caught.value is failure
        assert boundaries == (["body"] if mode.startswith("body-") else ["write"])
        assert len(writes) == (1 if mode == "first-error" else 2)
        assert len(roots) == 1 and not roots[0].exists(), "header owner leaked setup files"
    finally:
        # Observe owner cleanup above, before this independent rescue.
        for root in roots:
            shutil.rmtree(root, ignore_errors=True)


@pytest.mark.parametrize("change", ["docstring", "later-generator-assertion"])
def test_header_setup_does_not_pin_unexecuted_source(tmp_path, monkeypatch, change):
    source = Path(__file__).resolve().parents[3] / "packages/fuzzing/tests/test_harness_generator.py"
    text = source.read_text()
    if change == "docstring":
        candidate = text.replace("The target header's FILENAME", "The reviewed target header's FILENAME", 1)
    else:
        candidate = text.replace('self.assertNotIn("backdoor", harness.source_code)',
                                 'self.assertNotIn("another-owned-marker", harness.source_code)')
    assert candidate != text
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    test_header_scope_retires_setup_files("body-error", tmp_path)


@pytest.mark.parametrize("change", ["duplicate-owner", "duplicate-method", "owner-context-changed"])
def test_header_setup_rejects_ambiguous_or_changed_component(tmp_path, monkeypatch, change):
    source = Path(__file__).resolve().parents[3] / "packages/fuzzing/tests/test_harness_generator.py"
    text = source.read_text()
    owner = next(n for n in ast.parse(text).body if isinstance(n, ast.ClassDef)
                 and n.name == "TestHarnessGenerator")
    method = next(n for n in owner.body if isinstance(n, ast.FunctionDef)
                  and n.name == "test_fallback_gates_hostile_header_filename")
    if change == "duplicate-owner":
        candidate = text + "\n" + ast.get_source_segment(text, owner) + "\n"
    elif change == "duplicate-method":
        lines = text.splitlines(keepends=True)
        duplicate = "\n".join("    " + line for line in ast.get_source_segment(text, method).splitlines()) + "\n"
        candidate = "".join(lines[:method.end_lineno]) + duplicate + "".join(lines[method.end_lineno:])
    else:
        candidate = text.replace("with tempfile.TemporaryDirectory() as raw:",
                                 "with forbidden_owner() as raw:", 1)
    assert candidate != text
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    with pytest.raises(AssertionError):
        test_header_scope_retires_setup_files("body-error", tmp_path)


@pytest.mark.parametrize("change", ["default", "decorator"])
def test_header_setup_rejects_definition_effects_before_execution(tmp_path, monkeypatch, change):
    source = Path(__file__).resolve().parents[3] / "packages/fuzzing/tests/test_harness_generator.py"
    text = source.read_text()
    name = "def test_fallback_gates_hostile_header_filename(self):"
    replacement = ("def test_fallback_gates_hostile_header_filename(self, extra=forbidden()):"
                   if change == "default" else "@forbidden()\n    " + name)
    candidate = text.replace(name, replacement, 1)
    assert candidate != text
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    with pytest.raises(AssertionError):
        test_header_scope_retires_setup_files("body-error", tmp_path)
