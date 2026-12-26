"""Separately compiled early setup component; native skip guard is untouched."""

import ast
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import pytest

ROOT = Path(__file__).resolve().parents[3]
SETUP_COMPONENT_PIN = "856728cd952dd8d43b93c281386207acadb0b4a2d9710ef709392bae8aca4e1f"


def _exercise(tmp_path, refusal, expected_removed):
    source = ROOT / "packages/openant/tests/test_recovery_pinned_contract.py"
    text = source.read_text()
    tree = ast.parse(text)
    owners_found = [n for n in tree.body
                    if isinstance(n, ast.ClassDef) and n.name == "TestRecoveryPinnedContract"]
    assert len(owners_found) == 1, "setup owner missing or ambiguous"
    native_class = owners_found[0]
    methods = [n for n in native_class.body
               if isinstance(n, ast.FunctionDef) and n.name == "setUpClass"]
    assert len(methods) == 1, "setup method missing or ambiguous"
    native = methods[0]
    assert len(native_class.decorator_list) == 1  # Never evaluated or copied.
    method = copy.deepcopy(native)
    boundaries = [i for i, n in enumerate(method.body)
                  if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                  and ast.unparse(n.value.func) == "cls.scan_dir.mkdir"]
    assert len(boundaries) == 1, "setup boundary missing or ambiguous"
    method.body = method.body[:boundaries[0] + 1]
    # Include the executed definition header/defaults/decorators as well as setup.
    component = ast.dump(method, include_attributes=False)
    assert hashlib.sha256(component.encode()).hexdigest() == SETUP_COMPONENT_PIN, (
        "executed setup component changed"
    )
    owners = []
    calls = []
    failure = OSError("owned recovery component mkdir refusal")

    class SetupBoundary(Exception):
        pass

    class OwnedPath(type(Path())):
        def mkdir(self, *args, **kwargs):
            assert len(owners) == 1 and self == Path(owners[0].name) / "scan"
            calls.append(str(self))
            if refusal:
                raise failure
            super().mkdir(*args, **kwargs)
            assert self.is_dir()
            raise SetupBoundary(
                "actual mkdir completed; later writes and integration not executed"
            )

    def temporary_directory(*args, **kwargs):
        assert not args and not kwargs
        owner = tempfile.TemporaryDirectory(dir=tmp_path)
        owners.append(owner)
        return owner

    def forbidden(self):
        raise AssertionError("test body reached after failed setup component")

    namespace = {
        "tempfile": SimpleNamespace(TemporaryDirectory=temporary_directory),
        "Path": OwnedPath,
    }
    exec(
        compile(ast.Module(body=[method], type_ignores=[]), str(source), "exec"),
        namespace,
    )
    case = type(
        "RecoverySetupComponent",
        (unittest.TestCase,),
        {
            "setUpClass": namespace["setUpClass"],
            "test_boundary": forbidden,
            "__module__": __name__,
        },
    )

    class Result(unittest.TestResult):
        def addError(self, test, err):
            self.actual_error = err[1]
            super().addError(test, err)

    result = Result()
    try:
        unittest.TestSuite([case("test_boundary")]).run(result)
        assert result.testsRun == 0 and len(result.errors) == 1 and not result.failures
        assert len(owners) == 1 and len(calls) == 1
        assert (
            "owned recovery component mkdir refusal"
            if refusal
            else "actual mkdir completed"
        ) in result.errors[0][1]
        assert (
            (result.actual_error is failure)
            if refusal
            else isinstance(result.actual_error, SetupBoundary)
        )
        assert case._classSetupFailed and not case._class_cleanups
        root = Path(owners[0].name)
        assert (not root.exists()) is expected_removed
        if not expected_removed:
            assert root.is_dir()
        (tmp_path / "observation.json").write_text(
            json.dumps(
                {
                    "refusal": refusal,
                    "directory_removed_before_rescue": expected_removed,
                    "real_unittest_class_setup_error": True,
                    "test_bodies_run": result.testsRun,
                    "scope": "synthetic pinned early setup component only; native guard unevaluated and unchanged; no class admission, external checkout or integration execution",
                }
            )
            + "\n"
        )
    finally:
        case.doClassCleanups()
        for owner in owners:
            owner.cleanup()


@pytest.mark.parametrize(
    "refusal", [False, True], ids=["mkdir-boundary", "mkdir-error"]
)
def test_recovery_setup_component_ownership(tmp_path, refusal):
    _exercise(tmp_path, refusal, True)


@pytest.mark.parametrize("change", ["comment", "later-integration-write"])
def test_setup_ownership_does_not_pin_unexecuted_source(tmp_path, monkeypatch, change):
    source = ROOT / "packages/openant/tests/test_recovery_pinned_contract.py"
    text = source.read_text()
    if change == "comment":
        candidate = text.replace("        cls._td = tempfile.TemporaryDirectory()",
                                 "        # Owned setup comment.\n        cls._td = tempfile.TemporaryDirectory()", 1)
    else:
        candidate = text.replace("driver.write_text(_DRIVER, encoding=\"utf-8\")",
                                 "driver.write_text(UNEXECUTED_DRIVER, encoding=\"utf-8\")", 1)
    assert candidate != text
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    _exercise(tmp_path, True, True)


@pytest.mark.parametrize("change", ["duplicate-owner", "duplicate-method", "cleanup-removed"])
def test_setup_selection_refuses_ambiguity_or_changed_executed_component(tmp_path, monkeypatch, change):
    source = ROOT / "packages/openant/tests/test_recovery_pinned_contract.py"
    text = source.read_text()
    tree = ast.parse(text)
    owner = next(n for n in tree.body if isinstance(n, ast.ClassDef)
                 and n.name == "TestRecoveryPinnedContract")
    method = next(n for n in owner.body if isinstance(n, ast.FunctionDef)
                  and n.name == "setUpClass")
    if change == "duplicate-owner":
        tree.body.append(copy.deepcopy(owner))
    elif change == "duplicate-method":
        owner.body.append(copy.deepcopy(method))
    else:
        method.body[1] = ast.copy_location(ast.Pass(), method.body[1])
    if change == "duplicate-owner":
        candidate = text + "\n" + ast.get_source_segment(text, owner) + "\n"
    elif change == "duplicate-method":
        lines = text.splitlines(keepends=True)
        insertion = method.end_lineno
        duplicate = "\n".join("    " + line for line in ast.get_source_segment(text, method).splitlines()) + "\n"
        candidate = "".join(lines[:insertion]) + duplicate + "".join(lines[insertion:])
    else:
        candidate = text.replace("        cls.addClassCleanup(cls._td.cleanup)", "        pass", 1)
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    # Refusal must precede even the owned temporary-directory allocation.
    monkeypatch.setattr(tempfile, "TemporaryDirectory",
                        lambda *a, **k: pytest.fail("ambiguous/changed source reached allocation"))
    with pytest.raises(AssertionError):
        _exercise(tmp_path, True, True)


@pytest.mark.parametrize("change", ["default", "decorator"])
def test_setup_definition_metadata_is_pinned_before_execution(tmp_path, monkeypatch, change):
    source = ROOT / "packages/openant/tests/test_recovery_pinned_contract.py"
    text = source.read_text()
    if change == "default":
        candidate = text.replace("def setUpClass(cls):", "def setUpClass(cls, extra=forbidden()):", 1)
    else:
        candidate = text.replace("    @classmethod\n    def setUpClass", "    @forbidden()\n    def setUpClass", 1)
    assert candidate != text
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    with pytest.raises(AssertionError, match="executed setup component changed"):
        _exercise(tmp_path, True, True)
