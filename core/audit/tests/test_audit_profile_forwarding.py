"""Explicit audit profile names survive the existing argument boundary.

Only actual preparation expressions, the JSON codec and pure name lookup run.
"""

import argparse
import ast
from pathlib import Path

import pytest

from core.audit import path_feasibility as audit
from core.audit._json_protocol import MAX_REQUEST_BYTES, decode, encode
from packages.exploit_feasibility import smt_path


class HiddenName(str):
    def __bool__(self) -> bool:
        return False


class FalseLengthName(str):
    def __len__(self) -> int:
        return 0


class ChangedName(str):
    def __str__(self) -> str:
        return "uint64"


class RaisingName(str):
    def __str__(self) -> str:
        raise RuntimeError("profile conversion override invoked")


@pytest.mark.parametrize("mode", [
    "absent", "empty", "hidden-name", "false-length", "changed-name",
    "raising-name", "plain-name", "plain-signed",
])
def test_audit_forwards_explicit_profile_presence_and_stored_name(mode: str) -> None:
    profiles: dict[str, str | None] = {
        "absent": None, "empty": "", "hidden-name": HiddenName("uint8"),
        "false-length": FalseLengthName("uint16"), "changed-name": ChangedName("int32"),
        "raising-name": RaisingName("int32"), "plain-name": "uint8", "plain-signed": "int32",
    }
    profile = profiles[mode]
    path = Path(audit.__file__)
    tree = ast.parse(path.read_text())
    target = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                  and n.name == "check_path_feasibility")
    guarded = next(n for n in target.body if isinstance(n, ast.Try))
    start = next(index for index, n in enumerate(guarded.body)
                 if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)
                 and n.target.id == "smt_args")
    body = guarded.body[start:start + 2] + [ast.Return(value=ast.Name(id="smt_args", ctx=ast.Load()))]
    wrapper = ast.FunctionDef(name="prepare_args", args=ast.arguments(posonlyargs=[],
        args=[ast.arg(arg="profile"), ast.arg(arg="smt_conditions")],
        kwonlyargs=[], kw_defaults=[], defaults=[]), body=body, decorator_list=[])
    namespace = dict(vars(audit))
    exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper], type_ignores=[])),
                 str(path), "exec"), namespace)
    arguments = namespace["prepare_args"](profile, ["Value > 0"])
    if profile is None:
        assert "profile" not in arguments
    else:
        assert "profile" in arguments
        assert type(arguments["profile"]) is str
        assert arguments["profile"] == str.__str__(profile)
    assert decode(encode(arguments, MAX_REQUEST_BYTES), MAX_REQUEST_BYTES) == arguments
    cli_path = Path(__file__).resolve().parents[3] / "libexec" / "raptor-smt-validate-path"
    cli_tree = ast.parse(cli_path.read_text())
    main = next(n for n in cli_tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    choice = next(n.value for n in main.body if isinstance(n, ast.Assign)
                  and any(isinstance(name, ast.Name) and name.id == "profile" for name in n.targets))
    selected = eval(compile(ast.Expression(choice), str(cli_path), "eval"), {
        "args": argparse.Namespace(profile=arguments.get("profile")), "trace_profile": None,
    })
    if mode == "empty":
        with pytest.raises(ValueError, match="unknown profile name"):
            smt_path._resolve_profile(selected)
    else:
        expected = "uint64" if profile is None else str.__str__(profile)
        resolved = smt_path._resolve_profile(selected if selected is not None else "uint64")
        assert resolved == smt_path._resolve_profile(expected)
