"""An explicit CLI profile is authoritative even when its name is invalid.

Only CLI data-precedence expressions and the existing profile resolver run.
No shim main, provider or solver is executed.
"""

import argparse
import ast
from pathlib import Path

import pytest

from packages.exploit_feasibility import smt_path


@pytest.mark.parametrize("explicit", [None, "", "uint8", "int32"])
@pytest.mark.parametrize("trace_profile", [None, "uint16"])
def test_explicit_profile_presence_precedes_trace_and_default(
    explicit: str | None, trace_profile: str | None,
) -> None:
    root = Path(__file__).resolve().parents[3]
    path = root / "libexec" / "raptor-smt-validate-path"
    tree = ast.parse(path.read_text())
    main = next(node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == "main")
    values = {name.id: node.value for node in main.body if isinstance(node, ast.Assign)
              for name in node.targets if isinstance(name, ast.Name)
              and name.id in {"profile", "profile_advisory"}}
    cli = {"args": argparse.Namespace(profile=explicit), "trace_profile": trace_profile}
    selected = eval(compile(ast.Expression(values["profile"]), str(path), "eval"), cli)
    advisory = eval(compile(ast.Expression(values["profile_advisory"]), str(path), "eval"), cli)
    package_path = Path(smt_path.__file__)
    package_tree = ast.parse(package_path.read_text())
    validate = next(node for node in package_tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "validate_path")
    resolve = next(node.value for node in validate.body if isinstance(node, ast.Assign)
                   and any(isinstance(name, ast.Name) and name.id == "bv" for name in node.targets))
    context = {**vars(smt_path), "profile": selected}
    if explicit == "":
        with pytest.raises(ValueError, match="unknown profile name"):
            eval(compile(ast.Expression(resolve), str(package_path), "eval"), context)
        assert selected == ""
    else:
        profile = eval(compile(ast.Expression(resolve), str(package_path), "eval"), context)
        expected = explicit if explicit is not None else trace_profile
        assert selected == expected
        expected_name = expected if expected is not None else "uint64"
        assert profile == smt_path._resolve_profile(expected_name)
    assert advisory is (explicit is None and trace_profile is not None)
