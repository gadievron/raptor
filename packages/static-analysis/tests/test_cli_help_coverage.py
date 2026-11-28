"""Every scanner CLI argument carries operator-facing help text.

argparse renders flags without a ``help=`` kwarg as bare entries in
--help, leaving the operator to guess semantics (--policy-version
shipped that way: no hint that it is a provenance label rather than a
rule selector). Source-level census so the check stays hermetic — no
scanner import, no RAPTOR_DIR.
"""

import ast
from pathlib import Path

_SCANNER_PATH = Path(__file__).parent.parent / "scanner.py"


def test_every_main_argument_has_help_text() -> None:
    tree = ast.parse(_SCANNER_PATH.read_text(encoding="utf-8"))
    main = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "main"
    )
    missing: list[list[str]] = []
    for node in ast.walk(main):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument"):
            kwargs = {kw.arg for kw in node.keywords}
            if "help" not in kwargs:
                missing.append([
                    arg.value for arg in node.args
                    if isinstance(arg, ast.Constant)
                ])
    assert missing == [], (
        f"scanner CLI arguments without help text: {missing}"
    )
