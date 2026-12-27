"""Optional Python identities require the same AST and physical-line coordinates."""

import ast

import pytest

from core.inventory.call_graph import (
    _python_definition_facts,
    _python_private_method_facts,
)


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_compatible_newlines_keep_optional_identity_facts(private, newline):
    text = ("class Owner:\n    def __run(self):\n        return 1\n" if private
            else "def run():\n    return 1\n").replace("\n", newline)
    tree = ast.parse(text)
    rows = (_python_private_method_facts(tree, text) if private
            else _python_definition_facts(tree, text, []))
    assert rows is not None
    assert len(rows) == 1
    assert rows[0]["raw"] == ("__run" if private else "run")
    assert rows[0]["line"] == (2 if private else 1)


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize("prefix", ["# note\r", "# note\r\n# another\r"])
def test_bare_cr_declines_optional_facts_without_changing_raw_view(private, prefix):
    body = ("class Owner:\n    def __run(self):\n        return 1\n" if private
            else "def run():\n    return 1\n")
    text = prefix + body
    tree = ast.parse(text)
    before = ast.dump(tree, include_attributes=True)
    rows = (_python_private_method_facts(tree, text) if private
            else _python_definition_facts(tree, text, []))
    assert rows is None
    assert text == prefix + body
    assert ast.dump(tree, include_attributes=True) == before
