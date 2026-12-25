"""Equality role proof cannot bypass Ruby binding and unknown-effect refusals."""
from pathlib import Path

import pytest

from core.inventory import lexical_view
from core.inventory import module_load_abort as aborts


@pytest.mark.parametrize('source', [
    'abort = false\nabort == false\n',
    'def abort; nil; end\nabort == false\n',
    'change_methods()\nabort == false\n',
    'abort == configure()\n',
    'abort == "#{configure}"\n',
    'abort != false\n',
    'abort && false\n',
    'abort == false if condition\n',
    'abort == false rescue nil\n',
    'abort("message") == false\n',
    'false == abort\n',
    '(abort) == false\n',
])
def test_unproved_comparison_roles_cannot_supply_a_module_abort_gate(source):
    root = Path(__file__).resolve().parents[3]
    assert Path(aborts.__file__).resolve() == root / 'core/inventory/module_load_abort.py'
    assert lexical_view._language_for('ruby') is not None
    assert lexical_view._parser_for('ruby') is not None
    # None is an unproved gate, not a claim that the Ruby program runs normally.
    assert aborts.detect_module_load_abort('ruby', source) is None
