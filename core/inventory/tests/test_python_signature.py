"""Python's source signature must not degrade stdlib inventory extraction."""

import pytest

from core.inventory.extractors import PythonExtractor


@pytest.mark.parametrize('source', [
    'def caller(value: int) -> int:\n    return callee(value)\n',
    '@decorate\ndef caller(value):\n    return value\n',
    'class Context:\n    def caller(self, value):\n        return value\n',
    'initialise()\n',
], ids=['typed-function', 'decorated-function', 'method', 'top-level'])
def test_python_signature_preserves_ast_inventory(source):
    extractor = PythonExtractor()
    plain = extractor.extract('caller.py', source)
    signed = extractor.extract('caller.py', '\ufeff' + source)
    assert plain
    assert [item.to_dict() for item in signed] == [item.to_dict() for item in plain]


def test_python_signature_survives_missing_optional_grammar(monkeypatch):
    from core.inventory import extractors

    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)
    source = 'def caller(value: int) -> int:\n    return value + 1\n'
    expected = PythonExtractor().extract('caller.py', source)
    actual = extractors.extract_functions('caller.py', 'python', '\ufeff' + source)
    assert len(actual) == 1
    assert actual[0].metadata is not None
    assert actual[0].to_dict() == expected[0].to_dict()
