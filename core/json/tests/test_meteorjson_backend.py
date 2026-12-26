"""MeteorJSON selection, compatibility imports and unchanged JSON boundaries."""
import ast
import importlib.metadata
import json
from pathlib import Path

import pytest

from core.json import utils


@pytest.fixture
def native_backend():
    return pytest.importorskip("meteorjson")


def test_native_backend_and_compatibility_extra_share_one_module(native_backend):
    try:
        importlib.metadata.version("meteorjson-orjson")
    except importlib.metadata.PackageNotFoundError:
        pytest.skip("optional MeteorJSON orjson compatibility extra is absent")
    import orjson as compatibility_backend

    assert utils._orjson is native_backend
    assert compatibility_backend is native_backend
    assert importlib.metadata.version("meteorjson") == native_backend.__version__
    assert importlib.metadata.version("meteorjson-orjson")
    with pytest.raises(importlib.metadata.PackageNotFoundError):
        importlib.metadata.distribution("orjson")


def test_native_bytes_and_wrapper_error_boundaries(native_backend):
    assert utils._orjson is native_backend
    encoded = native_backend.dumps({"path": Path("owned")}, default=utils._orjson_default)
    assert isinstance(encoded, bytes) and encoded == b'{"path":"owned"}'
    assert issubclass(native_backend.JSONDecodeError, json.JSONDecodeError)
    assert issubclass(native_backend.JSONEncodeError, TypeError)
    assert utils.loads(b'{"value":1}') == {"value": 1}
    rendered = utils.dumps_display({"greeting": "café"})
    assert isinstance(rendered, str) and json.loads(rendered) == {"greeting": "café"}
    with pytest.raises(json.JSONDecodeError):
        utils.loads(b"{")


def test_stdlib_fallback_remains_available(monkeypatch):
    monkeypatch.setattr(utils, "_orjson", None)
    assert utils.loads(b'{"value":1}') == {"value": 1}
    rendered = utils.dumps_display({"greeting": "café"})
    assert isinstance(rendered, str) and json.loads(rendered) == {"greeting": "café"}
    with pytest.raises(json.JSONDecodeError):
        utils.loads(b"{")


def test_optional_backend_import_has_no_upstream_fallback():
    tree = ast.parse(Path(utils.__file__).read_bytes())
    imports = [node for node in ast.walk(tree) if isinstance(node, ast.Import)
               and any(alias.asname == "_orjson" for alias in node.names)]
    assert len(imports) == 1
    assert [(alias.name, alias.asname) for alias in imports[0].names] == [("meteorjson", "_orjson")]
    assert not any(isinstance(node, ast.Import) and any(alias.name == "orjson" for alias in node.names)
                   or isinstance(node, ast.ImportFrom) and node.module == "orjson"
                   for node in ast.walk(tree))
    owner, = [node for node in tree.body if isinstance(node, ast.Try) and imports[0] in node.body]
    assert len(owner.handlers) == 1
    assert isinstance(owner.handlers[0].type, ast.Name) and owner.handlers[0].type.id == "ImportError"
    handler = owner.handlers[0].body
    assert len(handler) == 1 and isinstance(handler[0], ast.Assign)
    assert isinstance(handler[0].value, ast.Constant) and handler[0].value.value is None
    assert [target.id for target in handler[0].targets] == ["_orjson"]
