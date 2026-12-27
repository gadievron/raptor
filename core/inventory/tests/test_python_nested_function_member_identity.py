"""Class membership follows lexical class bodies, not closure containment."""
import pytest

from core.inventory import extractors
from core.inventory.builder import _process_single_file


SOURCES = [
    ("class C(Base):\n    def method(self):\n        def closure(self: int):\n            return self\n        return closure\n",
     {"method": ("C", ["Base"]), "closure": (None, [])}),
    ("class C(Base):\n    async def method(cls):\n        async def closure(cls):\n            return cls\n        return closure\n",
     {"method": ("C", ["Base"]), "closure": (None, [])}),
    ("class C(Base):\n    @classmethod\n    def method(cls):\n        def closure(self):\n            return self\n        return closure\n",
     {"method": ("C", ["Base"]), "closure": (None, [])}),
    ("class C(Base):\n    @staticmethod\n    def method():\n        def closure(x):\n            return x\n        return closure\n",
     {"method": ("C", ["Base"]), "closure": (None, [])}),
    ("def outer():\n    def closure(self):\n        return self\n    return closure\n",
     {"outer": (None, []), "closure": (None, [])}),
    ("class C(Base):\n    if condition:\n        def conditional(self): pass\n    try:\n        def guarded(self): pass\n    except Exception:\n        def alternative(self): pass\n",
     {"conditional": ("C", ["Base"]), "guarded": ("C", ["Base"]), "alternative": ("C", ["Base"])}),
    ("class C(Base):\n    def outer(self):\n        class Inner(Other):\n            def member(self):\n                def closure(x): return x\n                return closure\n        return Inner\n    def later(self): pass\n",
     {"outer": ("C", ["Base"]), "member": ("Inner", ["Other"]), "closure": (None, []), "later": ("C", ["Base"])}),
    ("class C(Base):\n    class Inner(Other):\n        def member(self): pass\n    def later(self): pass\n",
     {"member": ("Inner", ["Other"]), "later": ("C", ["Base"])}),
]


@pytest.mark.parametrize("source, expected", SOURCES)
@pytest.mark.parametrize("via_record", [False, True])
def test_lexical_member_identity(source, expected, via_record, tmp_path, monkeypatch):
    # Select the genuine stdlib frontend, restored by monkeypatch after each
    # case. This does not claim that installed tree-sitter is unavailable.
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    path = tmp_path / "sample.py"
    path.write_text(source, encoding="utf-8")
    if via_record:
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        rows = {item["name"]: item for item in record["items"] if item["kind"] == "function"}
    else:
        items = extractors.PythonExtractor().extract(str(path), source)
        rows = {item.name: item.to_dict() for item in items if isinstance(item, extractors.FunctionInfo)}
    assert set(rows) == set(expected)
    for name, (owner, bases) in expected.items():
        item = rows[name]
        assert item["metadata"]["class_name"] == owner
        assert item["metadata"]["class_attributes"] == bases
        assert item["line_start"] > 0
        assert item["line_end"] >= item["line_start"]
        restored = extractors.FunctionInfo.from_dict(item)
        # FunctionInfo owns declared item fields; the builder adds span_hash.
        function_fields = dict(item)
        if via_record:
            span_hash = function_fields.pop("span_hash")
            assert isinstance(span_hash, str) and len(span_hash) == 12
            assert all(char in "0123456789abcdef" for char in span_hash)
        assert restored.to_dict() == function_fields
    if "closure" in rows:
        # Ordinary self/cls names remain parameters of a free nested function.
        text = rows["closure"]["signature"]
        assert text is not None
        assert rows["closure"]["metadata"]["parameters"]
