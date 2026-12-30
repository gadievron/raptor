"""C# methods are found in files with Windows line ends, also without the C# grammar."""
import pytest

from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["LF", "CRLF"])
@pytest.mark.parametrize(("method", "name"), [
    ("static int Next(int x) => x + 1;", "Next"),
    ("public (int, int) Pair()\n{\nreturn (1, 2);\n}", "Pair"),
    ("public void @class()\n{\n}", "@class"),
    ("public void Plain()\n{\n}", "Plain"),
])
def test_method_is_found(method, name, end, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    source = tmp_path / "Sample.cs"
    source.write_bytes(f"class C {{\n{method}\n}}\n".replace("\n", end).encode())

    record = _process_single_file(source, tmp_path, [], skip_generated=False)

    found = [(row["name"], row["line_start"]) for row in record["items"] if row["kind"] == "function"]
    assert found == [(name, 2)]
