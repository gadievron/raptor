"""Unnamed Go receivers retain their written, simple receiver type."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.mark.parametrize("receiver, owner", [
    ("(Server)", "Server"), ("(*Server)", "Server"),
    ("(s Server)", "Server"), ("(s *Server)", "Server"),
    ("(_ Server)", "Server"), ("(_ *Server)", "Server"),
    ("", None),
])
@pytest.mark.parametrize("parameters", ["", "value int"])
@pytest.mark.parametrize("via_record", [False, True])
def test_simple_receiver_declarations(receiver, owner, parameters, via_record, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    source = f"package sample\ntype Server struct {{}}\nfunc {receiver + ' ' if receiver else ''}Run({parameters}) {{}} // trailing comment\n"
    path = tmp_path / "sample.go"
    path.write_text(source, encoding="utf-8")
    if via_record:
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        rows = [item for item in record["items"] if item["kind"] == "function"]
    else:
        rows = [item.to_dict() for item in extractors.GoExtractor().extract(str(path), source)]
    assert len(rows) == 1
    assert rows[0]["name"] == "Run"
    assert rows[0]["line_start"] == 3
    assert rows[0]["metadata"]["class_name"] == owner
    assert rows[0]["metadata"]["visibility"] == "exported"
    assert extractors.FunctionInfo.from_dict(rows[0]).to_dict() == rows[0]


@pytest.mark.parametrize("source", [
    "var callback = func() {}", "func() {}", "func (s Server[T]) Run() {}",
    "func (Server[T]) Run() {}", "func (pkg.Server) Run() {}",
    "func (**Server) Run() {}", "// func (*Server) Run() {}",
])
def test_unsupported_receiver_or_expression_not_minted(source):
    assert extractors.GoExtractor().extract("sample.go", source) == []


def test_named_method_and_ordinary_function_order():
    rows = extractors.GoExtractor().extract("sample.go", "func (*Server) run() {}\nfunc Plain() {}\nfunc (s Server) Last() {}\n")
    assert [(item.name, item.metadata.class_name, item.metadata.visibility) for item in rows] == [
        ("run", "Server", None), ("Plain", None, "exported"), ("Last", "Server", "exported")]


@pytest.mark.parametrize("parameter", ["Server", "*Server"])
@pytest.mark.parametrize("via_record", [False, True])
def test_function_literal_returning_function_is_not_a_method(parameter, via_record, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    source = ("package sample\ntype Server struct{}\nvar callback =\n"
              f"func ({parameter}) func() {{ return nil }}\n"
              "func (*Server) Real() {}\n")
    path = tmp_path / "sample.go"
    path.write_text(source, encoding="utf-8")
    if via_record:
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        rows = [item for item in record["items"] if item["kind"] == "function"]
    else:
        rows = [item.to_dict() for item in extractors.GoExtractor().extract(str(path), source)]
    assert [(item["name"], item["line_start"], item["metadata"]["class_name"]) for item in rows] == [("Real", 5, "Server")]
