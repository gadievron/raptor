"""Visible writes can disprove a conventional self/cls method target."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package


@pytest.fixture(autouse=True)
def _original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve() for module in (inventory, package)]
    assert actual == [root / "core/inventory/call_graph.py", root / "core/analysis/package_callgraph.py"]
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_RECEIVER_ROOT", "ANALYSIS_RECEIVER_INVENTORY_SHA", "ANALYSIS_RECEIVER_PACKAGE_SHA"))
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty receiver diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in actual] == list(pins[1:])


def _build(body, *, extra="", decorator="", parameter="self", raw_flag=False):
    run = "    @classmethod\n    def run(cls): pass\n" if parameter == "cls" else "    def run(self): pass\n"
    source = ("class Other:\n    @staticmethod\n    def run(): pass\n"
              "class C:\n" + run + extra
              + ("    " + decorator + "\n" if decorator else "")
              + f"    def caller({parameter}, replacement=None, condition=False):\n"
              + "\n".join("        " + line for line in body.splitlines()) + "\n")
    graph = inventory.extract_call_graph_python(source)
    wire = graph.to_dict()
    restored = inventory.FileCallGraph.from_dict(wire)
    assert restored.to_dict() == wire
    if raw_flag is not False:
        for site in wire["calls"]:
            if site["chain"] == [parameter, "run"]:
                site["receiver_unbound"] = raw_flag
    payload = {"files": [{"path": "pkg/model.py", "language": "python",
        "items": [item.to_dict() for item in PythonExtractor().extract("pkg/model.py", source)],
        "call_graph": wire}]}
    original = copy.deepcopy(payload)
    result = package.build_package_callgraph(payload)
    assert payload == original
    assert package.PackageCallGraph.from_dict(result.to_dict()).edges == result.edges
    return graph, result


def _caller_targets(graph):
    nodes = {node.node_id: node for node in graph.nodes}
    # Package node names are class-qualified. Guard fixture identity so an
    # accidental bare-name filter cannot make every negative vacuously pass.
    callers = {node.node_id for node in graph.nodes
               if node.class_name == "C" and node.name == "C.caller"}
    assert len(callers) == 1, "original inventory must expose the actual method caller"
    assert any(node.class_name and node.name.endswith(".run") for node in graph.nodes)
    return [(nodes[e.dst].class_name, nodes[e.dst].name.rsplit(".", 1)[-1], e.tier)
            for e in graph.edges if e.src in callers and nodes[e.dst].name.endswith(".run")]


@pytest.mark.parametrize("body", [
    "self = Other()\nself.run()",
    "if condition:\n    self = Other()\nself.run()",
    "del self\nself.run()",
    "self.run = replacement\nself.run()",
    "del self.run\nself.run()",
    'setattr(self, "run", replacement)\nself.run()',
    'delattr(self, "run")\nself.run()',
    'setattr(self, replacement, replacement)\nself.run()',
    "def inner(value=(self := Other())):\n    pass\nself.run()",
])
def test_visible_receiver_write_never_originate_wrong_class_method(body):
    raw, graph = _build(body)
    site = next(site for site in raw.calls if site.chain == ["self", "run"])
    # The original package API is the primary behavioral oracle.
    assert not _caller_targets(graph)
    assert getattr(site, "receiver_unbound", False) is True
    assert site.receiver_class == "C"
    assert any(site.chain == ("self", "run") for site in graph.unresolved_calls)


@pytest.mark.parametrize("body", [
    "self.run()",
    "self.data = replacement\nself.run()",
    'setattr(self, "data", replacement)\nself.run()',
    "def inner(self):\n    self = replacement\n    self.run()\nself.run()",
    "[self for self in ()]\nself.run()",
])
def test_real_receiver_neighbors_remain_convention_edges(body):
    raw, graph = _build(body)
    assert _caller_targets(graph) == [("C", "run", package.TIER_RESOLVED_CONVENTION)]
    outer = [site for site in raw.calls if site.chain == ["self", "run"] and site.caller == "caller"]
    assert len(outer) == 1 and getattr(outer[0], "receiver_unbound", False) is False


def test_inherited_receiver_positive_remains_convention():
    source = ("class Base:\n    def run(self): pass\n"
              "class C(Base):\n    def caller(self): self.run()\n")
    raw = inventory.extract_call_graph_python(source)
    graph = package.build_package_callgraph({"files": [{"path": "pkg/model.py", "language": "python",
        "items": [item.to_dict() for item in PythonExtractor().extract("pkg/model.py", source)],
        "call_graph": raw.to_dict()}]})
    assert _caller_targets(graph) == [("Base", "run", package.TIER_RESOLVED_CONVENTION)]


@pytest.mark.parametrize("body,negative", [("cls.run()", False), ("cls = Other\ncls.run()", True)])
def test_classmethod_receiver_identity(body, negative):
    raw, graph = _build(body, decorator="@classmethod", parameter="cls")
    site = next(site for site in raw.calls if site.chain == ["cls", "run"])
    assert getattr(site, "receiver_unbound", False) is negative
    assert bool(_caller_targets(graph)) is not negative


@pytest.mark.parametrize("bad", [None, "false", 0, [], {}])
def test_malformed_negative_metadata_cannot_upgrade_a_call(bad):
    _, graph = _build("self.run()", raw_flag=bad)
    assert not _caller_targets(graph)


def test_nested_nonlocal_receiver_write_is_unknown():
    _, graph = _build("def mutate(value):\n    nonlocal self\n    self = value\nself.run()")
    assert not _caller_targets(graph)


def test_receiver_default_header_is_not_caller_body():
    _, graph = _build("def inner(value=self.run()):\n    pass\nself.run()")
    assert _caller_targets(graph) == [("C", "run", package.TIER_RESOLVED_CONVENTION)]


@pytest.mark.parametrize("bad", [None, "false", 0, []])
def test_negative_decode_is_sticky_and_preserves_lexical_class_hint(bad):
    row = {"line": 3, "chain": ["self", "run"], "caller": "caller",
           "receiver_class": "C", "receiver_unbound": bad}
    restored = inventory.FileCallGraph.from_dict({"calls": [row]})
    assert restored.calls[0].receiver_unbound is True
    assert restored.calls[0].receiver_class == "C"
    assert restored.to_dict()["calls"][0]["receiver_unbound"] is True


_ANNOTATION_HEADERS = (
    "def inner(value: {effect}):",
    "def inner(*, value: {effect}):",
    "def inner(*values: {effect}):",
    "def inner() -> {effect}:",
    "def inner[T: {effect}]():",
    "def inner[T = {effect}]():",
)


@pytest.mark.parametrize("header", _ANNOTATION_HEADERS)
def test_receiver_annotation_potential_write_never_originate_old_method(header):
    statement = header.format(effect="setattr(self, 'run', replacement)")
    raw, graph = _build(statement + "\n    pass\nself.run()")
    assert not _caller_targets(graph)
    outer = next(site for site in raw.calls
                 if site.chain == ["self", "run"] and site.caller == "caller")
    assert outer.receiver_class == "C"
    assert outer.receiver_unbound is True


@pytest.mark.parametrize("annotation", ["self.data", '"setattr(self, \'run\', replacement)"'])
def test_read_only_or_string_annotation_is_not_guessed_as_receiver_write(annotation):
    _, graph = _build("def inner(value: " + annotation + "):\n    pass\nself.run()")
    assert _caller_targets(graph) == [("C", "run", package.TIER_RESOLVED_CONVENTION)]


def _build_import_annotation(annotation, header=None):
    statement = ((header or "def inner(value: {effect}):").format(effect=annotation))
    sources = {"pkg/alpha.py": "DATA = 'annotation'\ndef run(): return 1\n",
               "pkg/consumer.py": ("def caller(replacement=None):\n"
                    "    import pkg.alpha as local\n    " + statement + "\n"
                    "        pass\n    local.run()\n")}
    records = []
    for path, content in sources.items():
        raw = inventory.extract_call_graph_python(content)
        wire = raw.to_dict()
        assert inventory.FileCallGraph.from_dict(wire).to_dict() == wire
        records.append({"path": path, "language": "python",
            "items": [item.to_dict() for item in PythonExtractor().extract(path, content)],
            "call_graph": wire})
    payload = {"files": records}
    original = copy.deepcopy(payload)
    result = package.build_package_callgraph(payload)
    assert payload == original
    nodes = {node.node_id: node for node in result.nodes}
    assert any(node.name == "caller" for node in result.nodes)
    assert any(node.name == "run" and node.file_path == "pkg/alpha.py" for node in result.nodes)
    edges = [edge for edge in result.edges if nodes[edge.src].name == "caller"
             and nodes[edge.dst].name == "run"]
    return result, edges


@pytest.mark.parametrize("header", _ANNOTATION_HEADERS)
def test_import_annotation_potential_write_cannot_recover_static_target(header):
    graph, edges = _build_import_annotation("setattr(local, 'run', replacement)", header)
    assert not edges
    assert any(site.chain == ("local", "run") for site in graph.unresolved_calls)


@pytest.mark.parametrize("annotation", ["local.DATA", '"setattr(local, \'run\', replacement)"'])
def test_import_read_only_or_string_annotation_keeps_supported_target(annotation):
    _, edges = _build_import_annotation(annotation)
    assert len(edges) == 1 and edges[0].tier == package.TIER_RESOLVED_STATIC
