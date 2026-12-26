"""Component-pinned stdlib DAG generation only, without NetworkX admission."""

import ast
import hashlib
import json
from pathlib import Path
import random

import pytest

ROOT = Path(__file__).resolve().parents[3]
GENERATION_PIN = '4090ed363bcccd09ed122cf6f394ac6a17377739e9fb3d8eac1771097a467507'


def _generation_prefix(text):
    methods = [n for n in ast.parse(text).body
               if isinstance(n, ast.FunctionDef)
               and n.name == "test_matches_networkx_on_random_dag"]
    assert len(methods) == 1, "graph-generation fixture missing or ambiguous"
    method = methods[0]
    assert len(method.decorator_list) == 1  # Not evaluated or copied.
    start = next(i for i, n in enumerate(method.body)
                 if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                 and ast.unparse(n.value.func) == "random.Random")
    end = next(i for i, n in enumerate(method.body) if isinstance(n, ast.For))
    prefix = method.body[start:end + 1]
    component = ast.dump(ast.Module(body=prefix, type_ignores=[]),
                         include_attributes=False, show_empty=True)
    assert hashlib.sha256(component.encode()).hexdigest() == GENERATION_PIN, (
        "graph-generation component changed"
    )
    return prefix


@pytest.mark.parametrize(
    "boundary", [False, True], ids=["complete", "controlled-boundary"]
)
def test_graph_rng_fixture_ownership(tmp_path, boundary):
    source = ROOT / "core/analysis/tests/test_dominators.py"
    text = source.read_text()
    prefix = _generation_prefix(text)
    before = random.getstate()
    try:
        namespace = {"random": random}

        class ControlledBoundary(Exception):
            pass

        def stop():
            raise ControlledBoundary("after graph generation")

        namespace["stop"] = stop
        statements = [*prefix]
        if boundary:
            statements.extend(ast.parse("stop()").body)
            with pytest.raises(ControlledBoundary, match="after graph generation"):
                exec(
                    compile(
                        ast.Module(body=statements, type_ignores=[]),
                        str(source),
                        "exec",
                    ),
                    namespace,
                )
        else:
            exec(
                compile(
                    ast.Module(body=statements, type_ignores=[]), str(source), "exec"
                ),
                namespace,
            )
        after = random.getstate()
        assert before == after
        edges = namespace["edges"]
        digest = hashlib.sha256(json.dumps(edges, sort_keys=True).encode()).hexdigest()
        assert (
            digest == "51a4792d9eb640f6b8d9f9950be66dbf8b6af2f929ca6626365b7da06aa8873c"
        )
        (tmp_path / "observation.json").write_text(
            json.dumps(
                {
                    "global_rng_unchanged_before_rescue": True,
                    "controlled_boundary": boundary,
                    "graph_sha256": digest,
                    "edges": edges,
                    "scope": "stdlib graph-generation component only; native optional guard not evaluated/copied, no NetworkX import or algorithm execution",
                }
            )
            + "\n"
        )
    finally:
        random.setstate(before)


@pytest.mark.parametrize("change", [
    "docstring", "excluded-native-body", "seed", "generation-effect", "duplicate", "missing",
])
def test_rng_companion_pins_only_executed_component(tmp_path, monkeypatch, change):
    text = (ROOT / "core/analysis/tests/test_dominators.py").read_text()
    name = "test_matches_networkx_on_random_dag"
    if change == "docstring":
        text = text.replace("Cross-check our dominator output against NetworkX's", "Owned explanatory text about the native cross-check")
    elif change == "excluded-native-body":
        text = text.replace("    nxg = nx.DiGraph()", "    raise RuntimeError('excluded native body must never run')\n    nxg = nx.DiGraph()")
    elif change == "seed":
        text = text.replace("random.Random(0xC0FFEE)", "random.Random(0xC0FFEF)")
    elif change == "generation-effect":
        text = text.replace("    for i in range(n):\n        n_succ", "    for i in range(n):\n        random.seed(123)\n        n_succ")
    elif change == "duplicate":
        method = next(n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == name)
        text += "\n\n" + ast.get_source_segment(text, method) + "\n"
    else:
        text = text.replace("def " + name + "(", "def excluded_owned_name(")
    owned = tmp_path / "source"
    path = owned / "core/analysis/tests/test_dominators.py"
    path.parent.mkdir(parents=True)
    path.write_text(text)
    observation = tmp_path / "observation"
    observation.mkdir()
    monkeypatch.setitem(globals(), "ROOT", owned)
    calls = []

    def forbidden_seed(*args, **kwargs):
        calls.append(True)
        raise RuntimeError("global seeding must never run")

    before = random.getstate()
    monkeypatch.setattr(random, "seed", forbidden_seed)
    try:
        if change in ("seed", "generation-effect", "duplicate"):
            with pytest.raises(AssertionError):
                test_graph_rng_fixture_ownership(observation, False)
        elif change == "missing":
            with pytest.raises((AssertionError, StopIteration)):
                test_graph_rng_fixture_ownership(observation, False)
        else:
            test_graph_rng_fixture_ownership(observation, False)
        assert not calls
        assert random.getstate() == before
    finally:
        random.setstate(before)


@pytest.mark.parametrize('change', ['call-spacing', 'literal-spelling', 'loop-comment'])
def test_rng_fingerprint_accepts_identical_compiled_ast(tmp_path, monkeypatch, change):
    text = (ROOT / 'core/analysis/tests/test_dominators.py').read_text()
    if change == 'call-spacing':
        candidate = text.replace('random.Random(0xC0FFEE)', 'random.Random( 0xC0FFEE )')
    elif change == 'literal-spelling':
        candidate = text.replace('random.Random(0xC0FFEE)', 'random.Random(0xC0_FFEE)')
    else:
        candidate = text.replace('    for i in range(n):\n        n_succ',
                                 '    for i in range(n):\n        # Owned generation comment.\n        n_succ')
    assert candidate != text
    assert ast.dump(ast.parse(candidate), include_attributes=False) == ast.dump(
        ast.parse(text), include_attributes=False)
    owned = tmp_path / 'source'
    path = owned / 'core/analysis/tests/test_dominators.py'
    path.parent.mkdir(parents=True)
    path.write_text(candidate)
    observation = tmp_path / 'observation'
    observation.mkdir()
    monkeypatch.setitem(globals(), 'ROOT', owned)
    test_graph_rng_fixture_ownership(observation, False)
