"""The quick check never leaves out a function that releases something."""
import pytest

from core.audit.gaps import compute_gaps
from core.audit.prefilter import run_prefilter
from core.audit.release_calls import calls_release_function
from core.audit.tests.test_left_out_functions import SKIPS, _row
from core.audit.triage import TriageBucket, classify_all
from core.coverage.journal import append_entry, merge_into_index
from core.staleness import hash_span


@pytest.mark.parametrize("name, language, source, expected", [
    ("f", "c", "void f(struct s *p) {\n    free(p);\n}", True),
    ("f", "c", "void f(struct s *p) {\n    conn_free(p->c);\n}", True),
    ("f", "c", "void f(struct s *p) {\n    p->ops->release(p);\n}", True),
    ("f", "c", "void f(struct s *p) {\n    kref_put(&p->ref, done);\n}", True),
    ("f", "c", "void f(FILE *p) {\n    fclose(p);\n}", True),
    ("conn_free", "c", "void conn_free(struct s *p) {\n    p->n = 0;\n}", False),
    ("conn_free", "c", "void conn_free(struct s *p) {\n    conn_free(p->next);\n}", True),
    ("f", "c", "int f(struct s *p) {\n    /* free(p); */ say(\"close(p)\");\n    return 0;\n}", False),
    ("f", "c", "int f(struct s *p) {\n    return p->closed + is_open(p) + freeze(p);\n}", False),
    ("f", "cpp", "void f(T *p) {\n    delete p;\n}", True),
    ("f", "cpp", "struct T { T(const T &) = delete; };", False),
    ("f", "go", "func f(c io.Closer) {\n\tdefer c.Close()\n}", True),
    ("f", "java", "void f() {\n    freeBuffer();\n}", True),
    ("f", "java", "void f() {\n    map.put(1, 2);\n}", False),
    ("f", "python", "def f(c):\n    c.close()\n", True),
    ("f", "python", "", False),
])
def test_calls_that_release_something(name, language, source, expected):
    assert calls_release_function(source, function=name, language=language) is expected


@pytest.mark.parametrize("call, asked", [("conn_free(c)", True), ("conn_show(c)", False)])
def test_the_quick_check_lets_functions_through_that_release_something(tmp_path, call, asked):
    (tmp_path / "a.c").write_text(f"int f(struct conn *c) {{\n    {call};\n    return 0;\n}}\n")
    result, = classify_all([{"file": "a.c", "name": "f", "line_start": 1, "line_end": 4}],
                           sink_unreachable_keys=frozenset({"a.c:f"}), target_path=tmp_path).values()
    assert (result.bucket != TriageBucket.SKIP) is asked


@pytest.mark.parametrize("call", ["conn_release(c)", "conn_show(c)"])
def test_a_wrapper_of_a_release_function_is_no_trivial_wrapper(tmp_path, call):
    result = run_prefilter(target_path=tmp_path, file_path="a.c", function_name="f", sink_unreachable=True,
                           source=f"void f(int c)\n{{\n    {call};\n}}\n", callees=[])
    assert result.skip_llm is ("release" not in call)


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("call, due", [("conn_free(c)", True), ("conn_show(c)", False)])
def test_a_release_left_out_by_an_earlier_audit_is_due(tmp_path, call, due):
    project, run, target = tmp_path / "p", tmp_path / "p" / "audit-1", tmp_path / "src"
    run.mkdir(parents=True)
    target.mkdir()
    (target / "a.py").write_text(f"def f(c):\n    {call}\n    return 0\n")
    row = _row("f", tools=[SKIPS[0][1]], body=SKIPS[0][2])
    row.file, row.line_end, row.clean_basis = "a.py", 3, "verdict"
    row.source_hash = hash_span(target / "a.py", 1, 3)
    append_entry(run, row)
    merge_into_index(project, run)
    gaps = compute_gaps({"target_path": str(target), "files": [{"path": "a.py", "language": "python", "items": [
        {"name": "f", "kind": "function", "line_start": 1, "line_end": 3}]}]},
        [], out_dir=tmp_path / "new", project_dir=project)
    assert bool(gaps) is due
