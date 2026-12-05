"""Null-branch exit ownership and bounded indexing controls."""
import pytest
from core.audit.condition_smt import _NullBranchExitContext, check_null_propagation


def _applicable_check(source):
    result = check_null_propagation(source)
    assert result.applicable
    return result


def sample(branch):
    return ("struct item { int value; };\nint work(void) {\n"
            " struct item *p = malloc(sizeof(*p));\n"
            f" {branch}\n p->value = 1;\n return 0;\n}}\n")


@pytest.fixture
def c_parser():
    pytest.importorskip("tree_sitter_c")
    from core.audit.condition_extraction import _get_parser
    assert _get_parser("c") is not None


@pytest.mark.parametrize("branch", [
    "if (!p) log_failure();",
    "if (other) { if (!p) return -1; }",
    "if (!other) return -1; if (!p) log_failure();",
    "if (p) return -1;",
])
def test_nonexiting_wrong_pointer_or_conditional_guard_retains_lead(branch, c_parser):
    assert _applicable_check(sample(branch)).null_deref_found


@pytest.mark.parametrize("branch", [
    "if (!p) return -1;",
    "if (!p) { return -1; }",
    "if (!p) { log_failure(); return -1; }",
    "if (p == NULL) { log_failure(); return -1; }",
])
def test_owned_unconditional_null_branch_return_retains_credit(branch, c_parser):
    assert not _applicable_check(sample(branch)).null_deref_found


def test_parser_runs_once_for_multiple_nullable_assignments(monkeypatch, c_parser):
    from core.audit import condition_extraction
    delegate = condition_extraction._get_parser("c")
    class CountingParser:
        calls = 0
        def parse(self, data):
            self.calls += 1
            return delegate.parse(data)
    parser = CountingParser()
    monkeypatch.setattr(condition_extraction, "_get_parser", lambda *a: parser)
    text = sample("if (!p) { log_failure(); return -1; }")
    text = text.replace(" return 0;", " struct item *q = malloc(sizeof(*q));\n if (!q) return -1;\n q->value = 2;\n return 0;")
    assert not _applicable_check(text).null_deref_found
    assert parser.calls == 1


def test_byte_limit_refuses_before_parser_setup(monkeypatch):
    calls = []
    def forbidden(*args):
        calls.append(args)
        raise AssertionError("over-budget input must not acquire parser")
    monkeypatch.setattr("core.audit.condition_extraction._get_parser", forbidden)
    assert _applicable_check(sample("if (!p) return -1;") + " " * 65536).null_deref_found
    assert calls == []


@pytest.mark.parametrize("failure", ["missing", "refused"])
def test_unknown_parser_retains_lead(monkeypatch, failure):
    class Refused:
        def parse(self, data):
            raise RuntimeError("owned bounded parser refusal")
    monkeypatch.setattr("core.audit.condition_extraction._get_parser", lambda *a: None if failure == "missing" else Refused())
    assert _applicable_check(sample("if (!p) return -1;")).null_deref_found


def test_node_limit_retains_lead_below_byte_limit(c_parser):
    padding = "\n".join(f"int pad{i} = 0;" for i in range(1000))
    text = sample("if (!p) return -1;").replace("int work(void) {", "int work(void) {\n" + padding)
    assert len(text.encode("utf-8")) < 65536
    assert _applicable_check(text).null_deref_found


def test_bounded_parser_cancellation_retains_lead(monkeypatch):
    from core.inventory._ts_cache import ParseBudgetExceeded
    class Cancelled:
        def parse(self, data):
            raise ParseBudgetExceeded("owned cancellation")
    monkeypatch.setattr("core.audit.condition_extraction._get_parser", lambda *a: Cancelled())
    assert _applicable_check(sample("if (!p) return -1;")).null_deref_found


@pytest.mark.parametrize("branch", [
    "if (IS_ERR(p)) return -1;",
    "if (\n !p\n) { log_failure(); return -1; }",
])
def test_error_only_or_preexisting_multiline_condition_earns_no_null_credit(branch, c_parser):
    assert _applicable_check(sample(branch)).null_deref_found


def test_error_or_null_predicate_can_guard_nullable_allocation(c_parser):
    assert not _applicable_check(sample("if (IS_ERR_OR_NULL(p)) { log_failure(); return -1; }")).null_deref_found


@pytest.mark.parametrize("branch", [
    'if (!p) log_failure("return");',
    "if (!p) { /* return -1; */ log_failure(); }",
    "if (!p) return -1; p = NULL;",
    "if (!p) return -1; mutate();",
])
def test_exit_bait_and_intervening_effects_retain_lead(branch, c_parser):
    assert _applicable_check(sample(branch)).null_deref_found


def test_lone_surrogate_retains_lead_before_parser_setup(monkeypatch):
    calls = []
    def forbidden(*args):
        calls.append(args)
        raise AssertionError("malformed Unicode must not acquire parser")
    monkeypatch.setattr("core.audit.condition_extraction._get_parser", forbidden)
    text = sample("if (!p) return -1;") + "// " + chr(0xD800)
    assert _applicable_check(text).null_deref_found
    assert calls == []


@pytest.mark.parametrize("comment", ["/* retained note */", "// retained note"])
def test_comments_between_guard_and_use_preserve_credit(comment, c_parser):
    text = sample("if (!p) return -1;\n " + comment)
    assert _NullBranchExitContext(text).nodes
    assert not _applicable_check(text).null_deref_found


@pytest.mark.parametrize("intervening", [
    "int unrelated;",
    "int unrelated = 0;",
    "#define UNRELATED 1\n",
    "#undef UNRELATED\n",
])
def test_any_intervening_declaration_or_directive_declines_credit(intervening, c_parser):
    text = sample("if (!p) return -1;\n " + intervening)
    assert _NullBranchExitContext(text).nodes
    assert _applicable_check(text).null_deref_found
