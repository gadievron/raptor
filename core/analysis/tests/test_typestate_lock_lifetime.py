"""Synchronization release and field cleanup do not free their owner."""
import pytest
from core.analysis.typestate import (
    _extract_freed_var, _build_builtin_models,
    check_typestate_violations,
)


def analyze(source):
    return check_typestate_violations(source, _build_builtin_models())


@pytest.mark.parametrize("lock,unlock", [
    ("pthread_mutex_lock", "pthread_mutex_unlock"),
    ("spin_lock", "spin_unlock"),
])
def test_released_field_lock_does_not_free_owner(lock, unlock):
    source = f"{lock}(&node->lock);\n{unlock}(&node->lock);\nconsume(node);\nconsume(node->payload);"
    assert not analyze(source)


def test_distinct_member_locks_have_distinct_lifetimes():
    source = "pthread_mutex_lock(&node->a);\npthread_mutex_lock(&node->b);\npthread_mutex_unlock(&node->a);\nconsume(node);\npthread_mutex_unlock(&node->b);"
    assert not analyze(source)


def test_one_unreleased_member_lock_remains_detected():
    source = "pthread_mutex_lock(&node->a);\npthread_mutex_lock(&node->b);\npthread_mutex_unlock(&node->a);"
    violations = analyze(source)
    assert len(violations) == 1
    assert violations[0].violation_kind == "lock_not_released"
    assert "node->b" in violations[0].path_description


def test_repeated_unlock_reports_lock_state_not_memory_free():
    violations = analyze("pthread_mutex_lock(&lock);\npthread_mutex_unlock(&lock);\npthread_mutex_unlock(&lock);")
    assert [v.violation_kind for v in violations] == ["double_unlock"]
    assert violations[0].current_state == "unlocked"
    assert violations[0].required_states == {"locked"}
    assert "released" in violations[0].path_description
    assert "freed" not in violations[0].path_description


def test_repeated_lock_reports_lock_state_not_allocation():
    violations = analyze("pthread_mutex_lock(&lock);\npthread_mutex_lock(&lock);\npthread_mutex_unlock(&lock);")
    assert [v.violation_kind for v in violations] == ["double_lock"]
    assert violations[0].current_state == "locked"


@pytest.mark.parametrize("arg,expected", [
    ("ptr", "ptr"), ("&node->lock", "node->lock"),
    ("node . state . mutex", "node.state.mutex"),
    ("node->buffer", "node->buffer"), ("p + 1", ""),
    ("items[i]", ""), ("get_ptr()", ""), ("(void *)ptr", ""),
])
def test_resource_access_path_is_whole_or_unresolved(arg, expected):
    assert _extract_freed_var(f"dispose({arg});", "dispose") == expected


def test_field_free_does_not_free_owner_or_other_field():
    assert not analyze("free(node->buffer);\nconsume(node);\nconsume(node->other);")


def test_actual_freed_field_use_still_detected():
    violations = analyze("free(node->buffer);\nconsume(node->buffer);")
    assert any(v.violation_kind == "use_after_free" for v in violations)
    assert all("node->buffer" in v.path_description for v in violations)


def test_direct_allocation_uaf_and_double_free_still_detected():
    violations = analyze("char *p = malloc(12);\nfree(p);\nconsume(p);\nfree(p);")
    assert {v.violation_kind for v in violations} == {"use_after_free", "double_free"}


def test_unlock_of_inherited_lock_does_not_mint_owner_uaf():
    assert not analyze("pthread_mutex_unlock(&node->mutex);\nconsume(node);")


def test_rendering_retains_candidates_without_claiming_path_proof():
    from core.analysis.typestate import format_typestate_for_context
    violations = analyze("free(ptr);\nconsume(ptr);")
    text = format_typestate_for_context(violations)
    assert "use_after_free" in text
    assert "heuristic candidates" in text
    assert "not a path/alias or concurrency proof" in text
    assert "relative to the supplied function excerpt" in text


@pytest.mark.parametrize("declaration", ["char *p", "char* p", "char*p", "char **p", "char**p", "const unsigned char *p", "struct record *p", "p"])
def test_pointer_declaration_allocation_is_tracked_on_error_exit(declaration):
    violations = analyze(f"int work(void) {{\n    {declaration} = malloc(64);\n    if (err < 0)\n        goto fail;\nfail:\n    return -1;\n}}")
    assert any(v.violation_kind == "missing_cleanup" and "`p`" in v.path_description for v in violations)


def test_indirect_assignment_does_not_rebind_pointer_resource():
    from core.analysis.typestate import _extract_assigned_var
    assert _extract_assigned_var("*out = malloc(64);", "malloc") == ""
    assert _extract_assigned_var("*out = malloc(count);", "malloc") == ""
    assert _extract_assigned_var("malloc(count);", "malloc") == ""
    assert _extract_assigned_var("open(path, flags);", "open") == ""
    assert _extract_assigned_var("buffer_init(&buffer);", "buffer_init") == "buffer"



def test_resource_argument_whitespace_equivalence_to_original_prefix():
    import re

    from core.analysis.typestate import _resource_argument

    whitespace = ("", " ", "\t", "\r", "\n", "\v", "\f", "\u00a0", "\r\n", " \n\t\v\f")
    old = re.compile(
        r"\bdispose\s*\(\s*&?\s*"
        r"([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*(?=[,)])"
    )
    for before in whitespace:
        for after in whitespace:
            for address in ("", "&"):
                line = f"dispose({before}{address}{after}node -> lock);"
                match = old.search(line)
                assert match is not None
                expected = re.sub(r"\s+", "", match.group(1))
                assert expected == "node->lock"
                assert _resource_argument(line, "dispose") == expected
    for argument in ("", "&", "&&node", "node + 1", "items[i]", "get_ptr()", "(void *)node"):
        line = f"dispose({argument});"
        match = old.search(line)
        expected = re.sub(r"\s+", "", match.group(1)) if match else ""
        assert _resource_argument(line, "dispose") == expected


def test_resource_argument_long_whitespace_is_bounded_and_keeps_field_identity():
    from core.analysis.typestate import _resource_argument

    # One bounded workload, not an unbounded wall-clock performance assertion.
    whitespace = " " * 8192
    assert _resource_argument(f"dispose({whitespace}!);", "dispose") == ""
    assert _resource_argument(f"dispose({whitespace}&\tnode -> lock);", "dispose") == "node->lock"
    assert _resource_argument(f"dispose({whitespace}node -> lock, next);", "dispose") == "node->lock"
    assert not analyze("pthread_mutex_lock(  &\tnode->lock);\npthread_mutex_unlock( \t& node->lock);\nconsume(node);")
