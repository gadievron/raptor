"""Observed Appbuilder accessor noise; retain real configuration decisions."""
import pytest
from core.audit.taint_specs import (
    _CONFIG_READ_PATTERNS,
    _is_plain_config_getter,
    check_config_dependent,
)
from core.audit.orchestrator import _post_loop_mechanical_body

@pytest.mark.parametrize("source", [
    'def auth_type(self):\n    return self.appbuilder.get_app.config["AUTH_TYPE"]',
    '@property\ndef auth_role_admin(self):\n    """Role name."""\n    return self.appbuilder.get_app.config["AUTH_ROLE_ADMIN"]',
])
def test_plain_config_accessor_is_not_local_decision(source):
    assert check_config_dependent([{"source": source, "file": "manager.py", "name": "auth_type"}]) == []

@pytest.mark.parametrize("source", [
    'def auth_allowed(self):\n    if self.app.config["AUTH_ENABLED"]:\n        return True\n    return False',
    'def auth_allowed(self):\n    return self.app.config["AUTH_ENABLED"] == "yes"',
    'def auth_type(self):\n    return self.app.config["AUTH_TYPE"]\n    changed()',
    'def auth_type(self):\n    return audit(self.app.config["AUTH_TYPE"])',
])
def test_branches_computations_and_calls_keep_existing_review(source):
    assert check_config_dependent([{"source": source, "file": "manager.py", "name": "auth_type"}])

@pytest.mark.parametrize("finding,detail", [
    ({"description": "config decision"}, "config decision"),
    ({"evidence": "Does the verifier enforce algorithms?", "title": "JWT"}, "Does the verifier enforce algorithms?"),
    ({"description": "", "evidence": "actual evidence"}, "actual evidence"),
    ({"title": "review question"}, "review question"),
    ({}, "Unspecified mechanical review question"),
])
def test_mechanical_journal_retains_source_evidence(finding, detail):
    assert _post_loop_mechanical_body(finding) == "[mechanical] " + detail


def test_oversized_source_keeps_existing_review():
    source = 'def auth_type(self):\n    return self.app.config["AUTH_TYPE"]\n' + "#" * 8192
    assert check_config_dependent([{"source": source, "file": "manager.py", "name": "auth_type"}])


def test_parser_recursion_keeps_existing_review(monkeypatch):
    from core.audit import taint_specs

    def fail_parse(*args, **kwargs):
        raise RecursionError("bounded parser failure")

    monkeypatch.setattr(taint_specs.ast, "parse", fail_parse)
    source = 'def auth_type(self):\n    return self.app.config["AUTH_TYPE"]'
    assert check_config_dependent([{"source": source, "file": "manager.py", "name": "auth_type"}])


@pytest.mark.parametrize("source", [
    'def auth_type(self):\n    return self.get_app().config["AUTH_TYPE"]',
    'def auth_type(self):\n    return self.app.config.get("AUTH_TYPE")',
])
def test_preexisting_unmatched_config_shapes_are_not_accessor_exemptions(source):
    # These shapes never matched the existing lexical detector. Still require
    # the new accessor boundary to reject them, without expanding detection.
    assert _is_plain_config_getter(source) is False
    assert not any(pattern.search(source) for pattern in _CONFIG_READ_PATTERNS)
    assert check_config_dependent([
        {"source": source, "file": "manager.py", "name": "auth_type"},
    ]) == []
